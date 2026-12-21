"""Research Agent: what changed in the threat landscape for what we already run.

Two jobs, both cheap enough to run daily between full scans:

1. **Components -> advisories.** An SBOM (CycloneDX or SPDX JSON, e.g. ``uv export --format cyclonedx1.5``,
   ``trivy fs --format cyclonedx``, ``syft -o cyclonedx-json``) is looked up in OSV.dev (GitHub advisories,
   PyPA, npm, Go, crates, Maven...). Each vulnerability becomes a finding; aliases (GHSA / PYSEC / CVE) are
   merged so one issue is one finding.
2. **Known CVEs whose risk changed.** After ``aisec intel update``, open findings whose CVE was just added to
   CISA KEV, or whose EPSS crossed a threshold, are reported (and sent to Slack) without waiting for a rescan.

Only package coordinates (purl) leave the machine, sent to api.osv.dev; nothing else from the SBOM.
"""
from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote

import requests

from aisec.collectors.base import Context, register
from aisec.core.models import Finding, Severity

log = logging.getLogger(__name__)
OSV_API = "https://api.osv.dev/v1"
GHSA_SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
                 "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
EPSS_THRESHOLDS = (0.1, 0.5)


# ---------------------------------------------------------------- SBOM
def sbom_purls(doc: dict) -> list[str]:
    """purls from a CycloneDX (nested components included) or SPDX JSON document."""
    out: list[str] = []
    if doc.get("bomFormat") == "CycloneDX":
        stack = list(doc.get("components") or [])
        while stack:
            c = stack.pop(0)
            if c.get("purl"):
                out.append(c["purl"])
            stack.extend(c.get("components") or [])
    elif "spdxVersion" in doc:
        for p in doc.get("packages") or []:
            for ref in p.get("externalRefs") or []:
                if ref.get("referenceType") == "purl":
                    out.append(ref["referenceLocator"])
    else:
        raise ValueError("not a CycloneDX or SPDX JSON document")
    return sorted({p for p in out if "@" in p})  # without a version OSV cannot answer "affected?"


def parse_purl(purl: str) -> tuple[str, str, str]:
    """-> (ecosystem type, display name, version). pkg:npm/%40scope/name@1.0 -> (npm, @scope/name, 1.0)."""
    body = purl.split("#", 1)[0].split("?", 1)[0]
    if not body.startswith("pkg:"):
        raise ValueError(f"not a purl: {purl}")
    path, _, version = body[4:].rpartition("@")
    kind, _, name = path.partition("/")
    return kind, unquote(name), unquote(version)


# ---------------------------------------------------------------- CVSS v3 base score
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.0/v3.1 base score from a vector string (FIRST specification); None if not a v3 vector."""
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploitability = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10))


def _severity_from_score(score: float) -> Severity:
    return (Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4
            else Severity.LOW if score > 0 else Severity.INFO)


def osv_severity(vulns: list[dict]) -> tuple[Severity, str]:
    for v in vulns:  # the reviewed GitHub advisory rating, when present, is what most tools show
        label = str((v.get("database_specific") or {}).get("severity") or "").upper()
        if label in GHSA_SEVERITY:
            return GHSA_SEVERITY[label], f"GitHub advisory rating {label}"
    scores = [s for v in vulns for sev in v.get("severity") or [] if (s := cvss3_score(sev.get("score", ""))) is not None]
    if scores:
        return _severity_from_score(max(scores)), f"CVSS v3 base score {max(scores)}"
    return Severity.MEDIUM, "no rating published (defaulted to medium)"


# ---------------------------------------------------------------- OSV client
class OsvClient:
    def __init__(self, session: requests.Session | None = None, cache_dir: str | Path | None = None,
                 timeout: float = 30):
        self.session = session or requests.Session()
        self.cache = Path(cache_dir) if cache_dir else None
        self.timeout = timeout

    def querybatch(self, purls: list[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for i in range(0, len(purls), 1000):
            chunk = purls[i:i + 1000]
            queries = [{"package": {"purl": p}} for p in chunk]
            while queries:
                resp = self.session.post(f"{OSV_API}/querybatch", json={"queries": queries}, timeout=self.timeout)
                resp.raise_for_status()
                again = []
                for q, r in zip(queries, resp.json().get("results", [])):
                    purl = q["package"]["purl"]
                    out.setdefault(purl, []).extend(v["id"] for v in r.get("vulns") or [])
                    if r.get("next_page_token"):
                        again.append({**q, "page_token": r["next_page_token"]})
                queries = again
        return out

    def vuln(self, vid: str) -> dict:
        path = self.cache / f"{re.sub(r'[^A-Za-z0-9._-]', '_', vid)}.json" if self.cache else None
        if path and path.exists():
            return json.loads(path.read_text())
        resp = self.session.get(f"{OSV_API}/vulns/{vid}", timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data))
        return data


def _groups(ids: list[str], details: dict[str, dict]) -> list[list[dict]]:
    """Merge ids that alias each other (GHSA-x, PYSEC-y and CVE-z are one vulnerability)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for vid in ids:
        d = details[vid]
        names = {vid, *(d.get("aliases") or [])}
        for g in groups:
            if g[0] & names:
                g[0].update(names)
                g[1].append(d)
                break
        else:
            groups.append((names, [d]))
    return [g[1] for g in groups]


def _fixed_versions(vulns: list[dict], kind: str, name: str) -> list[str]:
    fixed = []
    for v in vulns:
        for a in v.get("affected") or []:
            pkg = a.get("package") or {}
            if pkg.get("name", "").lower() != name.lower() and not (pkg.get("purl") or "").endswith(f"/{name}"):
                continue
            for r in a.get("ranges") or []:
                fixed += [e["fixed"] for e in r.get("events") or [] if "fixed" in e]
    return sorted(set(fixed))


def osv_findings(purls: Iterable[str], client: OsvClient, location: str = "sbom") -> list[Finding]:
    purls = sorted(set(purls))
    hits = client.querybatch(purls)
    findings = []
    for purl in purls:
        ids = list(dict.fromkeys(hits.get(purl) or []))
        if not ids:
            continue
        kind, name, version = parse_purl(purl)
        details = {vid: client.vuln(vid) for vid in ids}
        for group in _groups(ids, details):
            all_ids = sorted({d["id"] for d in group} | {a for d in group for a in d.get("aliases") or []})
            primary = next((i for i in all_ids if i.startswith("GHSA-")), None) or \
                next((i for i in all_ids if i.startswith("CVE-")), all_ids[0])
            severity, why = osv_severity(group)
            fixed = _fixed_versions(group, kind, name)
            lead = next((d for d in group if d["id"] == primary), group[0])
            title = lead.get("summary") or (lead.get("details") or primary).split("\n")[0][:150]
            findings.append(Finding(
                source="osv",
                rule_id=primary,
                title=f"{title} ({name} {version})",
                severity=severity,
                resource=f"{name}@{version}",
                location=location,
                category="sca",
                description=(lead.get("details") or "")[:2000],
                remediation=(f"Upgrade {name} to {fixed[0]}" if len(fixed) == 1 else
                             f"Upgrade {name} to a fixed version ({', '.join(fixed)})" if fixed else
                             "No fixed version published yet: mitigate or replace the package"),
                cves=[i for i in all_ids if i.startswith("CVE-")],
                cwes=sorted({c for d in group for c in (d.get("database_specific") or {}).get("cwe_ids") or []}),
                references=[r["url"] for r in (lead.get("references") or [])[:3] if r.get("url")],
                fix_available=bool(fixed),
                tags=[f"ecosystem:{kind}"],
                raw={"purl": purl, "ids": all_ids, "severity_source": why},
            ))
    return findings


def _version_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v))


def upgrade_plan(findings: list[Finding]) -> dict[str, dict]:
    """Per package: the smallest version that fixes every advisory with a single fixed version known."""
    plan: dict[str, dict] = {}
    for f in findings:
        if f.source != "osv":
            continue
        name = f.resource.rsplit("@", 1)[0]
        entry = plan.setdefault(f.resource, {"package": name, "advisories": 0, "target": "", "unfixed": 0})
        entry["advisories"] += 1
        m = re.match(rf"Upgrade {re.escape(name)} to (\S+)$", f.remediation)
        if m:
            if not entry["target"] or _version_key(m.group(1)) > _version_key(entry["target"]):
                entry["target"] = m.group(1)
        else:
            entry["unfixed"] += 1
    return plan


# ---------------------------------------------------------------- threat-intel changes on open findings
def intel_changes(old, new, findings: list[Finding]) -> list[dict]:
    """Events for open findings whose CVE entered KEV, whose EPSS crossed a threshold (0.1, 0.5), or that got a
    weaponized public exploit (a Metasploit exploit module) since the last update."""
    events: dict[tuple[str, str], dict] = {}
    compare_exploits = bool(old.exploits)   # the first exploit download is not "news"
    for f in findings:
        for cve in f.cves:
            if compare_exploits and new.exploit([cve])[0] == "mature" and old.exploit([cve])[0] != "mature":
                ev = events.setdefault((cve, "exploit"), {"cve": cve, "change": "exploit", "before": old.exploit([cve])[0],
                                                          "after": new.exploit([cve])[1], "findings": []})
                ev["findings"].append(f.fingerprint)
            if cve in new.kev and cve not in old.kev:
                ev = events.setdefault((cve, "kev"), {"cve": cve, "change": "kev", "before": False, "after": True,
                                                      "findings": []})
                ev["findings"].append(f.fingerprint)
            before, after = old.epss.get(cve, 0.0), new.epss.get(cve, 0.0)
            crossed = [t for t in EPSS_THRESHOLDS if before < t <= after]
            if crossed:
                ev = events.setdefault((cve, "epss"), {"cve": cve, "change": "epss", "before": round(before, 4),
                                                       "after": round(after, 4), "threshold": max(crossed),
                                                       "findings": []})
                ev["findings"].append(f.fingerprint)
    order = {"kev": 0, "exploit": 1, "epss": 2}
    return sorted(events.values(), key=lambda e: (order[e["change"]],
                                                  -float(e["after"]) if e["change"] == "epss" else 0, e["cve"]))


def update_intel(intel_dir, kb, notifier=None, exploits: bool = True, nvd: bool = False, ghsa: bool = False) -> dict:
    """Download KEV, score the open findings' CVEs with EPSS, refresh the public exploit index (Metasploit,
    Exploit-DB, nuclei) and optionally the CVE records (NVD) and GitHub advisories, and report what changed for the
    open findings.

    Returns {"kev": n, "epss": n, "exploits": {source: n}, "nvd": n, "ghsa": n, "first_time": bool, "events": [...],
    "slack": [...]}. Events are logged in the knowledge base and sent with ``notifier`` (a NotifyAgent) when given."""
    from aisec.core import feeds
    from aisec.core.intel import ThreatIntel, update_epss, update_kev

    before = ThreatIntel.load(intel_dir)
    kev = update_kev(intel_dir)
    # VEX "not affected" findings too: a CVE that enters KEV is reported whatever the statement says
    open_findings = kb.open_findings(statuses=("open", "vex-not-affected"))
    cves = {c for f in open_findings for c in f.cves}
    epss = update_epss(intel_dir, cves) if cves else 0
    extra: dict = {"exploits": {}, "nvd": 0, "ghsa": 0}
    if exploits:
        extra["exploits"] = feeds.update_exploits(intel_dir)
    if nvd and cves:
        extra["nvd"] = feeds.update_nvd(intel_dir, cves)
    if ghsa:
        try:
            extra["ghsa"] = feeds.update_ghsa(intel_dir)
        except requests.RequestException as exc:
            log.warning("GitHub advisories not updated: %s", exc)
    first_time = not before.kev and not before.epss  # first download: everything would look "new"
    events = [] if first_time else intel_changes(before, ThreatIntel.load(intel_dir), open_findings)
    sent = []
    if events:
        kb.log(None, "research", "intel-changes", {"events": events})
        if notifier is not None:
            titles = {f.fingerprint: f.title for f in open_findings}
            sent = notifier.send(notifier.intel_messages(events, titles))
    return {"kev": kev, "epss": epss, **extra, "first_time": first_time, "events": events, "slack": sent}


def intel_summary(result: dict, titles: dict[str, str]) -> str:
    """Markdown summary of an intel update, for the daily run's job summary and issue (no secret, no raw data)."""
    from aisec.core.sanitize import md_inline as markdown

    lines = ["## Threat intelligence update", "",
             f"- CISA KEV: {result.get('kev', 0)} known exploited CVEs",
             f"- EPSS: {result.get('epss', 0)} CVEs of open findings scored"]
    for source, n in (result.get("exploits") or {}).items():
        lines.append(f"- public exploits from {source}: " + (f"{n} CVEs" if n >= 0 else "not updated (previous kept)"))
    if result.get("nvd"):
        lines.append(f"- NVD: {result['nvd']} new CVE record(s)")
    if result.get("ghsa"):
        lines.append(f"- GitHub advisories: {result['ghsa']} read")
    events = result.get("events") or []
    if not events:
        lines += ["", "No change for open findings: no CVE entered KEV, got a weaponized exploit or crossed an EPSS "
                      "threshold." if not result.get("first_time") else "First download: nothing to compare yet."]
        return "\n".join(lines) + "\n"
    what = {"kev": "now exploited in the wild (CISA KEV)", "exploit": "weaponized public exploit",
            "epss": "exploitation likely (EPSS)"}
    lines += ["", f"### {len(events)} change(s) on open findings", "", "| CVE | Change | Findings | Example |",
              "|---|---|---|---|"]
    for e in events:
        detail = what[e["change"]]
        if e["change"] == "epss":
            detail += f" {e['before']} -> {e['after']}"
        elif e["change"] == "exploit":
            detail += f": {e['after']}"
        example = titles.get(e["findings"][0], "") if e["findings"] else ""
        lines.append(f"| {markdown(e['cve'])} | {markdown(detail)} | {len(e['findings'])} | {markdown(example[:100])} |")
    lines += ["", "Re-run `aisec run` (or let `aisec watch` do it) to re-prioritize with the new intel."]
    return "\n".join(lines) + "\n"


@register("intel", keys={"exploits", "nvd", "ghsa"}, records_output=False)
def scheduled(spec: dict, ctx: Context) -> None:
    """``intel``: CISA KEV + EPSS, public exploits (``exploits: false`` to skip), CVE records (``nvd: true``) and
    GitHub advisories (``ghsa: true``); alerts on open findings whose risk changed. Nothing to ingest."""
    result = update_intel(ctx.intel_dir, ctx.kb, ctx.notifier, exploits=spec.get("exploits", True),
                          nvd=bool(spec.get("nvd")), ghsa=bool(spec.get("ghsa")))
    ctx.kb.log(None, "collector", f"{ctx.name}:intel", {"kev": result["kev"], "events": len(result["events"])})
    return None
