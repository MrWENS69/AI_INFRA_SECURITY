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

import logging
import re

import requests

from aisec.collectors.base import Context, register
from aisec.core.models import Finding
from aisec.core.osv import (  # noqa: F401  (re-exported: the SBOM research's public names)
    GHSA_SEVERITY,
    OSV_API,
    OsvClient,
    cvss3_score,
    osv_findings,
    osv_severity,
    parse_purl,
)

log = logging.getLogger(__name__)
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
        if "malicious-release" in f.tags:    # not an advisory to upgrade past: the release itself is to be removed
            entry["malicious"] = True
            continue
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
        missed: list[str] = []
        extra["nvd"] = feeds.update_nvd(intel_dir, cves, failed=missed)
        extra["nvd_failed"] = len(missed)
    if ghsa:
        try:
            extra["ghsa"] = feeds.update_ghsa(intel_dir)
        except requests.RequestException as exc:
            log.warning("GitHub advisories not updated: %s", exc)
            extra["ghsa"] = -1      # as the exploit sources: not "0 read", which is an update that found nothing (#382)
    first_time = not before.kev and not before.epss  # first download: everything would look "new"
    events = [] if first_time else intel_changes(before, ThreatIntel.load(intel_dir), open_findings)
    sent = []
    if events:
        kb.log(None, "research", "intel-changes", {"events": events})
        if notifier is not None:
            titles = {f.fingerprint: f.title for f in open_findings}
            sent = notifier.send(notifier.intel_messages(events, titles))
    return {"kev": kev, "epss": epss, **extra, "first_time": first_time, "events": events, "slack": sent}


def not_updated(result: dict) -> list[str]:
    """The sources an intel update could not download: what they hold was not compared with the open findings, so
    "no change" does not cover them (#382). KEV and EPSS are not here: without them the update stops with an error."""
    out = [f"public exploits from {source}" for source, n in (result.get("exploits") or {}).items() if n < 0]
    if result.get("nvd_failed"):
        out.append(f"NVD ({result['nvd_failed']} CVE record(s) not fetched)")
    if (result.get("ghsa") or 0) < 0:
        out.append("GitHub advisories")
    if ((result.get("atlas") or {}).get("techniques") or 0) < 0:
        out.append("MITRE ATLAS")
    if ((result.get("ai_providers") or {}).get("hosts") or 0) < 0:
        out.append("the API names of model providers (models.dev)")
    return out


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
        lines.append("- GitHub advisories: " + (f"{result['ghsa']} read" if result["ghsa"] > 0 else
                                                "not updated (previous kept)"))
    providers = result.get("ai_providers") or {}
    if providers.get("hosts", 0) > 0:
        fresh = [markdown(host) for host in providers.get("new") or []]
        lines.append(f"- model providers: {providers['hosts']} API names"
                     + (f", {len(fresh)} new: {', '.join(fresh[:20])}" + (" ..." if len(fresh) > 20 else "") if fresh else ""))
    missing = not_updated(result)
    if missing:
        lines += ["", f"**Not updated: {', '.join(missing)}.** What they hold was not compared with the open "
                      "findings."]
    events = result.get("events") or []
    if not events:
        lines += ["", "No change for open findings: no CVE entered KEV, got a weaponized exploit or crossed an EPSS "
                      "threshold" + (" in what could be updated." if missing else ".")
                  if not result.get("first_time") else "First download: nothing to compare yet."]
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
    missing = not_updated(result)
    if missing:     # everything else was done; the run is not a clean one, and the always-on mode says so (#382)
        raise RuntimeError(f"not updated: {', '.join(missing)}")
    return None
