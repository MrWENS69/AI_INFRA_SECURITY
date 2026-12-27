"""OSV.dev: advisories for package coordinates (purl), CVSS v3 base scores and severities.

Used by the SBOM research (``aisec.collectors.images``) and by the CMS advisory lookup (``aisec.collectors.web``).
Only package coordinates leave the machine, sent to api.osv.dev.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote

import requests

from aisec.core.ai_packages import ai_category
from aisec.core.models import Finding, Severity

OSV_API = "https://api.osv.dev/v1"
GHSA_SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
                 "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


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

    def _batch(self, queries: list[dict]) -> list[list[str]]:
        """Advisory ids for each query, in order (1000 queries per call, every result page followed)."""
        out: list[list[str]] = [[] for _ in queries]
        for start in range(0, len(queries), 1000):
            pending = list(enumerate(queries[start:start + 1000], start))
            while pending:
                resp = self.session.post(f"{OSV_API}/querybatch", json={"queries": [q for _, q in pending]},
                                         timeout=self.timeout)
                resp.raise_for_status()
                again = []
                for (i, q), r in zip(pending, resp.json().get("results", [])):
                    out[i].extend(v["id"] for v in r.get("vulns") or [])
                    if r.get("next_page_token"):
                        again.append((i, {**q, "page_token": r["next_page_token"]}))
                pending = again
        return out

    def querybatch(self, purls: list[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for purl, ids in zip(purls, self._batch([{"package": {"purl": p}} for p in purls])):
            out.setdefault(purl, []).extend(ids)
        return out

    def querybatch_packages(self, ecosystem: str, packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
        """Advisory ids of (name, version) pairs in one ecosystem, e.g. source packages of ``Debian:12``."""
        queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version} for name, version in packages]
        return {pkg: ids for pkg, ids in zip(packages, self._batch(queries)) if ids}

    def vuln(self, vid: str) -> dict:
        path = self.cache / f"{re.sub(r'[^A-Za-z0-9._-]', '_', vid)}.json" if self.cache else None
        if path and path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        resp = self.session.get(f"{OSV_API}/vulns/{vid}", timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        return data


# What tells, in a real advisory, that the release itself is the attack and not a flaw in it. OSV has no field for
# it. Read on real records:
# - an id of the malicious packages database (MAL-2024-10573 fabrice, MAL-2024-11518 aiocpa, MAL-2025-20690
#   flatmap-stream): packages published to do harm;
# - CWE-506, embedded malicious code (GHSA-mh6f-8j2x-4483, event-stream 3.3.6);
# - or words, for a legitimate package that was taken over: "Embedded Malicious Code in ctx" (GHSA-67r3-h899-9w95),
#   "was taken over [...] and replaced with a malicious project" (PYSEC-2022-199), "contained malicious crypto miner
#   software" (PYSEC-2024-154, ultralytics 8.3.41), "is considered malicious".
# "malicious code", "malware" and "supply chain attack" are not among the words: advisories of ordinary
# vulnerabilities say them too (8 of 451 advisories of ten packages, measured).
MALICIOUS_CWE = "CWE-506"
MALICIOUS_WORDS = re.compile(r"embedded malicious code|contain(?:s|ed) malicious|(?:is|are) considered malicious|"
                             r"was taken over|replaced with a malicious", re.I)


def malicious_release(group: list[dict]) -> str:
    """Why these advisories say the release itself is malicious, or "" when they describe a flaw."""
    for d in group:
        if any(str(i).startswith("MAL-") for i in [d.get("id"), *(d.get("aliases") or [])]):
            return "it is in the malicious packages database"
        if MALICIOUS_CWE in ((d.get("database_specific") or {}).get("cwe_ids") or []):
            return f"its advisory carries {MALICIOUS_CWE} (embedded malicious code)"
        said = MALICIOUS_WORDS.search(f"{d.get('summary') or ''}\n{d.get('details') or ''}")
        if said:
            return f'its advisory says "{said.group(0)}"'
    return ""


def malicious_records(purls: Iterable[str], client: OsvClient) -> dict[str, list[dict]]:
    """purl -> the advisories that say the release itself is malicious, as ``{"ids", "sign", "summary"}``. A purl with
    a version asks for that release; one without asks for every advisory of the package."""
    purls = sorted(set(purls))
    hits = client.querybatch(purls)
    out: dict[str, list[dict]] = {}
    for purl in purls:
        ids = list(dict.fromkeys(hits.get(purl) or []))
        if not ids:
            continue
        details = {vid: client.vuln(vid) for vid in ids}
        for group in _groups(ids, details):
            sign = malicious_release(group)
            if sign:
                lead = group[0]
                out.setdefault(purl, []).append({
                    "ids": sorted({d["id"] for d in group}), "sign": sign,
                    "summary": (lead.get("summary") or (lead.get("details") or "").split("\n")[0])[:300]})
    return out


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
        groups = _groups(ids, details)
        flagged = [(g, why) for g in groups if (why := malicious_release(g))]
        if flagged:
            # one more finding, of its own kind: the advisories below read like flaws to patch, and this is not one
            ai = ai_category(kind, name) if kind in ("pypi", "npm") else None   # the table knows these two
            said = sorted({d["id"] for g, _ in flagged for d in g})
            lead = flagged[0][0][0]
            findings.append(Finding(
                source="osv", rule_id="ai-malicious-release" if ai else "malicious-release",
                title=f"{name} {version} is a release known as malicious ({', '.join(said[:3])})",
                severity=Severity.CRITICAL, resource=f"{name}@{version}", location=location, category="sca",
                description=(f"{name} {version}: {flagged[0][1]}. This is not a flaw to patch: the release itself "
                             "carries the adversary's code, which ran when the package was installed or imported. "
                             + (f"{name} is AI software ({ai}): what it could read includes models, data and the "
                                "keys of model providers. " if ai else "")
                             + ((lead.get("summary") or (lead.get("details") or "").split("\n")[0])[:300])),
                remediation=(f"Remove {name} {version} and install a release the advisory does not list. Treat every "
                             "machine and pipeline that installed it as compromised: rotate the credentials it could "
                             "read, and look at what it ran."),
                references=[r["url"] for r in (lead.get("references") or [])[:3] if r.get("url")],
                fix_available=True, tags=[f"ecosystem:{kind}", "malicious-release", *(("ai", "supply-chain") if ai else ())],
                raw={"purl": purl, "ids": said, "sign": flagged[0][1]}))
        for group in groups:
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
