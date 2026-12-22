"""Findings -> GitLab SAST report (``gl-sast-report.json``, schema 15.2.5), for GitLab's security dashboards and merge
request widget, which do not read SARIF.

Like the SARIF export, only findings that point at a file of the repository are exported (GitLab shows a SAST
vulnerability at a file and a line). Identifiers: the aisec rule first (GitLab's primary identifier), then CVE, CWE,
OWASP and MITRE ATLAS ids. Ids are stable UUIDs derived from the aisec fingerprint, so a vulnerability keeps its
history across pipelines.

    aisec export gitlab-sast --out gl-sast-report.json     # in a job: artifacts: reports: sast: gl-sast-report.json
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from aisec import __version__
from aisec.core.models import Severity
from aisec.core.targets import read_findings
from aisec.exports.sarif import _file_location

SCHEMA_VERSION = "15.2.5"
SCHEMA_URL = ("https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/"
              f"v{SCHEMA_VERSION}/dist/sast-report-format.json")
SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
_NAMESPACE = uuid.UUID("6f8f57f3-0c1b-4a2f-9e43-2f1d7a9c5b10")  # aisec's namespace for stable vulnerability ids
_TOOL = {"id": "aisec", "name": "aisec", "url": "https://github.com/MrWENS69/AI_INFRA_SECURITY",
         "vendor": {"name": "aisec"}}


def _identifiers(f: dict) -> list[dict]:
    rule = str(f.get("rule_id") or "aisec")
    ids = [{"type": "aisec_rule", "name": f"aisec {rule}"[:255], "value": rule[:255]}]
    for cve in f.get("cves") or []:
        ids.append({"type": "cve", "name": cve, "value": cve, "url": f"https://nvd.nist.gov/vuln/detail/{cve}"})
    for cwe in f.get("cwes") or []:
        num = re.sub(r"\D", "", str(cwe).split(":")[0])
        if num:
            ids.append({"type": "cwe", "name": f"CWE-{num}", "value": num,
                        "url": f"https://cwe.mitre.org/data/definitions/{num}.html"})
    for tag in map(str, f.get("tags") or []):
        if tag.startswith("owasp-"):
            ids.append({"type": "owasp", "name": f"OWASP {tag[6:].upper()}", "value": tag[6:].upper()})
        elif tag.startswith("atlas-"):
            tid = tag[6:].upper()
            ids.append({"type": "mitre_atlas", "name": f"MITRE ATLAS {tid}", "value": tid,
                        "url": f"https://atlas.mitre.org/techniques/{tid}"})
    return ids


def to_gitlab_sast(findings: list[dict], root: str | Path = ".", started: datetime | None = None) -> dict:
    root = Path(root)
    vulns = []
    for f in findings:
        where = _file_location(f, root)
        if where is None:
            continue
        sev = str(f.get("severity", "medium")).lower()
        vuln = {
            "id": str(uuid.uuid5(_NAMESPACE, str(f.get("fingerprint") or f"{f.get('rule_id')}|{where}"))),
            "name": str(f.get("title") or f.get("rule_id") or "aisec finding")[:255],
            "description": str(f.get("description") or f.get("title") or "")[:15000],
            "severity": SEVERITY.get(sev, "Unknown"),
            "identifiers": _identifiers(f),
            "location": {"file": where[0], "start_line": max(1, where[1])},
        }
        if f.get("remediation"):
            vuln["solution"] = str(f["remediation"])[:7000]
        links = [{"url": str(r)} for r in f.get("references") or [] if re.match(r"^(https?|ftp)://.+", str(r))]
        if links:
            vuln["links"] = links
        vulns.append(vuln)
    now = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S"
    tool = {**_TOOL, "version": __version__}
    return {"version": SCHEMA_VERSION, "schema": SCHEMA_URL,
            "scan": {"analyzer": tool, "scanner": tool, "type": "sast", "status": "success",
                     "start_time": (started or now).strftime(fmt), "end_time": now.strftime(fmt)},
            "vulnerabilities": vulns}


def export(findings_file: str | Path, out: str | Path, root: str | Path = ".", min_severity: str = "low",
           this_run_only: bool = False) -> dict:
    found = read_findings(findings_file, still_open=not this_run_only)     # with the ones still open (#386)
    floor = Severity.parse(min_severity)
    report = to_gitlab_sast([f for f in found if Severity.parse(f.get("severity")) >= floor], root)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(report, indent=1))
    return report
