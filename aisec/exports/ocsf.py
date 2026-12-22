"""aisec findings as OCSF 1.10.0 Detection Findings (class 2004), for SIEMs and security data lakes.

One event per finding of a cycle (``out/findings-run*.json``). The aisec fingerprint becomes ``finding_info.uid``,
so the same finding keeps the same id from one export to the next. Findings on a cloud resource carry the cloud
profile (provider, account, region). Raw scanner data is not exported.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from aisec import __version__
from aisec.core.models import Severity
from aisec.core.targets import read_findings

OCSF_VERSION = "1.10.0"
CLASS_UID, CATEGORY_UID, ACTIVITY_CREATE = 2004, 2, 1
SEVERITY = {"info": (1, "Informational"), "low": (2, "Low"), "medium": (3, "Medium"), "high": (4, "High"),
            "critical": (5, "Critical")}
RISK_LEVEL = {"P0": (4, "Critical"), "P1": (3, "High"), "P2": (2, "Medium"), "P3": (1, "Low")}
PROVIDERS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
PRODUCT = {"name": "aisec", "vendor_name": "aisec", "version": __version__,
           "url_string": "https://github.com/MrWENS69/AI_INFRA_SECURITY"}


def _arn(text: str) -> dict:
    parts = text.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        return {"partition": parts[1], "service": parts[2], "region": parts[3], "account": parts[4]}
    return {}


def _cloud(f: dict) -> dict | None:
    provider = PROVIDERS.get(str(f.get("cloud", "")).lower())
    if not provider:
        return None
    arn = _arn(str(f.get("resource", "")))
    cloud: dict = {"provider": provider}
    account = arn.get("account") or next(iter(re.findall(r"\b(\d{12})\b", f"{f.get('resource', '')} "
                                                                           f"{f.get('location', '')}")), "")
    if account:
        cloud["account"] = {"uid": account}
    region = arn.get("region") or (f.get("location") if _REGION.match(str(f.get("location", ""))) else "")
    if region:
        cloud["region"] = region
    if arn.get("partition"):
        cloud["cloud_partition"] = arn["partition"]
    return cloud


def _resource(f: dict) -> dict | None:
    uid = str(f.get("resource") or "").strip()
    if not uid:
        return None
    arn = _arn(uid)
    out = {"uid": uid, "name": re.split(r"[/:]", uid.rstrip("/"))[-1] or uid}
    if arn:
        out["type"] = f"AWS {arn['service']}"
        out["cloud_partition"] = arn["partition"]
    elif re.match(r"^[\w./-]+\.\w+$", uid) and str(f.get("location", "")).startswith(uid):
        out["type"] = "file"
    return out


def _taxonomy_types(tags: list) -> list[str]:
    out = []
    for tag in map(str, tags):
        if tag.startswith("owasp-"):
            out.append("OWASP-" + tag[6:].upper())
        elif tag.startswith("atlas-"):
            out.append("MITRE-ATLAS-" + tag[6:].upper())
    return out


def to_event(f: dict, time_ms: int) -> dict:
    sev_id, sev = SEVERITY.get(str(f.get("severity", "")).lower(), (0, "Unknown"))
    event: dict = {
        "activity_id": ACTIVITY_CREATE, "activity_name": "Create",
        "category_uid": CATEGORY_UID, "category_name": "Findings",
        "class_uid": CLASS_UID, "class_name": "Detection Finding",
        "type_uid": CLASS_UID * 100 + ACTIVITY_CREATE, "type_name": "Detection Finding: Create",
        "severity_id": sev_id, "severity": sev,
        "status_id": 1, "status": "New",
        "time": time_ms,
        "message": str(f.get("title", ""))[:1000],
        "metadata": {"product": PRODUCT, "version": OCSF_VERSION},
        "finding_info": {
            "uid": f.get("fingerprint", ""), "title": str(f.get("title", ""))[:1000],
            "desc": str(f.get("description", ""))[:8000],
            # category, then the AI taxonomy ids: "OWASP-LLM01", "OWASP-ASI02", "MITRE-ATLAS-AML.T0051.001"
            "types": [t for t in [f.get("category")] if t] + _taxonomy_types(f.get("tags") or []),
            "data_sources": [s for s in [f.get("source")] if s],
            "analytic": {"uid": f.get("rule_id", ""), "name": f.get("rule_id", ""), "type_id": 1, "type": "Rule"},
        },
    }
    if f.get("references"):
        event["finding_info"]["src_url"] = str(f["references"][0])
    resource = _resource(f)
    if resource:
        event["resources"] = [resource]
    if f.get("remediation"):
        event["remediation"] = {"desc": str(f["remediation"])[:8000], **(
            {"references": [str(r) for r in f["references"]]} if f.get("references") else {})}
    if f.get("cves"):
        event["vulnerabilities"] = [{"cve": {"uid": c}, **({"is_fix_available": bool(f["fix_available"])}
                                                           if f.get("fix_available") is not None else {})}
                                    for c in f["cves"]]
    if f.get("score") is not None:
        event["risk_score"] = int(f["score"])
    if f.get("priority") in RISK_LEVEL:
        event["risk_level_id"], event["risk_level"] = RISK_LEVEL[f["priority"]]
        event["is_alert"] = f["priority"] in ("P0", "P1")
    cloud = _cloud(f)
    if cloud:
        event["cloud"] = cloud
        event["metadata"]["profiles"] = ["cloud"]
    event["unmapped"] = {k: f[k] for k in ("location", "priority", "reasons", "tags", "public", "exploit_maturity",
                                           "not_read_again", "last_run", "origin")     # the last three: #386
                         if f.get(k) not in (None, "", [])}
    return event


def export(findings_file: str | Path, out: str | Path, min_severity: str = "info", ndjson: bool = False,
           this_run_only: bool = False) -> list[dict]:
    path = Path(findings_file)
    findings = read_findings(path, bare_list=True, still_open=not this_run_only)   # with the ones still open (#386)
    floor = Severity.parse(min_severity)
    time_ms = int(path.stat().st_mtime * 1000)   # when the cycle wrote its findings
    events = [to_event(f, time_ms) for f in findings if Severity.parse(f.get("severity")) >= floor]
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    if ndjson:
        Path(out).write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
    else:
        Path(out).write_text(json.dumps(events, indent=1))
    return events
