"""aisec findings as OCSF 1.10.0 Detection Findings (class 2004), for SIEMs and security data lakes.

One event per finding of a cycle (``out/findings-run*.json``). The aisec fingerprint becomes ``finding_info.uid``,
so the same finding keeps the same id from one export to the next. Findings on a cloud resource carry the cloud
profile (provider, account, region), and findings in a file carry the file as evidence. Raw scanner data is not
exported.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from aisec import __version__
from aisec.core.models import Severity
from aisec.core.targets import read_findings
from aisec.exports.sarif import FILE_SOURCES, named_places

OCSF_VERSION = "1.10.0"
CLASS_UID, CATEGORY_UID, ACTIVITY_CREATE = 2004, 2, 1
SEVERITY = {"info": (1, "Informational"), "low": (2, "Low"), "medium": (3, "Medium"), "high": (4, "High"),
            "critical": (5, "Critical")}
RISK_LEVEL = {"P0": (4, "Critical"), "P1": (3, "High"), "P2": (2, "Medium"), "P3": (1, "Low")}
PROVIDERS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
ACCOUNT_TYPE = {"aws": (10, "AWS Account"), "azure": (13, "Azure Subscription"), "gcp": (11, "GCP Project")}
REGION_SOURCES = {"prowler", "custodian"}       # the location of what they find is the region, in any cloud
# How aisec and the scanners it reads name what they looked at, "mcp-server:billing" or "k8s Pod shop/web"
_KIND = re.compile(r"^(mcp-server|mcp-tool|mcp-prompt|mcp-config|agent-settings|llm-caller|garak-target|hf-model|"
                   r"hf-dataset|workflow):|^(k8s \w+|github repo|host|pod|container|node|site|bucket|secret store|secret) ")
_PACKAGE = re.compile(r"^(@[\w.-]+/)?[\w.+:/-]+@v?\d[\w.+:~-]*$")        # lodash@4.17.15, @scope/name@1.2.3
# The scanners that also find things in files, next to those that find nothing else (sarif.FILE_SOURCES)
MAY_NAME_FILE = FILE_SOURCES | {"checkov", "shellcheck", "snyk", "trivy", "trufflehog"}
_FILE_NAME = re.compile(r"^(\.?[\w@+-][\w@+ .-]*\.\w+|\.\w[\w.-]*|(Docker|Container|Jenkins|Make)file)$")
_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
# For OpenSearch and Elasticsearch. Left to guess, both keep ``time`` as a number: "the last 24 hours" is an error, and
# a dashboard finds no date to sort by. The lists stay plain objects: as ``nested`` ones, a search or a Sigma rule on
# ``resources.type`` finds nothing (measured), and an event of aisec has one resource, so nothing can be mixed up.
INDEX_TEMPLATE = {
    "index_patterns": ["aisec-findings*"], "priority": 200,
    "template": {"mappings": {"properties": {"time": {"type": "date", "format": "epoch_millis"},
                                             "@timestamp": {"type": "alias", "path": "time"}}}},
    "_meta": {"description": f"aisec findings as OCSF {OCSF_VERSION} Detection Findings"}}
PRODUCT = {"name": "aisec", "vendor_name": "aisec", "version": __version__,
           "url_string": "https://github.com/MrWENS69/AI_INFRA_SECURITY"}


def _arn(text: str) -> dict:
    parts = text.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        return {"partition": parts[1], "service": parts[2], "region": parts[3], "account": parts[4]}
    return {}


def _cloud(f: dict) -> dict | None:
    kind = str(f.get("cloud", "")).lower()
    if kind not in PROVIDERS:
        return None
    resource, location = str(f.get("resource") or ""), str(f.get("location") or "")
    arn = _arn(resource)
    cloud: dict = {"provider": PROVIDERS[kind]}
    # the account the source names, then the one the ARN carries (a bucket's carries none)
    account = f.get("account") or arn.get("account") or ""
    if not account and kind == "aws":           # a finding recorded before aisec kept the account
        account = next(iter(re.findall(r"\b(\d{12})\b", f"{resource} {location}")), "")
    if account:
        cloud["account"] = {"uid": str(account), "type_id": ACCOUNT_TYPE[kind][0], "type": ACCOUNT_TYPE[kind][1]}
    region = arn.get("region") or next((part for part in location.split("/") if _REGION.match(part)), "")
    if not region and f.get("source") in REGION_SOURCES:
        region = location                       # "global" for a service that has no region, "europe-west1", "westeurope"
    if region:
        cloud["region"] = region
    if arn.get("partition"):
        cloud["cloud_partition"] = arn["partition"]
    return cloud


def _file(f: dict) -> dict | None:
    """The file a finding is in, by what the scanner wrote: the export may run where the files are not."""
    source = str(f.get("source") or "")
    if source not in MAY_NAME_FILE and not source.startswith("sarif:"):
        return None
    where = re.sub(r" \(commit \w+\)$", "", str(f.get("location") or ""))      # TruffleHog, in a git history
    resource = str(f.get("resource") or "")
    for path, _ in named_places({"location": where, "resource": "" if _PACKAGE.match(resource) else resource}):
        name = re.split(r"[/\\]", path)[-1]
        # Trivy writes "Node.js" for the packages of an image, and "name (debian 12.5)" for the image
        if _FILE_NAME.match(name) and "://" not in path and path != "Node.js":
            return {"name": name, "path": path, "type_id": 1, "type": "Regular File"}
    return None


def _resource(f: dict, file: dict | None) -> dict | None:
    uid = str(f.get("resource") or "").strip()
    if not uid:
        return None
    arn = _arn(uid)
    out = {"uid": uid, "name": re.split(r"[/:]", uid.rstrip("/"))[-1] or uid}
    kind = _KIND.match(uid)
    if arn:
        out["type"] = f"AWS {arn['service']}"
        out["cloud_partition"] = arn["partition"]
    elif kind:
        out["type"] = kind[1] or kind[2]
    elif file and file["path"] == uid:
        out["type"] = "file"
    elif _PACKAGE.match(uid):
        out["type"] = "package"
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
    file = _file(f)
    if file:
        event["evidences"] = [{"file": file}]
    resource = _resource(f, file)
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
        Path(out).write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events), encoding="utf-8")
    else:
        Path(out).write_text(json.dumps(events, indent=1), encoding="utf-8")
    return events
