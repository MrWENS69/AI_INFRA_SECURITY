"""Prowler output parser (OCSF JSON from v4/v5, legacy JSON from v3)."""
from __future__ import annotations

import re
from typing import Any

from aisec.core.models import Finding, Severity

PUBLIC_HINTS = ("public", "internet", "0.0.0.0", "open_to_world", "exposed", "anonymous", "allusers")

CATEGORY_HINTS = [
    ("iam", ("iam_", "_iam", "mfa", "root", "privilege", "access_key", "password", "sso", "entra", "rbac")),
    ("network", ("securitygroup", "security_group", "_sg_", "nsg", "firewall", "vpc", "network", "ingress", "port")),
    ("data", ("s3_", "bucket", "storage", "rds_", "snapshot", "backup", "encrypt", "kms", "database", "sql")),
    ("secrets", ("secret", "credential", "token", "key_vault")),
    ("logging", ("cloudtrail", "logging", "log_", "monitor", "guardduty", "defender", "audit")),
    ("compute", ("ec2_", "instance", "vm_", "imds", "lambda", "function", "compute_")),
    ("k8s", ("eks_", "aks_", "gke_", "kubernetes", "apiserver", "kubelet", "etcd", "pod")),
    ("ai", ("bedrock", "sagemaker", "vertex", "openai", "ai_", "ml_")),
]


def detect(data: Any) -> bool:
    item = _first(data)
    if not isinstance(item, dict):
        return False
    if "finding_info" in item and ("status_code" in item or "metadata" in item):
        return True  # OCSF
    if "CheckID" in item or "check_id" in item and "status" in item:
        return True  # legacy
    return False


def _first(data: Any) -> Any:
    if isinstance(data, list):
        return data[0] if data else None
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return data["findings"][0] if data["findings"] else None
    return data


def _items(data: Any) -> list[dict]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return data["findings"]
    return [data] if isinstance(data, dict) else []


def guess_category(check_id: str, title: str = "") -> str:
    text = f"{check_id} {title}".lower()
    for category, hints in CATEGORY_HINTS:
        if any(h in text for h in hints):
            return category
    return "config"


def is_public(*texts: str) -> bool:
    text = " ".join(t for t in texts if t).lower()
    return any(h in text for h in PUBLIC_HINTS)


def parse(data: Any) -> list[Finding]:
    findings = []
    for item in _items(data):
        if "finding_info" in item:
            f = _parse_ocsf(item)
        else:
            f = _parse_legacy(item)
        if f is not None:
            findings.append(f)
    return findings


def _parse_ocsf(item: dict) -> Finding | None:
    status = str(item.get("status_code", "")).upper()
    if status and status != "FAIL":
        return None
    info = item.get("finding_info", {}) or {}
    meta = item.get("metadata", {}) or {}
    resources = item.get("resources") or [{}]
    res = resources[0] or {}
    product = str(((meta.get("product") or {}).get("name")) or "Prowler")
    analytic = info.get("analytic") or {}
    # Prowler puts its check id in metadata.event_code; other OCSF producers (aisec itself, Security Lake sources)
    # name the rule in finding_info.analytic
    check_id = meta.get("event_code") or analytic.get("uid") or analytic.get("name") or info.get("uid", "unknown")
    title = info.get("title") or check_id
    source = "prowler" if product.lower() == "prowler" else f"ocsf:{re.sub(r'[^a-z0-9._-]+', '-', product.lower())}"
    types = [t for t in info.get("types") or [] if isinstance(t, str)]
    unmapped = item.get("unmapped") if isinstance(item.get("unmapped"), dict) else {}
    remediation = item.get("remediation", {}) or {}
    where = item.get("cloud") if isinstance(item.get("cloud"), dict) else {}
    account = where.get("account") if isinstance(where.get("account"), dict) else {}
    desc = info.get("desc") or item.get("status_detail") or ""
    risk = item.get("risk_details") or ""
    return Finding(
        source=source,
        rule_id=str(check_id),
        title=str(title),
        severity=Severity.parse(item.get("severity")),
        resource=str(res.get("uid") or res.get("name") or "unknown"),
        # another aisec writes its own location in unmapped: the region alone would be a different place
        location=str((source != "prowler" and unmapped.get("location")) or res.get("region") or where.get("region")
                     or ""),
        category=types[0] if source != "prowler" and types else guess_category(str(check_id), str(title)),
        cves=[str(v["cve"]["uid"]) for v in item.get("vulnerabilities") or []
              if isinstance(v, dict) and isinstance(v.get("cve"), dict) and v["cve"].get("uid")],
        description=" ".join(x for x in [desc, risk] if x).strip(),
        remediation=str(remediation.get("desc") or ""),
        cloud=str(where.get("provider") or "").lower(),
        account=str(account.get("uid") or ""),
        references=list(remediation.get("references") or []),
        evidence=str(item.get("status_detail") or ""),
        public=is_public(str(check_id), str(title), str(item.get("status_detail", ""))),
        raw=item,
    )


def _parse_legacy(item: dict) -> Finding | None:
    status = str(item.get("Status") or item.get("status") or "").upper()
    if status and status != "FAIL":
        return None
    check_id = item.get("CheckID") or item.get("check_id") or "unknown"
    title = item.get("CheckTitle") or item.get("check_title") or check_id
    rec = ((item.get("Remediation") or {}).get("Recommendation") or {})
    return Finding(
        source="prowler",
        rule_id=str(check_id),
        title=str(title),
        severity=Severity.parse(item.get("Severity") or item.get("severity")),
        resource=str(item.get("ResourceArn") or item.get("ResourceId") or item.get("resource_id") or "unknown"),
        location=str(item.get("Region") or item.get("region") or ""),
        category=guess_category(str(check_id), str(title)),
        description=str(item.get("Description") or item.get("Risk") or ""),
        remediation=str(rec.get("Text") or ""),
        cloud=str(item.get("Provider") or "aws").lower(),
        account=str(item.get("AccountId") or ""),
        references=[rec["Url"]] if rec.get("Url") else [],
        evidence=str(item.get("StatusExtended") or item.get("status_extended") or ""),
        public=is_public(str(check_id), str(title), str(item.get("StatusExtended", ""))),
        raw=item,
    )
