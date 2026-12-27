"""Cloud Custodian output directory parser (``custodian run -s <dir>``): one finding per matched resource.

Layout written by c7n: ``<dir>/<policy-name>/resources.json`` + ``metadata.json`` (policy data, config with
region / account, dry-run flag). Severity and category come from the policy's ``metadata`` block when present
(``metadata: {severity: high, category: network}``), otherwise from the policy name.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from aisec.core.models import Finding, Severity

ID_KEYS = ("Arn", "SecurityGroupArn", "DBInstanceArn", "GroupId", "InstanceId", "DBInstanceIdentifier",
           "SnapshotId", "VolumeId", "RoleName", "UserName", "Name", "FunctionName", "id", "name", "account_id")
NAME_SEVERITY = [
    (r"s3-public|public-acl|shared|snapshot", Severity.CRITICAL),
    (r"internet|open|public|admin|mfa|cloudtrail|root", Severity.HIGH),
]
NAME_CATEGORY = [(r"sg-|nsg|firewall|ingress", "network"), (r"s3|bucket|rds|snapshot|storage|kms", "data"),
                 (r"iam|mfa|role|user|access-key", "iam"), (r"cloudtrail|logging", "logging"),
                 (r"ec2|imds|instance", "compute"), (r"bedrock|sagemaker|vertex", "ai")]


def is_custodian_dir(path: str | Path) -> bool:
    p = Path(path)
    return p.is_dir() and any((d / "metadata.json").exists() and (d / "resources.json").exists()
                              for d in p.iterdir() if d.is_dir())


def _resource_id(resource: dict) -> str:
    for key in ID_KEYS:
        if resource.get(key):
            return str(resource[key])
    return "unknown"


def _pick(table, name: str, default):
    return next((value for pattern, value in table if re.search(pattern, name)), default)


def parse_dir(path: str | Path) -> list[Finding]:
    findings = []
    for policy_dir in sorted(d for d in Path(path).iterdir() if d.is_dir()):
        meta_file, res_file = policy_dir / "metadata.json", policy_dir / "resources.json"
        if not (meta_file.exists() and res_file.exists()):
            continue
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        resources = json.loads(res_file.read_text(encoding="utf-8") or "[]")
        policy = meta.get("policy", {})
        name = policy.get("name", policy_dir.name)
        pmeta = policy.get("metadata") or {}
        cloud = str(policy.get("resource", "")).split(".")[0] or "aws"
        region = (meta.get("config") or {}).get("region", "")
        severity = Severity.parse(pmeta.get("severity"), _pick(NAME_SEVERITY, name, Severity.MEDIUM))
        for r in resources:
            rid = _resource_id(r)
            findings.append(Finding(
                source="custodian",
                rule_id=name,
                title=policy.get("description") or name.replace("-", " "),
                severity=severity,
                resource=rid,
                location=region,
                category=pmeta.get("category") or _pick(NAME_CATEGORY, name, "config"),
                description=f"Matched by Cloud Custodian policy {name} ({policy.get('resource')})"
                            f"{' in dry-run' if (meta.get('config') or {}).get('dryrun') else ''}.",
                cloud=cloud,
                account=str((meta.get("config") or {}).get("account_id") or meta.get("account_id") or ""),
                public=bool(re.search(r"internet|public|open|shared", name)),
                evidence=json.dumps({k: r[k] for k in list(r)[:8] if not str(k).startswith("c7n")}, default=str)[:800],
                validated=True,  # observed on the live (or lab) account, not inferred
                raw={"policy": policy, "region": region},
            ))
    return findings
