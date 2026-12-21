"""Trivy JSON output parser (fs, image, config/IaC, k8s; vulns, misconfigs, secrets)."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity


def detect(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("Results"), list) and (
        "SchemaVersion" in data or "ArtifactName" in data
    )


def parse(data: dict) -> list[Finding]:
    artifact = data.get("ArtifactName", "")
    is_image = data.get("ArtifactType") == "container_image"
    findings: list[Finding] = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", artifact)
        for v in result.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion") or ""
            vid = v.get("VulnerabilityID", "unknown")
            pkg = f"{v.get('PkgName', '?')}@{v.get('InstalledVersion', '?')}"
            findings.append(Finding(
                source="trivy",
                rule_id=vid,
                title=v.get("Title") or f"{vid} in {v.get('PkgName', '?')}",
                severity=Severity.parse(v.get("Severity")),
                resource=pkg,
                location=target,
                category="container" if is_image else "sca",
                description=(v.get("Description") or "")[:2000],
                remediation=f"Upgrade {v.get('PkgName')} to {fixed}" if fixed else "No fixed version yet: mitigate or replace the package",
                cves=[vid] if vid.startswith("CVE-") else [],
                cwes=list(v.get("CweIDs") or []),
                references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                fix_available=bool(fixed),
                raw=v,
            ))
        for m in result.get("Misconfigurations") or []:
            if str(m.get("Status", "FAIL")).upper() != "FAIL":
                continue
            line = ((m.get("CauseMetadata") or {}).get("StartLine")) or 0
            findings.append(Finding(
                source="trivy",
                rule_id=m.get("AVDID") or m.get("ID", "unknown"),
                title=m.get("Title", "Misconfiguration"),
                severity=Severity.parse(m.get("Severity")),
                resource=target,
                location=f"{target}:{line}",
                category="k8s" if result.get("Type") in ("kubernetes", "helm") else "iac",
                description=m.get("Description", ""),
                remediation=m.get("Resolution", ""),
                references=list(m.get("References") or []),
                evidence=m.get("Message", ""),
                raw=m,
            ))
        for s in result.get("Secrets") or []:
            findings.append(Finding(
                source="trivy",
                rule_id=s.get("RuleID", "secret"),
                title=s.get("Title", "Secret detected"),
                severity=Severity.parse(s.get("Severity"), Severity.HIGH),
                resource=target,
                location=f"{target}:{s.get('StartLine', 0)}",
                category="secrets",
                description=f"{s.get('Category', '')} secret committed in {target}",
                remediation="Revoke and rotate the secret, then remove it from the code and git history",
                evidence="(redacted)",
                raw={k: v for k, v in s.items() if k not in ("Match", "Code")},
            ))
    return findings
