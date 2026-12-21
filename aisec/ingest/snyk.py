"""Snyk Open Source ``snyk test --json`` parser (Snyk Code / IaC: use SARIF)."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

MATURITY = {"mature": "mature", "proof of concept": "poc", "functional": "mature", "high": "mature",
            "no known exploit": "none", "not defined": "", "unproven": "none"}


def detect(data: Any) -> bool:
    items = data if isinstance(data, list) else [data]
    return bool(items) and all(isinstance(i, dict) and "vulnerabilities" in i and (
        "packageManager" in i or "projectName" in i or "ok" in i) for i in items)


def parse(data: Any) -> list[Finding]:
    projects = data if isinstance(data, list) else [data]
    findings = []
    seen = set()
    for project in projects:
        target = project.get("displayTargetFile") or project.get("projectName") or "project"
        for v in project.get("vulnerabilities", []):
            pkg = f"{v.get('packageName', v.get('moduleName', '?'))}@{v.get('version', '?')}"
            key = (v.get("id"), pkg, target)
            if key in seen:  # Snyk repeats a vuln once per dependency path
                continue
            seen.add(key)
            ids = v.get("identifiers", {}) or {}
            fixed_in = v.get("fixedIn") or []
            maturity = MATURITY.get(str(v.get("exploit", "")).lower(), "")
            findings.append(Finding(
                source="snyk",
                rule_id=v.get("id", "unknown"),
                title=v.get("title", "Vulnerability"),
                severity=Severity.parse(v.get("severity")),
                resource=pkg,
                location=target,
                category="sca",
                description=(v.get("description") or "")[:2000],
                remediation=f"Upgrade to {', '.join(fixed_in)}" if fixed_in else "No fix available yet",
                cves=list(ids.get("CVE") or []),
                cwes=list(ids.get("CWE") or []),
                references=[r.get("url") for r in v.get("references", []) if isinstance(r, dict) and r.get("url")],
                fix_available=bool(fixed_in) or bool(v.get("isUpgradable") or v.get("isPatchable")),
                exploit_maturity=maturity,
                raw={k: v.get(k) for k in ("id", "cvssScore", "exploit", "from", "semver")},
            ))
    return findings
