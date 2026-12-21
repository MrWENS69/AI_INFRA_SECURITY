"""Generic SARIF 2.1.0 parser (CodeQL, Checkov, Gitleaks, Snyk Code/IaC, Semgrep --sarif...)."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

LEVEL = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("runs"), list) and (
        "sarif" in str(data.get("$schema", "")).lower() or str(data.get("version", "")).startswith("2.")
    )


def parse(data: dict) -> list[Finding]:
    findings = []
    for run in data.get("runs", []):
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = (driver.get("name") or "sarif").lower().replace(" ", "-")
        rules = {r.get("id"): r for r in driver.get("rules", []) or []}
        for res in run.get("results", []) or []:
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown"
            rule = rules.get(rule_id, {})
            props = rule.get("properties", {}) or {}
            sev = None
            if props.get("security-severity") not in (None, ""):
                sev = Severity.parse(props["security-severity"])
            else:
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
                sev = LEVEL.get(level, Severity.MEDIUM)
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {}) or {}
            uri = (loc.get("artifactLocation") or {}).get("uri", "unknown")
            line = (loc.get("region") or {}).get("startLine", 0)
            tags = [str(t) for t in props.get("tags", [])]
            text = " ".join([rule_id, *tags]).lower()
            category = "secrets" if "secret" in text else "iac" if any(k in text for k in ("terraform", "iac", "cloudformation", "ckv_")) else "sast"
            message = (res.get("message") or {}).get("text", "")
            findings.append(Finding(
                source=f"sarif:{tool}",
                rule_id=rule_id,
                title=((rule.get("shortDescription") or {}).get("text") or message or rule_id)[:200],
                severity=sev,
                resource=uri,
                location=f"{uri}:{line}",
                category=category,
                description=message,
                remediation=((rule.get("help") or {}).get("text") or "")[:2000],
                cwes=[t.split("/")[-1].upper() for t in tags if "cwe" in t.lower()],
                references=[rule["helpUri"]] if rule.get("helpUri") else [],
                tags=tags,
                raw=res,
            ))
    return findings
