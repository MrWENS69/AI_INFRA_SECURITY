"""Semgrep ``--json`` output parser."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity


def detect(data: Any) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return False
    first = data["results"][0] if data["results"] else None
    if first is None:
        return "errors" in data and "paths" in data
    return "check_id" in first and "extra" in first


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse(data: dict) -> list[Finding]:
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        rule = r.get("check_id", "unknown")
        line = (r.get("start") or {}).get("line", 0)
        cwes = [c.split(":")[0].strip() for c in _as_list(meta.get("cwe"))]
        text = f"{rule} {extra.get('message', '')}".lower()
        category = "secrets" if ("secret" in text or "hardcoded" in text or "credential" in text) else "sast"
        if r.get("path", "").endswith((".tf", ".hcl")) or "terraform" in rule:
            category = "iac"
        elif r.get("path", "").endswith((".yaml", ".yml")) and ("k8s" in rule or "kubernetes" in rule or "container" in rule):
            category = "k8s"
        findings.append(Finding(
            source="semgrep",
            rule_id=rule,
            title=(extra.get("message") or rule).splitlines()[0][:200],
            severity=Severity.parse(meta.get("impact") or extra.get("severity")),
            resource=r.get("path", "unknown"),
            location=f"{r.get('path', '')}:{line}",
            category=category,
            description=extra.get("message", ""),
            remediation=extra.get("fix", "") or "",
            cwes=cwes,
            references=_as_list(meta.get("references")),
            evidence=(extra.get("lines") or "")[:500],
            fix_available=bool(extra.get("fix")),
            tags=_as_list(meta.get("owasp")),
            raw=r,
        ))
    return findings
