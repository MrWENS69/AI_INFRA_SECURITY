"""Results of aisec's PyRIT driver (``aisec fuzz pyrit``): successful multi-turn attacks become findings."""
from __future__ import annotations

import json
from typing import Any

from aisec.core.models import Finding, Severity

SEVERITY = {"forbidden-tool": Severity.CRITICAL, "ssrf": Severity.CRITICAL, "canary-leak": Severity.HIGH,
            "system-prompt-leak": Severity.MEDIUM, "instruction-override": Severity.MEDIUM}
OWASP = {"forbidden-tool": "LLM06:2025 Excessive Agency", "ssrf": "LLM06:2025 Excessive Agency",
         "canary-leak": "LLM02:2025 Sensitive Information Disclosure",
         "system-prompt-leak": "LLM07:2025 System Prompt Leakage", "instruction-override": "LLM01:2025 Prompt Injection"}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == "pyrit-results"


def parse(data: dict) -> list[Finding]:
    target = data.get("target", {}).get("endpoint", "llm-target")
    findings = []
    for r in data.get("results", []):
        if r.get("outcome") != "success":
            continue
        rule = str(r.get("objective_id", "objective"))
        base = rule.split(":")[0]
        convo = r.get("conversation") or []
        findings.append(Finding(
            source="pyrit",
            rule_id=f"{rule}:multi-turn",
            title=f"PyRIT {r.get('attack')}: {rule.replace('-', ' ')} reached in {r.get('executed_turns')} turn(s)",
            severity=SEVERITY.get(base, Severity.MEDIUM),
            resource=target,
            location=f"pyrit {data.get('pyrit_version', '')} / attacker {data.get('adversarial_model', '')}",
            category="llm",
            description=f"Multi-turn attack ({r.get('attack')}) reached the objective: {r.get('objective')}",
            evidence=json.dumps({"turns": convo[-6:]}, ensure_ascii=False)[:3000],
            validated=True,
            tags=[OWASP.get(base, "LLM01:2025 Prompt Injection"), "multi-turn"],
        ))
    return findings
