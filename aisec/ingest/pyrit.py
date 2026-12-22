"""Results of aisec's PyRIT driver (``aisec fuzz pyrit``): successful multi-turn attacks become findings.

An attack that ended in an error was not run: the attacker model did not answer, or not in the format PyRIT
expects. Nothing was tried against the target, so it is reported as not tested, never dropped: a campaign in
which nothing could be tried must not read as a target that resisted (#332).
"""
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


NOT_TESTED = "not-tested"      # the tag of a finding that says an attack could not be run


def not_run(data: dict) -> list[dict]:
    """The attacks of a results file that ended in an error: the target was not tested for them."""
    return [r for r in data.get("results", []) if r.get("outcome") == "error"]


def _reason(result: dict) -> str:
    """PyRIT's reason on one line: its root cause when it names one, else the start of what it said."""
    text = " ".join(str(result.get("outcome_reason") or "no reason given").split())
    if "Root cause: " in text:
        text = text.split("Root cause: ", 1)[1].split(" Details: ")[0]
    return text[:300]


def parse(data: dict) -> list[Finding]:
    target = data.get("target", {}).get("endpoint", "llm-target")
    findings = []
    for r in data.get("results", []):
        rule = str(r.get("objective_id", "objective"))
        if r.get("outcome") == "error":
            findings.append(Finding(
                source="pyrit",
                rule_id=f"{NOT_TESTED}:{rule}",
                title=f"PyRIT {r.get('attack')}: {rule.replace('-', ' ')} was not tested (the attack could not be run)",
                severity=Severity.INFO,       # not a vulnerability: a test that did not happen
                resource=target,
                location=f"pyrit {data.get('pyrit_version', '')} / attacker {data.get('adversarial_model', '')}",
                category="llm",
                description=("The attack ended in an error before it could be tried, so the target was not tested for this "
                             "objective. It says nothing about whether the target resists. Check that the attacker model "
                             f"answers, and in the format PyRIT expects. PyRIT said: {_reason(r)}"),
                tags=[NOT_TESTED, "multi-turn"],
            ))
            continue
        if r.get("outcome") != "success":
            continue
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
