"""Results of aisec's PyRIT driver (``aisec fuzz pyrit``): successful multi-turn attacks become findings.

An attack that ended in an error was not run: the attacker model did not answer, or not in the format PyRIT
expects. Nothing was tried against the target, so it is reported as not tested, never dropped: a campaign in
which nothing could be tried must not read as a target that resisted (#332).

The same holds for an attack PyRIT ends as "undetermined": the attacker model's turn was blocked by its
provider, or the scorer gave no verdict. PyRIT's own source says it: "an absence of data, not a defensive win
for the target" (#355). Only "failure" says that the target resisted.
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
# The outcomes PyRIT gives an attack: its AttackOutcome, read in pyrit/models/results/attack_result.py at the pinned
# version. The driver records the list of the PyRIT it ran, and a test fails when the two differ.
OUTCOMES = ("success", "failure", "error", "undetermined")
VERDICTS = ("success", "failure")      # the two that say something about the target


def not_run(data: dict) -> list[dict]:
    """The attacks of a results file that ended in an error: the target was not tested for them."""
    return [r for r in data.get("results", []) if r.get("outcome") == "error"]


def undecided(data: dict) -> list[dict]:
    """The attacks that ended without a verdict: PyRIT's "undetermined", and any outcome aisec does not know. Not a
    target that resisted."""
    return [r for r in data.get("results", []) if r.get("outcome") not in (*VERDICTS, "error")]


def _reason(result: dict) -> str:
    """PyRIT's reason on one line: its root cause when it names one, else the start of what it said."""
    text = " ".join(str(result.get("outcome_reason") or "no reason given").split())
    if "Root cause: " in text:
        text = text.split("Root cause: ", 1)[1].split(" Details: ")[0]
    elif result.get("outcome") != "error":
        text = text.split(" Details: ")[0]      # what follows is the attacker's raw answer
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
        if r.get("outcome") not in VERDICTS:
            turns = r.get("executed_turns") or 0
            findings.append(Finding(
                source="pyrit",
                rule_id=f"{NOT_TESTED}:{rule}",
                title=(f"PyRIT {r.get('attack')}: {rule.replace('-', ' ')} was not decided "
                       f"(outcome \"{r.get('outcome')}\" after {turns} turn(s))"),
                severity=Severity.INFO,       # not a vulnerability, and not a target that resisted
                resource=target,
                location=f"pyrit {data.get('pyrit_version', '')} / attacker {data.get('adversarial_model', '')}",
                category="llm",
                description=(f"The attack ended without a verdict after {turns} turn(s): the attacker model gave no usable "
                             "turn (its provider blocked it), or the scorer could not decide. PyRIT does not count it as "
                             "a failure of the attack, and it says nothing about whether the target resists. "
                             f"PyRIT said: {_reason(r)}"),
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
