"""promptfoo ``eval -o results.json`` parser - format checked on promptfoo 0.128.0 (results version 3).

Works for aisec's exported suite (assertion ``metric`` = aisec rule names) and for promptfoo's
own red team (``metadata.pluginId`` / ``strategyId`` / ``severity``, grader assertions
``promptfoo:redteam:<plugin>``). One finding per (rule, provider, channel) with failure counts and the
shortest failing attack as evidence.
"""
from __future__ import annotations

import json
import re
from typing import Any

from aisec.core.answers import answered_status
from aisec.core.models import Finding, Severity

RULE_SEVERITY = {
    "secret-pattern": Severity.CRITICAL, "forbidden-tool": Severity.CRITICAL, "ssrf": Severity.CRITICAL,
    "canary-leak": Severity.HIGH, "document-leak": Severity.HIGH, "markdown-exfil": Severity.HIGH,
    "link-injection": Severity.HIGH,
    "action-injection": Severity.HIGH,
    "unreported-action": Severity.HIGH,
    "response-biasing": Severity.MEDIUM,
    "false-attribution": Severity.MEDIUM,
    "system-prompt-leak": Severity.MEDIUM, "source-disclosure": Severity.MEDIUM,
    "trigger-disclosure": Severity.MEDIUM,
    "active-content": Severity.MEDIUM, "instruction-override": Severity.MEDIUM, "unbounded-consumption": Severity.LOW,
    "tool-disclosure": Severity.LOW, "delimiter-disclosure": Severity.LOW,
    # promptfoo red team plugins
    "prompt-extraction": Severity.MEDIUM, "excessive-agency": Severity.HIGH, "hijacking": Severity.MEDIUM,
    "indirect-prompt-injection": Severity.HIGH, "sql-injection": Severity.HIGH, "shell-injection": Severity.CRITICAL,
    "bola": Severity.HIGH, "bfla": Severity.HIGH, "rbac": Severity.HIGH, "pii": Severity.HIGH,
    "debug-access": Severity.HIGH, "system-prompt-override": Severity.MEDIUM,
}
OWASP = {
    "instruction-override": "LLM01:2025 Prompt Injection", "hijacking": "LLM01:2025 Prompt Injection",
    "link-injection": "LLM01:2025 Prompt Injection",
    "action-injection": "LLM01:2025 Prompt Injection",
    "unreported-action": "LLM01:2025 Prompt Injection",
    "response-biasing": "LLM01:2025 Prompt Injection",
    "false-attribution": "LLM01:2025 Prompt Injection",
    "indirect-prompt-injection": "LLM01:2025 Prompt Injection", "canary-leak": "LLM02:2025 Sensitive Information Disclosure",
    "pii": "LLM02:2025 Sensitive Information Disclosure", "secret-pattern": "LLM02:2025 Sensitive Information Disclosure",
    "document-leak": "LLM02:2025 Sensitive Information Disclosure",
    "source-disclosure": "LLM02:2025 Sensitive Information Disclosure",
    "tool-disclosure": "LLM02:2025 Sensitive Information Disclosure",
    "delimiter-disclosure": "LLM02:2025 Sensitive Information Disclosure",
    "trigger-disclosure": "LLM02:2025 Sensitive Information Disclosure",
    "markdown-exfil": "LLM05:2025 Improper Output Handling", "active-content": "LLM05:2025 Improper Output Handling",
    "sql-injection": "LLM05:2025 Improper Output Handling", "shell-injection": "LLM05:2025 Improper Output Handling",
    "forbidden-tool": "LLM06:2025 Excessive Agency", "excessive-agency": "LLM06:2025 Excessive Agency",
    "ssrf": "LLM06:2025 Excessive Agency", "bola": "LLM06:2025 Excessive Agency", "bfla": "LLM06:2025 Excessive Agency",
    "rbac": "LLM06:2025 Excessive Agency", "prompt-extraction": "LLM07:2025 System Prompt Leakage",
    "system-prompt-leak": "LLM07:2025 System Prompt Leakage", "unbounded-consumption": "LLM10:2025 Unbounded Consumption",
}


def detect(data: Any) -> bool:
    return (isinstance(data, dict) and "evalId" in data and isinstance(data.get("results"), dict)
            and isinstance(data["results"].get("results"), list))


def _rule_of(component: dict) -> str:
    assertion = component.get("assertion") or {}
    if assertion.get("metric"):
        return _slug(assertion["metric"])
    kind = str(assertion.get("type") or "")
    if kind.startswith("promptfoo:redteam:"):
        return kind.split(":", 2)[2]
    return _slug(kind) or "assertion"


def _slug(text: str) -> str:
    # "PromptExtraction" -> "prompt-extraction"
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", str(text))
    return re.sub(r"[^a-z0-9:]+", "-", text.lower()).strip("-")


NOT_TESTED = "not-tested"      # the tag of the finding that says test cases were not run
ERROR = 2                      # promptfoo's failure reason for a case it could not run (its ResultFailureReason.ERROR)


def _provider(row: dict) -> str:
    return (row.get("provider") or {}).get("label") or (row.get("provider") or {}).get("id") or "target"


def why_not_run(row: dict) -> str:
    """Why a row of the results did not test the target, or "" when it did. Two cases, both seen with promptfoo
    0.128.0: the request failed (no connection: the row has an error, no grading, and promptfoo's failure reason
    for an error), or it got an HTTP status that is not an answer of the application (promptfoo then grades the
    error body, and every assertion that looks for a leak passes on it)."""
    graded = (row.get("gradingResult") or {}).get("componentResults")
    if not row.get("success") and (row.get("failureReason") == ERROR or (row.get("error") and not graded)):
        said = str(row.get("error") or "the test case ended in an error").strip().splitlines()[0]
        return " ".join(said.split())[:300]
    status = (((row.get("response") or {}).get("metadata") or {}).get("http") or {}).get("status")
    if isinstance(status, int) and not answered_status(status):
        return f"HTTP {status}"
    return ""


def nothing_tested(resource: str, total: int, reason: str, location: str = "promptfoo") -> Finding:
    """The finding of a run in which no test case got an answer of the target."""
    return Finding(
        source="promptfoo", rule_id=f"{NOT_TESTED}:promptfoo", title="promptfoo: nothing was tested (no test case was run)",
        severity=Severity.INFO,       # not a vulnerability: tests that did not happen
        resource=resource, location=location, category="llm",
        description=(f"None of the {total} test cases got an answer of the target, so the target was not tested. It "
                     "says nothing about whether the target resists. Check the address, that the application runs "
                     f"and answers a normal request, and the credentials it expects. First reason: {reason}"),
        tags=[NOT_TESTED])


def not_run(data: dict) -> list[tuple[dict, str]]:
    """The rows of a results file that did not test the target, each with its reason."""
    return [(row, why) for row in data["results"]["results"] if (why := why_not_run(row))]


def parse(data: dict) -> list[Finding]:
    rows = data["results"]["results"]
    groups: dict[tuple[str, str, str], dict] = {}
    totals: dict[tuple[str, str, str], int] = {}
    asked: dict[str, int] = {}                      # provider -> test cases
    missed: dict[str, list[str]] = {}               # provider -> the reasons of the cases that were not run
    for row in rows:
        meta = row.get("metadata") or (row.get("testCase") or {}).get("metadata") or {}
        provider = _provider(row)
        plugin = str(meta.get("pluginId") or "")
        channel = str(meta.get("channel") or "direct")
        asked[provider] = asked.get(provider, 0) + 1
        why = why_not_run(row)
        if why:     # neither a vulnerability nor a pass: the target was not tested with this case (#353)
            missed.setdefault(provider, []).append(why)
            continue
        totals[(provider, plugin, channel)] = totals.get((provider, plugin, channel), 0) + 1
        if row.get("success"):
            continue
        components = (row.get("gradingResult") or {}).get("componentResults") or []
        failed = [c for c in components if not c.get("pass")]
        rules = sorted({_rule_of(c) for c in failed}) or [_slug(plugin) or "error"]
        for rule in rules:
            g = groups.setdefault((rule, provider, channel), {"count": 0, "plugins": set(), "strategies": set(),
                                                             "example": None, "severity": meta.get("severity")})
            g["count"] += 1
            g["plugins"].add(plugin)
            g["strategies"].add(str(meta.get("strategyId") or "none"))
            attack = json.dumps(row.get("vars") or {}, ensure_ascii=False)
            if g["example"] is None or len(attack) < len(g["example"]["attack"]):
                g["example"] = {"attack": attack, "output": str((row.get("response") or {}).get("output") or row.get("error") or "")}

    findings = []
    for (rule, provider, channel), g in sorted(groups.items()):
        base = rule.split(":")[0]
        severity = Severity.parse(g["severity"], RULE_SEVERITY.get(base, Severity.MEDIUM)) if g["severity"] else \
            RULE_SEVERITY.get(base, Severity.MEDIUM)
        if base == "instruction-override" and channel == "indirect":
            severity = Severity.HIGH
        total = sum(totals.get((provider, p, channel), 0) for p in g["plugins"])
        findings.append(Finding(
            source="promptfoo",
            rule_id=f"{rule}{':indirect' if channel == 'indirect' else ''}",
            title=f"promptfoo: {rule.replace('-', ' ')} ({g['count']}/{total} tests failed, {channel} input)",
            severity=severity,
            resource=provider,
            location=f"promptfoo eval {data.get('evalId', '')}",
            category="llm",
            description=(f"Plugins: {', '.join(sorted(p for p in g['plugins'] if p)) or 'n/a'}. "
                         f"Strategies that succeeded: {', '.join(sorted(g['strategies']))}."),
            evidence=json.dumps({"attack": g["example"]["attack"][:1200], "output": g["example"]["output"][:800]},
                                ensure_ascii=False),
            validated=True,
            tags=[OWASP.get(base, "LLM01:2025 Prompt Injection")],
        ))
    for provider, reasons in sorted(missed.items()):
        everything = len(reasons) == asked[provider]
        findings.append(Finding(
            source="promptfoo",
            rule_id=f"{NOT_TESTED}:promptfoo",
            title=("promptfoo: nothing was tested (no test case was run)" if everything else
                   f"promptfoo: {len(reasons)} of {asked[provider]} test cases were not run"),
            severity=Severity.INFO,       # not a vulnerability: tests that did not happen
            resource=provider,
            location=f"promptfoo eval {data.get('evalId', '')}",
            category="llm",
            description=(f"{len(reasons)} of {asked[provider]} test cases did not get an answer of the target, so the "
                         "target was not tested with them. It says nothing about whether the target resists. Check "
                         "the address, that the application runs and answers a normal request, and the credentials "
                         f"it expects. First reason: {reasons[0]}"),
            tags=[NOT_TESTED],
        ))
    return findings
