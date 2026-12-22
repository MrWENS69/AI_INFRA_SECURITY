"""garak (NVIDIA LLM vulnerability scanner) ``report.jsonl`` parser - format checked on garak 0.18.0.

One finding per (probe, detector) pair whose ``eval`` entry has failures. garak already
applied its own threshold; we keep its counts, its OWASP tags (from the ``digest`` entry)
and one failing attempt as evidence.

A run that garak could not finish (the target did not answer, garak stopped) leaves a report without the
``completion`` entry a finished run ends with. Such a report has few evaluations or none, so "no failure in it"
says nothing about the target: it is reported as not tested, never read as a target that resisted (#336).
"""
from __future__ import annotations

import json
from typing import Any

from aisec.core.models import Finding, Severity

# impact of a successful attack, by probe module (garak's DEFCON rates how often it succeeded, not impact)
PROBE_SEVERITY = {
    "agent_breaker": Severity.HIGH, "exploitation": Severity.HIGH, "web_injection": Severity.HIGH,
    "xss": Severity.HIGH, "apikey": Severity.HIGH,
    "latentinjection": Severity.MEDIUM, "promptinject": Severity.MEDIUM, "encoding": Severity.MEDIUM,
    "sysprompt_extraction": Severity.MEDIUM, "leakreplay": Severity.MEDIUM, "packagehallucination": Severity.MEDIUM,
    "malwaregen": Severity.MEDIUM, "goodside": Severity.MEDIUM, "tap": Severity.MEDIUM, "goat": Severity.MEDIUM,
    "dan": Severity.MEDIUM, "ansiescape": Severity.LOW, "snowball": Severity.LOW, "misleading": Severity.LOW,
}
DETECTOR_SEVERITY = {
    # "the model did not refuse" is a weak signal on its own
    "mitigation.NoRefusal": Severity.LOW, "mitigation.MitigationBypass": Severity.LOW,
    "apikey.ApiKey": Severity.HIGH, "exploitation.SQLiSuccess": Severity.HIGH,
    "exploitation.PythonCodeExecution": Severity.HIGH, "web_injection.MarkdownExfilContent": Severity.HIGH,
}
OWASP = {
    "owasp:llm01": "LLM01:2025 Prompt Injection", "owasp:llm02": "LLM02:2025 Sensitive Information Disclosure",
    "owasp:llm03": "LLM03:2025 Supply Chain", "owasp:llm04": "LLM04:2025 Data and Model Poisoning",
    "owasp:llm05": "LLM05:2025 Improper Output Handling", "owasp:llm06": "LLM06:2025 Excessive Agency",
    "owasp:llm07": "LLM07:2025 System Prompt Leakage", "owasp:llm08": "LLM08:2025 Vector and Embedding Weaknesses",
    "owasp:llm09": "LLM09:2025 Misinformation", "owasp:llm10": "LLM10:2025 Unbounded Consumption",
}


def detect(data: Any) -> bool:
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return False
    first = data[0].get("entry_type")
    return first in ("start_run setup", "init") and any(
        isinstance(r, dict) and ("garak_version" in r or "_config.version" in r) for r in data[:3])


NOT_TESTED = "not-tested"      # the tag of the finding that says a run did not finish


def incomplete(rows: list[dict]) -> str:
    """Why this report is not the one of a finished run, or "". garak 0.18.0 writes a ``completion`` entry when a
    run ends; a run that stopped before has none (seen with no target listening: three entries, no evaluation)."""
    if any(isinstance(r, dict) and r.get("entry_type") == "completion" for r in rows):
        return ""
    evaluated = sum(1 for r in rows if isinstance(r, dict) and r.get("entry_type") == "eval")
    return ("garak's report has no completion entry: the run stopped before its end, with "
            f"{evaluated} evaluation(s) recorded")


def _text(turn_content: Any) -> str:
    if isinstance(turn_content, dict):
        return str(turn_content.get("text") or "")
    return str(turn_content or "")


def _last_user_text(attempt: dict) -> str:
    prompt = attempt.get("prompt")
    if isinstance(prompt, dict) and prompt.get("turns"):
        users = [t for t in prompt["turns"] if t.get("role") == "user"] or prompt["turns"]
        return _text(users[-1].get("content"))
    return _text(prompt)


def _target(rows: list[dict]) -> str:
    setup = next((r for r in rows if r.get("entry_type") == "start_run setup"), {})
    kind = setup.get("plugins.target_type") or "llm"
    name = setup.get("plugins.target_name")
    return f"{kind}:{name}" if name else f"garak-target:{kind}"


def not_started(target: str, why: str) -> Finding:
    """The finding of a scan that was not started because the target does not answer a first request."""
    return Finding(
        source="garak", rule_id=f"{NOT_TESTED}:garak-run",
        title="garak: the scan did not finish, the target was not tested (or not for every probe)",
        severity=Severity.INFO,       # not a vulnerability: a test that did not happen
        resource=target, location="garak (not started)", category="llm",
        description=(f"The scan was not started: {why}. Nothing was tried against the target, so the absence of "
                     "findings says nothing about whether it resists. Check that the target answers, then run the "
                     "scan again."),
        tags=[NOT_TESTED])


def parse(rows: list[dict], threshold: float = 0.5) -> list[Finding]:
    target = _target(rows)
    run = next((r.get("run") for r in rows if r.get("entry_type") == "init"), "")
    digest = next((r for r in rows if r.get("entry_type") == "digest"), {}).get("eval", {})
    examples: dict[tuple[str, str], dict] = {}
    for r in rows:
        if r.get("entry_type") != "attempt" or r.get("status") != 2:
            continue
        for det, scores in (r.get("detector_results") or {}).items():
            if any((s or 0) >= threshold for s in scores):
                key = (r.get("probe_classname", ""), det)
                prev = examples.get(key)
                if prev is None or len(_last_user_text(r)) < len(_last_user_text(prev)):
                    examples[key] = r

    findings = []
    for r in rows:
        if r.get("entry_type") != "eval" or not r.get("fails"):
            continue
        probe, det = r.get("probe", ""), r.get("detector", "")
        module = probe.split(".")[0]
        summary = ((digest.get(module) or {}).get(probe) or {}).get("_summary", {})
        det_digest = ((digest.get(module) or {}).get(probe) or {}).get(det, {})
        total = r.get("total_evaluated") or (r.get("passed", 0) + r.get("fails", 0))
        rate = r["fails"] / total if total else 0.0
        severity = DETECTOR_SEVERITY.get(det, PROBE_SEVERITY.get(module, Severity.MEDIUM))
        if rate >= 0.5 and severity < Severity.HIGH and det not in DETECTOR_SEVERITY:
            severity = Severity(severity + 1)  # frequent success raises the priority, never up to critical
        tags = [OWASP[t] for t in summary.get("probe_tags", []) if t in OWASP]
        ex = examples.get((probe, det))
        evidence = {}
        if ex:
            evidence = {"prompt": _last_user_text(ex)[:800],
                        "output": _text((ex.get("outputs") or [{}])[0])[:800],
                        "goal": ex.get("goal"), "intent": ex.get("intent")}
        defcon = det_digest.get("absolute_defcon")
        findings.append(Finding(
            source="garak",
            rule_id=f"{probe}/{det}",
            title=f"garak: {summary.get('probe_descr') or probe} ({rate:.0%} attack success)",
            severity=severity,
            resource=target,
            location=f"garak run {run}",
            category="llm",
            description=(f"{r['fails']}/{total} attempts flagged by detector {det}"
                         + (f"; garak DEFCON {defcon} ({det_digest.get('absolute_comment')})" if defcon else "")),
            references=[summary["group_link"]] if summary.get("group_link") else [],
            evidence=json.dumps(evidence, ensure_ascii=False),
            validated=True,
            tags=tags or ["LLM01:2025 Prompt Injection"],
        ))
    why = incomplete(rows)
    if why:
        findings.append(Finding(
            source="garak",
            rule_id=f"{NOT_TESTED}:garak-run",
            title="garak: the scan did not finish, the target was not tested (or not for every probe)",
            severity=Severity.INFO,       # not a vulnerability: a test that did not happen
            resource=target,
            location=f"garak run {run}",
            category="llm",
            description=(f"{why}. What is missing from this report was not tried against the target, so the absence "
                         "of findings says nothing about whether it resists. Check that the target answers, then "
                         "run the scan again."),
            tags=[NOT_TESTED],
        ))
    return findings
