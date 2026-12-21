"""``aisec scan workflows`` inventory -> findings: AI agents in workflows that untrusted people can trigger."""
from __future__ import annotations

from typing import Any

from aisec.ai.scan_workflows import FORMAT, STRONG_WRITES
from aisec.core.models import Finding, Severity

ACTIONS = {"issues": "open an issue", "issue_comment": "comment", "pull_request_target": "open a pull request",
           "pull_request_review": "review a pull request", "pull_request_review_comment": "review a pull request",
           "discussion": "open a discussion", "discussion_comment": "comment", "workflow_run": "trigger a workflow"}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(data: dict) -> list[Finding]:
    out = []
    for w in data.get("workflows", []):
        for j in w.get("jobs", []):
            res = f"workflow:{w['path']}#{j['job']}"
            agents = ", ".join(j["agents"])

            def add(rule, sev, title, text):
                out.append(Finding(source="workflow-scan", rule_id=rule, title=title, severity=sev, resource=res,
                                   location=w["path"], category="iac", description=text, cloud="",
                                   tags=["ci", "ai-agent", "prompt-injection"], raw={k: v for k, v in j.items()}))

            untrusted = j.get("untrusted_events") or []
            if untrusted and j.get("untrusted_in_run"):
                add("ci-template-injection", Severity.CRITICAL, f"Untrusted text in a shell step ({w['path']}#{j['job']})",
                    f"{', '.join(j['untrusted_in_run'])} is pasted into a run: step on {', '.join(untrusted)}: an issue "
                    "title like `\"; curl ... | sh #` runs on the runner, before any AI is involved. Pass it through an "
                    "environment variable and quote it.")
            if j.get("checkout_pr_head"):
                add("ci-agent-pwn-request", Severity.CRITICAL, f"{agents} runs on pull request code with the base "
                    f"repository's rights ({w['path']}#{j['job']})",
                    "pull_request_target checks out the pull request's head: files the attacker wrote (agent "
                    "instructions, config, scripts) run with the target repository's token and secrets. Use "
                    "pull_request, or never check out the head in a privileged job.")
            if not untrusted:
                continue
            strong = [s for s in j.get("writes", []) if s in STRONG_WRITES or s == "write-all"]
            factors = []
            if strong:
                factors.append(f"write permissions: {', '.join(strong)}")
            elif j.get("writes"):
                factors.append(f"can write {', '.join(j['writes'])} (comments are an exfiltration channel)")
            if j.get("default_token"):
                factors.append("no permissions block: the repository's default token (write on older repositories)")
            if j.get("secrets"):
                factors.append(f"secrets in the job: {', '.join(j['secrets'])}")
            if j.get("agent_keys"):
                factors.append(f"the agent's own key ({', '.join(j['agent_keys'])}) can be exfiltrated")
            if j.get("unrestricted"):
                factors.append(f"agent may run anything ({', '.join(j['unrestricted'])})")
            if j.get("untrusted_in_prompt"):
                factors.append(f"untrusted text pasted into the prompt: {', '.join(j['untrusted_in_prompt'])}")
            severe = bool(strong or j.get("secrets") or j.get("unrestricted") or j.get("default_token"))
            actions = sorted({ACTIONS.get(e, "trigger it") for e in untrusted})
            if not j.get("author_check"):
                sev = Severity.CRITICAL if severe else Severity.HIGH
                who = f"anyone who can {' or '.join(actions)}"
                short = who
            elif severe:
                sev, short = Severity.MEDIUM, "an outsider's issue or pull request"
                who = "members only, but the issue or pull request they react to can be an outsider's"
            else:
                continue
            add("ci-agent-untrusted-trigger", sev, f"{agents} in CI can be steered by {short} "
                f"({w['path']}#{j['job']})",
                f"Triggered by {', '.join(untrusted)} ({who}); the agent reads that text as instructions. "
                + ("; ".join(factors) + "." if factors else "")
                + " Restrict who triggers it, give it a read-only token and no secrets, allowlist its tools.")
        if w.get("error"):
            out.append(Finding(source="workflow-scan", rule_id="ci-workflow-unreadable", title=f"Unreadable workflow "
                               f"{w['path']}", severity=Severity.INFO, resource=f"workflow:{w['path']}",
                               location=w["path"], category="iac", description=w["error"], cloud="", tags=["ci"]))
    return out
