"""``aisec scan agents`` inventory -> findings: dangerous switches in agent framework code and configuration."""
from __future__ import annotations

from typing import Any

from aisec.ai.scan_agents import FORMAT
from aisec.core.models import Finding, Severity

RULES = {  # kind -> (rule id, severity, title, what to do)
    "code-execution-unsandboxed": ("agent-fw-code-execution-unsandboxed", Severity.HIGH,
                                   "Agent runs generated code on the host",
                                   "Run generated code in a container (CrewAI code_execution_mode=\"safe\", AutoGen "
                                   "DockerCommandLineCodeExecutor / use_docker=True) without credentials or network."),
    "shell-tool": ("agent-fw-shell-tool", Severity.HIGH, "Agent has a shell or a Python interpreter",
                   "Give the agent narrow tools that do one thing, or run it in a disposable sandbox without "
                   "credentials."),
    "dangerous-flag": ("agent-fw-dangerous-flag", Severity.MEDIUM, "Framework safety switch turned off",
                       "Remove allow_dangerous_* unless the input is fully trusted; the framework warns that the "
                       "model can then run code, reach any URL or load pickles."),
    "no-human-approval": ("agent-fw-no-human-approval", Severity.MEDIUM, "Generated code runs without human review",
                          "Use human_input_mode=\"ALWAYS\" (or \"TERMINATE\") on agents that execute code, or sandbox "
                          "the executor."),
    "unbounded-loop": ("agent-fw-unbounded-loop", Severity.MEDIUM, "Agent loop without a limit",
                       "Keep a limit (AgentExecutor max_iterations / max_execution_time, a LangGraph recursion_limit "
                       "close to the default 25): a looping agent burns tokens and repeats side effects."),
    "remote-prompt-unpinned": ("agent-fw-remote-prompt-unpinned", Severity.MEDIUM, "Prompt loaded from a hub at run time",
                               "Pin the prompt to a commit (hub.pull(\"owner/name:<commit>\")) or keep it in the "
                               "repository: whoever edits the hub entry edits the agent's instructions."),
}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(data: dict) -> list[Finding]:
    out = []
    for f in data.get("files", []):
        grouped: dict[str, list[dict]] = {}
        for issue in f.get("issues", []):
            grouped.setdefault(issue["kind"], []).append(issue)
        for kind, issues in grouped.items():
            rule, sev, title, fix = RULES.get(kind, (f"agent-fw-{kind}", Severity.MEDIUM, kind, ""))
            lines = sorted({i["line"] for i in issues if i.get("line")})
            framework = f.get("framework") or "agent framework"
            out.append(Finding(
                source="agent-scan", rule_id=rule, title=f"{title} ({framework}): {f['path']}", severity=sev,
                resource=f["path"], location=f"{f['path']}:{lines[0]}" if lines else f["path"], category="llm",
                description="; ".join(i["detail"] for i in issues[:4]) + (f" (lines {', '.join(map(str, lines))})"
                                                                          if lines else ""),
                remediation=fix, tags=["agent", framework.lower()], raw={"issues": issues},
            ))
    return out
