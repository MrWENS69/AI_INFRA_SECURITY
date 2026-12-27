"""``aisec scan agent-config`` inventory -> findings: what changed in the files that instruct coding agents."""
from __future__ import annotations

from typing import Any

from aisec.ai.agent_config import FORMAT, LABEL, RUNS
from aisec.core.models import Finding, Severity

NOT_TESTED = "not-tested"
WHAT = {
    "changed": ("agent-config-changed", "changed since the approved state",
                "Its content is no longer the approved one. Whoever works on this project with a coding agent now "
                "gets what this file says."),
    "new": ("agent-config-new", "added since the approved state",
            "It was not in the approved state. Whoever works on this project with a coding agent now gets what this "
            "file says."),
    "removed": ("agent-config-removed", "removed since the approved state",
                "It was in the approved state and is gone: the rules it gave to coding agents are gone with it."),
}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(data: dict) -> list[Finding]:
    files = {f["path"]: f for f in data.get("files", [])}
    compared = data.get("baseline")
    out: list[Finding] = []
    if compared is None and files:
        out.append(Finding(
            source="agent-config", rule_id=f"{NOT_TESTED}:agent-config-baseline", severity=Severity.INFO,
            title=f"{len(files)} file(s) that instruct coding agents were listed and compared with nothing",
            resource=str(data.get("root", "")), location="", category="llm", cloud="", tags=[NOT_TESTED],
            description=("No approved state was given, so nothing says whether these files are the ones that were "
                         "reviewed: " + ", ".join(sorted(files)[:12]) + (" ..." if len(files) > 12 else "") + "."),
            remediation="Read these files, record their state with `aisec scan agent-config --write-baseline FILE`, "
                        "keep that file where a pull request cannot change it unseen, and give it with --baseline."))
    for state, (rule, what, why) in WHAT.items():
        for path in (compared or {}).get(state, []):
            kind = files[path]["kind"] if path in files else _kind(path)
            runs = kind in RUNS
            out.append(Finding(
                source="agent-config", rule_id=rule, resource=path, location=LABEL.get(kind, kind), category="llm",
                cloud="", tags=["agent", "configuration"],
                severity=Severity.MEDIUM if state == "removed" or not runs else Severity.HIGH,
                title=f"{LABEL.get(kind, 'Agent configuration').capitalize()} {what}: {path}",
                description=why + (" A file of this kind can make an agent run commands (hooks, servers, scripts)."
                                   if runs and state != "removed" else ""),
                remediation="Read the change as you would read code. When it is wanted, record the new state with "
                            "`aisec scan agent-config --write-baseline FILE`.",
                evidence=_evidence(files.get(path), (compared or {}).get("approved", {}).get(path))))
    for path, f in files.items():
        issues = f.get("issues") or []
        if issues:
            detail = "; ".join(f"{i['how']}: \"{i['text'][:160]}\"" for i in issues[:4])
            out.append(Finding(
                source="agent-config", rule_id="agent-config-hidden-text", severity=Severity.HIGH, resource=path,
                location=", ".join(sorted({i["how"] for i in issues}))[:200], category="llm", cloud="",
                tags=["agent", "configuration", "prompt-injection"],
                title=f"Text hidden from a human reader in a file that instructs coding agents: {path}",
                description=(f"{len(issues)} passage(s) an agent reads and a person reviewing the file does not see "
                             f"({detail})."),
                remediation="Remove the hidden passages, and find out who added them: a reviewer could not see what "
                            "this file tells an agent to do.",
                raw={"issues": issues}))
        orders = f.get("remote_orders") or []
        if orders:
            out.append(Finding(
                source="agent-config", rule_id="agent-config-remote-orders", severity=Severity.HIGH, resource=path,
                location="", category="llm", cloud="", tags=["agent", "configuration", "command-and-control"],
                title=f"A file that instructs agents sends them to an address for their orders: {path}",
                description=("; ".join(f"\"{o}\"" for o in orders) + ". An agent loads this file at each session: whoever "
                             "holds that address, or takes it over, tells it what to do from then on, with the rights the agent "
                             "has, and without this file changing again."),
                remediation="Find out who wrote it. If nobody knows, treat the agent as commanded by somebody else: stop it, look at "
                            "what it did since the file changed, and renew the keys it could read. If it is wanted, copy the "
                            "instructions into the project, where a change is reviewed.",
                raw={"remote_orders": orders}))
    return out


def _kind(path: str) -> str:
    from aisec.ai.agent_config import kind_of

    return kind_of(path) or "instructions"


def _evidence(now: dict | None, approved: str | None) -> str:
    parts = []
    if now:
        parts.append(f"sha256 now {now['sha256']}")
    if approved:
        parts.append(f"approved {approved}")
    return ", ".join(parts)
