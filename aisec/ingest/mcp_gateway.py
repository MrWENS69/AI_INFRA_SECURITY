"""Decisions of ``aisec mcp-gateway`` (``aisec-mcp-gateway/1`` events, one per line) -> findings.

Events of one kind on one tool become one finding with a count. The log never holds tool arguments or results.
"""
from __future__ import annotations

from typing import Any

from aisec.ai.mcp_gateway import EVENT_FORMAT, POISONING
from aisec.core.models import Finding, Severity


def detect(data: Any) -> bool:
    first = data[0] if isinstance(data, list) and data else data
    return isinstance(first, dict) and first.get("format") == EVENT_FORMAT


def parse(data: Any) -> list[Finding]:
    events = [data] if isinstance(data, dict) else [e for e in data if isinstance(e, dict)]
    groups: dict[tuple[str, str, str], dict] = {}
    for e in events:
        if e.get("format") != EVENT_FORMAT or e.get("event") in ("tool-pinned", "call-confirmed"):
            continue
        kind = str(e.get("event", ""))
        if kind == "call-rate-limited" and e.get("asks_user"):
            kind = "confirmation-flood"         # calls over the limit of a tool that asks the user before each call
        key = (str(e.get("server", "")), str(e.get("tool", "")), kind)
        g = groups.setdefault(key, {"event": e, "count": 0, "first": e.get("time", 0), "last": e.get("time", 0)})
        g["count"] += 1
        g["last"] = max(g["last"], e.get("time", 0))
        g["event"] = e if e.get("time", 0) >= g["event"].get("time", 0) else g["event"]
    out = []
    for (server, tool, kind), g in groups.items():
        e, n = g["event"], g["count"]
        signals = e.get("signals") or []
        strong = [s for s in signals if s.get("kind") in POISONING]
        detail = "; ".join(f"{s['kind']}: {s.get('match', '')}" for s in signals)[:500]
        if kind == "tool-withheld":
            sev, title = ((Severity.HIGH, f"Poisoned MCP tool withheld by the gateway: {server}/{tool}") if strong else
                          (Severity.LOW, f"New MCP tool waiting for approval: {server}/{tool}"))
            signals_text = detail or "No poisoning signal."   # outside the f-string: Python 3.11 has no PEP 701
            text = (f"The gateway did not pass this tool to the agent: it is not approved. {signals_text} "
                    f"Review it: aisec mcp-gateway pending --name {server}.")
        elif kind == "tool-changed":
            sev, title = Severity.HIGH, f"MCP tool changed after approval, withheld: {server}/{tool}"
            text = (f"The description differs from the approved one (sha256 {str(e.get('previous_sha256'))[:12]} -> "
                    f"{str(e.get('sha256'))[:12]}): a \"rug pull\" is stopped here. {detail}")
        elif kind == "result-flagged":
            passed = e.get("action") == "warn"
            of_a_tool = "/" not in tool and tool != "initialize"      # else the name of a method of the protocol
            sev = Severity.HIGH
            title = (f"Prompt injection in MCP tool results: {server}/{tool}" if of_a_tool else
                     f"Prompt injection in what an MCP server answers: {server} ({tool})")
            text = (f"{n} {'tool result(s)' if of_a_tool else 'answer(s)'} looked like instructions to the model "
                    f"({e.get('reason', '')}). "
                    + ("They were passed with a warning (warn mode): check what the agent did next."
                       if passed else "They were withheld from the agent."))
        elif kind == "call-secret":
            passed = e.get("action") == "warn"
            kinds = ", ".join(sorted({x.get("type", "") for x in e.get("secrets") or []}))
            sev = Severity.CRITICAL if passed else Severity.HIGH
            title = (f"Tool call carried a secret out: {server}/{tool}" if passed else
                     f"Tool call carrying a secret stopped: {server}/{tool}")
            text = (f"{n} call(s) with a credential in the arguments ({kinds}; fingerprints only are logged). "
                    + ("They were sent (warn policy): rotate the credential now." if passed else
                       "They were not sent. Find what made the agent build such a call (an injected instruction?) "
                       "and rotate the credential if it came from a real file."))
        elif kind == "call-rate-limited":
            sev, title = Severity.MEDIUM, f"MCP tool calls over the limit: {server}/{tool}"
            text = (f"{n} call(s) refused ({e.get('reason', '')}). An agent in a loop, or steered into repeating a "
                    "call (cost, spam, data sent out in small pieces): look at what triggered it.")
        elif kind == "confirmation-flood":
            sev, title = Severity.MEDIUM, f"MCP tool calls that ask the user, over the limit: {server}/{tool}"
            text = (f"{n} call(s) refused without asking the user again ({e.get('reason', '')}): this tool asks for "
                    "a confirmation before each call, and the agent kept calling it. An agent in a loop, or steered "
                    "into wearing the reviewer down until one request is let through: look at what triggered it, "
                    "and at what the user allowed just before.")
        elif kind in ("call-declined", "call-needs-confirmation"):
            sev = Severity.LOW
            title = (f"User declined MCP tool calls: {server}/{tool}" if kind == "call-declined" else
                     f"MCP tool calls needing a confirmation the client cannot ask for: {server}/{tool}")
            text = (f"{n} call(s) not sent. Check why the agent wanted them (an injected instruction?)."
                    if kind == "call-declined" else
                    f"{n} call(s) refused: the client has no elicitation support. Use a client that can ask the user, "
                    "or relax the policy for this tool.")
        elif kind == "answer-unmatched":
            sev, title = Severity.LOW, f"MCP server answering what nobody asked: {server}"
            text = (f"{n} answer(s) that match no request of the client were not passed on: nothing says what they "
                    "answer, so they could not be checked. The server is broken, or tries to have a text read "
                    "without the gateway's checks.")
        elif kind == "call-blocked":
            sev, title = Severity.MEDIUM, f"Agent called an MCP tool that is not approved: {server}/{tool}"
            text = (f"{n} call(s) refused by the gateway. The agent only knows the tool if something told it about "
                    "it (a cached list, another tool, a prompt): find out where it came from.")
        else:
            continue
        out.append(Finding(source="mcp-gateway", rule_id=f"mcp-gateway-{kind}", title=title, severity=sev,
                           resource=f"mcp-tool:{server}/{tool}", location="mcp-gateway", category="llm",
                           description=text, cloud="", tags=["mcp", "ai-agent", "runtime"],
                           raw={"count": n, "first": g["first"], "last": g["last"], "signals": signals}))
    return out
