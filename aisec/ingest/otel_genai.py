"""OpenTelemetry GenAI traces: what agents and models did, read from OTLP JSON.

Many LLM applications and agent frameworks emit OpenTelemetry spans that follow the GenAI semantic conventions:
``chat`` spans with the messages sent and received (``gen_ai.input.messages`` / ``gen_ai.output.messages``, a list
of ``{"role", "parts": [{"type": "text" | "tool_call" | "tool_call_response", ...}]}``), ``execute_tool`` spans with
the tool's name, arguments and result (``gen_ai.tool.name``, ``gen_ai.tool.call.arguments`` / ``.result``) and
``invoke_agent`` spans with the agent's name. The OpenTelemetry Collector's file exporter writes them as OTLP JSON,
one ``{"resourceSpans": [...]}`` document per line: that is what this reads.

Each trace is one agent run, turned into a record of the LLM gateway reader (``aisec.ingest.llm_gateway``) so the
same checks apply: prompt injection in user messages, indirect injection in tool results (high), a dangerous tool
called in the same run (critical after an injection), secrets in prompts or answers, unusual volume per caller.
Message content is opt-in in most instrumentations; traces without any are reported once, since the injection
checks need it. Nothing of the prompts, results or answers is kept.
"""
from __future__ import annotations

import json
from typing import Any

from aisec.core.models import Finding, Severity
from aisec.ingest import llm_gateway

SOURCE = "otel-genai"


def _documents(data: Any) -> list[dict]:
    items = data if isinstance(data, list) else [data]
    return [d for d in items if isinstance(d, dict) and isinstance(d.get("resourceSpans"), list)]


def _value(v: dict) -> Any:
    if not isinstance(v, dict):
        return None
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in v:
            return v[key]
    if "intValue" in v:
        return int(v["intValue"])
    if "arrayValue" in v:
        return [_value(x) for x in (v["arrayValue"] or {}).get("values", [])]
    if "kvlistValue" in v:
        return {kv.get("key"): _value(kv.get("value")) for kv in (v["kvlistValue"] or {}).get("values", [])}
    return None


def _attrs(items: list | None) -> dict:
    return {a.get("key"): _value(a.get("value")) for a in items or [] if isinstance(a, dict)}


def _spans(data: Any) -> list[dict]:
    out = []
    for doc in _documents(data):
        for rs in doc["resourceSpans"]:
            resource = _attrs((rs.get("resource") or {}).get("attributes"))
            for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
                for span in ss.get("spans") or []:
                    out.append({"trace": span.get("traceId", ""), "name": span.get("name", ""),
                                "start": int(span.get("startTimeUnixNano") or 0), "attrs": _attrs(span.get("attributes")),
                                "resource": resource})
    return out


def detect(data: Any) -> bool:
    return any(any(k.startswith("gen_ai.") for k in s["attrs"]) for s in _spans(data)[:500])


def _messages(raw: Any) -> list[dict]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    return [m for m in raw if isinstance(m, dict)] if isinstance(raw, list) else []


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _gateway_messages(raw: Any) -> tuple[list[dict], list[str]]:
    """GenAI messages -> chat messages ({"role", "content"}) and the tool calls they request."""
    out, calls = [], []
    for m in _messages(raw):
        role = str(m.get("role") or "")
        texts = []
        for part in m.get("parts") or []:
            if not isinstance(part, dict):
                continue
            kind = part.get("type")
            if kind == "text":
                texts.append(_as_text(part.get("content")))
            elif kind == "tool_call_response":
                out.append({"role": "tool", "content": _as_text(part.get("result", part.get("response")))})
            elif kind == "tool_call" and part.get("name"):
                calls.append(str(part["name"]))
        if texts:
            out.append({"role": role, "content": "\n".join(texts)})
    return out, calls


def to_records(data: Any) -> tuple[list[dict], int]:
    """One LLM gateway record per trace (agent run); and how many runs carried no message content at all."""
    traces: dict[str, dict] = {}
    for s in _spans(data):
        a = s["attrs"]
        op = a.get("gen_ai.operation.name")
        if not op and not any(k.startswith("gen_ai.") for k in a):
            continue
        t = traces.setdefault(s["trace"] or s["name"], {
            "messages": [], "seen": set(), "answer": [], "tools": [], "model": "", "agent": "", "service": "",
            "start": 0, "content": False})
        t["start"] = min(filter(None, [t["start"], s["start"]])) if s["start"] else t["start"]
        t["agent"] = t["agent"] or str(a.get("gen_ai.agent.name") or "")
        t["service"] = t["service"] or str(s["resource"].get("service.name") or "")
        t["model"] = t["model"] or str(a.get("gen_ai.request.model") or a.get("gen_ai.response.model") or "")
        inputs, _ = _gateway_messages(a.get("gen_ai.input.messages"))
        outputs, calls = _gateway_messages(a.get("gen_ai.output.messages"))
        t["content"] = t["content"] or bool(inputs or outputs) or "gen_ai.tool.call.result" in a
        for m in inputs:  # each chat span repeats the history: keep every message once
            key = (m["role"], m["content"])
            if key not in t["seen"]:
                t["seen"].add(key)
                t["messages"].append(m)
        t["answer"] += [m["content"] for m in outputs if m["role"] == "assistant"]
        t["tools"] += calls
        if op == "execute_tool":
            name = str(a.get("gen_ai.tool.name") or "")
            if name:
                t["tools"].append(name)
            result = _as_text(a.get("gen_ai.tool.call.result"))
            if result and ("tool", result) not in t["seen"]:
                t["seen"].add(("tool", result))
                t["messages"].append({"role": "tool", "content": result})
    records = []
    for trace_id, t in traces.items():
        tools = list(dict.fromkeys(t["tools"]))
        records.append({
            "id": f"trace {trace_id}"[:80], "call_type": "otel-genai", "model": t["model"],
            "end_user": t["agent"] or t["service"] or "unknown", "startTime": t["start"] / 1e9 if t["start"] else None,
            "messages": t["messages"],
            "response": {"choices": [{"message": {"content": "\n".join(t["answer"]), "tool_calls": [
                {"function": {"name": n}} for n in tools]}}]}})
    return records, sum(not t["content"] for t in traces.values())


def parse(data: Any) -> list[Finding]:
    records, blind = to_records(data)
    findings = llm_gateway.parse(records)
    for f in findings:
        f.source = SOURCE
        f.tags = list(dict.fromkeys([*f.tags, "otel"]))
        f.title = f.title.replace("request(s)", "agent run(s)")
        f.description = f.description.replace("request(s)", "agent run(s)")
    if blind:
        findings.append(Finding(
            source=SOURCE, rule_id="otel-genai-no-message-content", severity=Severity.INFO,
            title=f"GenAI traces without message content ({blind} of {len(records)} agent run(s)): prompt injection "
                  "not checked there",
            resource="otel-genai", category="llm",
            description="The spans carry models, tokens and tool names but no messages or tool results, so the "
                        "injection and secret checks could not run. Most instrumentations leave content out by "
                        "default.",
            remediation="Turn message capture on where the traces stay inside your security boundary (for the "
                        "OpenTelemetry Python instrumentations: OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true), "
                        "or run the agents behind aisec's MCP gateway.",
            tags=["llm", "otel", "coverage"]))
    return findings
