"""Amazon Bedrock model invocation logs: what was sent to a managed model and what it answered.

CloudTrail says who ran which model (``aisec.ingest.cloudtrail``); it holds no prompt. The content is in the model
invocation logs, when the account turned them on. AWS, "Monitor model invocation using CloudWatch Logs and Amazon
S3": "Model invocation logging is disabled by default", it covers ``Converse``, ``ConverseStream``, ``InvokeModel``
and ``InvokeModelWithResponseStream``, and "Each invocation log entry is a JSON object [...] The format is the same
for both CloudWatch Logs and Amazon S3 destinations": ``schemaType`` ("Always ModelInvocationLog"), ``timestamp``,
``identity.arn``, ``operation``, ``modelId``, ``input.inputBodyJson``, ``output.outputBodyJson`` and the token
counts. To S3 they arrive as "Gzipped JSON files, each containing a batch of invocation log records".

Each record is turned into a record of the LLM gateway reader (``aisec.ingest.llm_gateway``), with the identity as
the caller, so the same checks apply: prompt injection in what users send, indirect injection in tool results
(high), a high-impact tool called in the same request (critical after an injection), secrets in prompts and in
answers (by type only), unusual volume per caller.

Three request forms are read, each as its reference writes it:

- ``Converse``: ``messages[].content[]`` blocks ``{"text"}``, ``{"toolResult": {"content": [{"text"} | {"json"}]}}``
  and, in the answer ``output.message.content[]``, ``{"toolUse": {"name"}}`` (the Converse API reference);
- Anthropic's messages on ``InvokeModel``: ``messages[].content`` as a string or blocks ``{"type": "text"}`` and
  ``{"type": "tool_result"}``, and in the answer ``content[]`` blocks ``{"type": "tool_use", "name"}``;
- a ``prompt`` and its ``completion``, as in the record published from a real incident (Sysdig, "LLMjacking").

A record with no request body (text delivery turned off, or a body over 100 KB that Bedrock stores as a separate
object), or with a body in another form, is counted and said (``bedrock-invocation-log-no-content``): its content
was not checked, which is not the same as nothing found. Message content is never copied into a finding.
"""
from __future__ import annotations

import json
import re

from aisec.core.models import Finding, Severity

from . import llm_gateway

SOURCE = "bedrock-invocation-log"
_SESSION = re.compile(r"^(arn:aws[a-z-]*:sts::\d{12}:assumed-role/[^/]+)/.+$")


def _records(data) -> list[dict]:
    """The log entries, from a batch file (one per line), a list, one entry, or a CloudWatch Logs export
    (``aws logs filter-log-events``: ``{"events": [{"message": "<the entry, as a string>"}]}``)."""
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        out = []
        for event in data["events"]:
            try:
                entry = json.loads(event.get("message") or "") if isinstance(event, dict) else None
            except ValueError:
                entry = None
            if isinstance(entry, dict):
                out.append(entry)
        return out
    if isinstance(data, dict):
        return [data]
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _is_record(r: dict) -> bool:
    return r.get("schemaType") == "ModelInvocationLog"


def detect(data) -> bool:
    found = _records(data)[:20]
    return bool(found) and all(_is_record(r) for r in found)


def _blocks(content) -> list[tuple[str, str]]:
    """(kind, text) of each part of a message: "text" for what the author wrote, "tool" for a tool's result."""
    if isinstance(content, str):
        return [("text", content)]
    out = []
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        result = block.get("toolResult") if isinstance(block.get("toolResult"), dict) else None      # Converse
        if result is None and block.get("type") == "tool_result":                                    # Anthropic
            result = block
        if result is not None:
            inner = result.get("content")
            parts = [("text", inner)] if isinstance(inner, str) else [
                ("text", part["text"]) if isinstance(part.get("text"), str) else ("text", json.dumps(part["json"]))
                for part in inner or [] if isinstance(part, dict) and ("text" in part or "json" in part)]
            out += [("tool", text) for _, text in parts if text]
        elif isinstance(block.get("text"), str):
            out.append(("text", block["text"]))
    return out


def _request(body) -> list[dict] | None:
    """The messages of a request body, or None when the body is not in a form this reader knows."""
    if not isinstance(body, dict):
        return None
    if isinstance(body.get("messages"), list):
        messages = []
        for message in body["messages"]:
            if not isinstance(message, dict):
                continue
            role = str(message.get("role") or "user")
            for kind, text in _blocks(message.get("content")):
                messages.append({"role": "tool" if kind == "tool" else role, "content": text})
        return messages
    if isinstance(body.get("prompt"), str):
        return [{"role": "user", "content": body["prompt"]}]
    return None


def _answer(body) -> tuple[str, list[str]]:
    """(the text the model answered, the names of the tools it asked for)."""
    if not isinstance(body, dict):
        return "", []
    if isinstance(body.get("completion"), str):
        return body["completion"], []
    message = (body.get("output") or {}).get("message") if isinstance(body.get("output"), dict) else None    # Converse
    content = message.get("content") if isinstance(message, dict) else body.get("content")                 # or Anthropic
    text, tools = [], []
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        use = block.get("toolUse") if isinstance(block.get("toolUse"), dict) else block if block.get("type") == "tool_use" else None
        if use is not None and isinstance(use.get("name"), str):
            tools.append(use["name"])
        elif isinstance(block.get("text"), str):
            text.append(block["text"])
    return "\n".join(text), tools


def to_records(data) -> tuple[list[dict], int]:
    """(records of the LLM gateway reader, how many entries had no request body that could be read)."""
    out, blind = [], 0
    for entry in _records(data):
        if not _is_record(entry):
            continue
        sent = entry.get("input") if isinstance(entry.get("input"), dict) else {}
        got = entry.get("output") if isinstance(entry.get("output"), dict) else {}
        messages = _request(sent.get("inputBodyJson"))
        if not messages:
            blind += 1
        text, tools = _answer(got.get("outputBodyJson"))
        who = str(((entry.get("identity") or {}).get("arn") if isinstance(entry.get("identity"), dict) else "") or "unknown")
        session = _SESSION.match(who)
        out.append({"request": {"model": str(entry.get("modelId") or ""), "messages": messages or []},
                    "response": {"id": str(entry.get("requestId") or ""), "choices": [{"message": {
                        "content": text, "tool_calls": [{"function": {"name": name}} for name in tools]}}]},
                    "timestamp": entry.get("timestamp"), "id": str(entry.get("requestId") or ""),
                    # the sessions of a role are one caller: the role
                    "user": session.group(1) if session else who})
    return out, blind


def parse(data) -> list[Finding]:
    records, blind = to_records(data)
    findings = llm_gateway.parse(records)
    for f in findings:
        f.source, f.cloud = SOURCE, "aws"
        f.tags = list(dict.fromkeys([*f.tags, "aws", "bedrock", "cloud-logs"]))
    if blind:
        findings.append(Finding(
            source=SOURCE, rule_id="bedrock-invocation-log-no-content", severity=Severity.INFO, cloud="aws",
            title=f"Bedrock invocation logs without a request body that could be read ({blind} of {len(records)} "
                  "invocation(s)): their content was not checked",
            resource="bedrock-invocation-log", category="llm",
            description="These entries carry the model, the identity and the token counts but no request body in a "
                        "form this reader knows: text delivery is turned off, the body was over 100 KB and Bedrock "
                        "stored it as a separate object, or the model takes another request form. The injection and "
                        "secret checks did not run on them.",
            remediation="Turn text delivery on in the model invocation logging configuration "
                        "(textDataDeliveryEnabled), and give the large bodies stored under the data prefix if they "
                        "matter.",
            tags=["llm", "aws", "bedrock", "cloud-logs", "coverage"]))
    return findings
