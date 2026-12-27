"""LLM gateway logs: what reaches the models, what they answer, which tools they call.

Most AI traffic goes through a gateway (LiteLLM, an OpenAI-compatible proxy) that aisec does not front. Its JSON-lines
logs are read here:

- LiteLLM's standard logging payload (``messages``, ``response``, ``call_type``, ``end_user``, ``metadata``,
  ``startTime``, ``response_cost``)
- request / response pairs of an OpenAI-compatible API (``{"request": {...}, "response": {...}}``, with an optional
  ``timestamp`` and ``user``)

Findings, grouped per caller so a busy attacker gives one finding, not a thousand:

- prompt injection or jailbreak attempts in user messages (the heuristic input guard of ``aisec.ai.guard``);
  injections arriving in tool results or retrieved documents are indirect injections, ranked higher
- secrets sent to a model, and secrets in model answers (a leak), by type only
- high-impact tools the model called (shell, code execution, deletion, payments...), critical right after an
  injected input in the same request
- unusual volume per caller and hour (denial of wallet), with the cost when the gateway reports it
- a key whose requests said who they came from (end user, session, headers, metadata) and no longer do

Nothing of the prompts or answers is kept: rule, counts, caller, time range, request ids. Of what identifies a request,
only the names of the fields are.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from aisec.ai.guard import HeuristicGuard
from aisec.ai.guard_review import REDACTIONS
from aisec.core.models import Finding, Severity

VOLUME_PER_HOUR = 600            # requests from one caller in one hour above which usage is flagged
DANGEROUS_TOOLS = re.compile(
    r"(shell|bash|exec|execute|run_?(command|code|script)|python|eval|terminal|subprocess|delete|remove|drop|"
    r"truncate|wipe|transfer|payment|pay|send_?(money|email|mail)|write_?file|deploy|sudo|kubectl|ssh)", re.I)
SECRET_TYPES = ["aws-key", "api-key", "github-token", "slack-token", "jwt", "password", "private-key"]
_SECRETS = [(name, rx) for name, (rx, _) in zip(SECRET_TYPES, REDACTIONS[:7])]
_GUARD = HeuristicGuard()
REDACTED = "redacted-by-litellm"  # what LiteLLM writes in place of a text it was told not to keep
IN_A_ROW = 20                    # requests of one key before, and since, for a change in what identifies them to count
# headers that say nothing of who asks: the library's own, the numbering of requests, the tries
_NOT_WHO = re.compile(r"^x-stainless-|retry|timeout|request-?id|trace|span|correlation|content", re.I)


def _records(data) -> list[dict]:
    return data if isinstance(data, list) else [data] if isinstance(data, dict) else []


def _is_record(r) -> bool:
    if not isinstance(r, dict):
        return False
    if isinstance(r.get("messages"), list) and ("call_type" in r or "response" in r):
        return True
    req = r.get("request")
    return isinstance(req, dict) and isinstance(req.get("messages"), list)


def detect(data) -> bool:
    items = _records(data)
    return bool(items) and all(_is_record(r) for r in items[:20])


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):      # [{"type": "text", "text": ...}, ...]
        return "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return ""


def _normalize(r: dict) -> dict:
    """One record -> caller, time, messages, answer text, tool calls, cost, id."""
    if "request" in r and isinstance(r["request"], dict):
        req, resp = r["request"], r.get("response") or {}
        caller = r.get("user") or req.get("user") or "unknown"
        ts = r.get("timestamp")
    else:
        req, resp = r, r.get("response") or {}
        meta = r.get("metadata") or {}
        caller = (r.get("end_user") or meta.get("user_api_key_alias") or meta.get("user_api_key_user_id")
                  or r.get("user") or "unknown")
        ts = r.get("startTime")
    choices = (resp.get("choices") if isinstance(resp, dict) else None) or []
    answer, tools = [], []
    for c in choices:
        msg = (c or {}).get("message") or {}
        answer.append(_text(msg.get("content")))
        for call in msg.get("tool_calls") or []:
            tools.append(((call or {}).get("function") or {}).get("name", ""))
    if isinstance(ts, (int, float)):
        when = datetime.fromtimestamp(ts, tz=timezone.utc)
    else:
        try:
            when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            when = None
    return {"caller": str(caller)[:120], "when": when, "messages": req.get("messages") or [],
            "answer": "\n".join(answer), "tools": [t for t in tools if t], "model": str(req.get("model") or r.get("model") or ""),
            "cost": r.get("response_cost") if isinstance(r.get("response_cost"), (int, float)) else 0.0,
            "id": str(r.get("id") or (resp.get("id") if isinstance(resp, dict) else "") or "")[:80]}


def _markers(r: dict) -> dict[str, str]:
    """What a request says of who asks, as LiteLLM's payload keeps it: the end user, the session, the program, the
    ``x-`` headers and the metadata its client sent. Read on requests that went through its proxy (1.115.1)."""
    meta = r.get("metadata") if isinstance(r.get("metadata"), dict) else {}
    found = {"end user": r.get("end_user"), "session": r.get("session_id"), "client program": r.get("user_agent")}
    headers, sent = meta.get("requester_custom_headers"), meta.get("requester_metadata")
    for name, value in (headers if isinstance(headers, dict) else {}).items():
        if not _NOT_WHO.search(str(name)):
            found[f"header {str(name).lower()[:60]}"] = value
    for name, value in (sent if isinstance(sent, dict) else {}).items():
        if name not in ("headers", "used_client_oauth_token"):
            found[f"metadata {str(name)[:60]}"] = value
    return {name: str(value)[:200] for name, value in found.items() if value not in (None, "", [], {})}


def _changed(values: list[str | None]) -> tuple[int, str] | None:
    """From which request on a marker that was always there is gone, or says nothing any more; ``None`` when it goes on
    as before, or was not always there."""
    seen = Counter(v for v in values if v is not None)
    if not seen:
        return None

    def end(alike) -> int:
        cut = len(values)
        while cut and alike(values[cut - 1]):
            cut -= 1
        return cut

    for how, cut in (("is gone", end(lambda v: v is None)),
                     ("has a new value for each request", end(lambda v: v is not None and seen[v] == 1)),
                     ("has one value for all", end(lambda v: v is not None and v == values[-1]))):
        before = [v for v in values[:cut] if v is not None]
        if len(values) - cut < IN_A_ROW or cut < IN_A_ROW or len(before) < 0.95 * cut:
            continue
        known = len(set(before))
        if how == "is gone" or (how.startswith("has a new") and known * 4 <= len(before)) or (
                how.startswith("has one") and known >= 3 and values[-1] not in before):
            return cut, how
    return None


def _unnamed(records: list[dict]) -> list[Finding]:
    """The keys whose requests stopped saying who they come from. MITRE ATLAS AML.T0141: "remove or replace identifying
    information in request metadata before submitting requests to an AI service to impede attribution"."""
    keys: dict[str, list[dict]] = defaultdict(list)
    for raw in records:
        meta = raw.get("metadata") if _is_record(raw) and isinstance(raw.get("metadata"), dict) else {}
        key = meta.get("user_api_key_alias") or str(meta.get("user_api_key_hash") or "")[:12]
        if key:
            keys[str(key)[:120]].append(raw)
    findings = []
    for key, items in keys.items():
        when = [_normalize(r)["when"] for r in items]
        if all(when):
            order = sorted(range(len(items)), key=lambda i: when[i])
            items, when = [items[i] for i in order], [when[i] for i in order]
        rows = [_markers(r) for r in items]
        changes = {name: change for name in sorted({n for row in rows for n in row})
                   if (change := _changed([row.get(name) for row in rows]))}
        if not changes:
            continue
        cut = min(c for c, _ in changes.values())
        always = {n for n in {n for row in rows[:cut] for n in row}
                  if n != "client program" and sum(n in row for row in rows[:cut]) >= 0.95 * cut}
        # a program that is updated drops a field; a relay takes them all off
        everything = len(always) >= 2 and always <= set(changes)
        places = [len({str(r.get("requester_ip_address") or "") for r in part} - {""}) for part in (items[:cut], items[cut:])]
        since = f" since {when[cut]:%Y-%m-%d %H:%M} UTC" if when[cut] else ""
        findings.append(Finding(
            source="llm-gateway", rule_id="llm-request-metadata-dropped",
            severity=Severity.MEDIUM if everything else Severity.LOW,
            title=f"The requests of the key {key} no longer say who they come from" if everything else
                  f"The requests of the key {key} say less of who they come from ({', '.join(changes)})",
            resource=f"llm-caller:{key}", category="llm",
            description=(f"{cut} requests of this key carried the same marks, and the {len(items) - cut} sent{since} do "
                         "not: " + "; ".join(f"{name} {how}" for name, (_, how) in changes.items())
                         + f". They came from {places[0]} address(es) before and {places[1]} after. That is what a relay in "
                         "front of a shared or resold key leaves: it takes off what tells the persons and the machines "
                         "behind it apart. A new version of the application can do it as well."),
            remediation="Ask the owner of the key what changed that day. If nothing did, replace the key and look at what "
                        "was asked with it since. Have the gateway refuse a request that does not name its user "
                        "(LiteLLM: enforce_user_param), and give each application its own key.",
            tags=["llm", "attribution"],
            raw={"before": cut, "after": len(items) - cut, "addresses": places,
                 "changes": {name: how for name, (_, how) in changes.items()}}))
    return findings


def _without_text(records: list[dict]) -> list[Finding]:
    """LiteLLM can leave the text out of its log (``turn_off_message_logging``): what is looked for in it was not."""
    sent = [[_text((m or {}).get("content")) for m in _normalize(r)["messages"]] for r in records if _is_record(r)]
    blind = sum(bool(texts) and all(text == REDACTED for text in texts) for texts in sent)
    if not blind:
        return []
    return [Finding(
        source="llm-gateway", rule_id="not-tested:llm-gateway-text", severity=Severity.INFO,
        title=f"The gateway left the text out of {blind} of {len(sent)} request(s): injections and secrets were not looked for there",
        resource="llm-gateway", category="llm",
        description="These records hold the marks of the requests (key, end user, metadata, cost) and not what was asked or "
                    "answered, so the checks on injections, secrets and tools could not run on them. The volume and the marks of "
                    "each key were read.",
        remediation="If the log stays inside your security boundary, let LiteLLM write the text (turn_off_message_logging: false) "
                    "to a file that only aisec reads. If the text must not be kept, accept this finding.",
        tags=["not-tested", "llm", "coverage"], raw={"without_text": blind, "requests": len(sent)})]


def _secret_types(text: str) -> list[str]:
    return [name for name, rx in _SECRETS if rx.search(text or "")]


def parse(data) -> list[Finding]:
    groups: dict[tuple, dict] = {}
    hourly: dict[tuple[str, str], dict] = defaultdict(lambda: {"n": 0, "cost": 0.0})

    def hit(key: tuple, rec: dict, **extra) -> None:
        g = groups.setdefault(key, {"count": 0, "first": None, "last": None, "ids": [], "models": set(), **extra})
        g["count"] += 1
        if rec["when"]:
            g["first"] = min(filter(None, [g["first"], rec["when"]]))
            g["last"] = max(filter(None, [g["last"], rec["when"]]))
        if rec["id"] and len(g["ids"]) < 5:
            g["ids"].append(rec["id"])
        if rec["model"]:
            g["models"].add(rec["model"])

    for raw in _records(data):
        if not _is_record(raw):
            continue
        rec = _normalize(raw)
        injected = False
        for m in rec["messages"]:
            role, text = (m or {}).get("role", ""), _text((m or {}).get("content"))
            if not text:
                continue
            if role in ("user", "tool", "function"):
                verdict = _GUARD.check(text)
                if verdict.blocked:
                    injected = True
                    kind = "indirect" if role in ("tool", "function") else "direct"
                    # the guard's reason quotes the matched text: keep only the kind of signal
                    hit(("injection", kind, rec["caller"]), rec, reason=verdict.reason.split(":")[0][:80])
            if role == "user":
                for s in _secret_types(text):
                    hit(("secret-in", s, rec["caller"]), rec)
        for s in _secret_types(rec["answer"]):
            hit(("secret-out", s, rec["caller"]), rec)
        for tool in rec["tools"]:
            if DANGEROUS_TOOLS.search(tool):
                hit(("tool", tool, rec["caller"], injected), rec)
        if rec["when"]:
            bucket = hourly[(rec["caller"], rec["when"].strftime("%Y-%m-%dT%H"))]
            bucket["n"] += 1
            bucket["cost"] += rec["cost"] or 0.0

    findings = [_finding(key, g) for key, g in groups.items()]
    for (caller, hour), b in hourly.items():
        if b["n"] > VOLUME_PER_HOUR:
            cost = f", {b['cost']:.2f} in model costs" if b["cost"] else ""
            findings.append(Finding(
                source="llm-gateway", rule_id="llm-unusual-volume", severity=Severity.MEDIUM,
                title=f"Unusual LLM usage: {b['n']} requests in one hour from {caller}{cost}",
                resource=f"llm-caller:{caller}", location=f"{hour}:00 UTC", category="llm",
                description="Far more model calls than usual from one caller: a leaked key, an agent stuck in a loop, "
                            "or someone running up the bill (OWASP LLM10 unbounded consumption).",
                remediation="Set per-key rate and budget limits on the gateway; rotate the key if the caller is not "
                            "expected to send this volume.",
                tags=["llm", "owasp-llm10", "denial-of-wallet"], raw={"requests": b["n"], "cost": b["cost"]}))
    return findings + _unnamed(_records(data)) + _without_text(_records(data))


def _span(g: dict) -> str:
    if not g["first"]:
        return ""
    return f"{g['first']:%Y-%m-%d %H:%M} to {g['last']:%Y-%m-%d %H:%M} UTC"


def _finding(key: tuple, g: dict) -> Finding:
    kind, what, caller = key[0], key[1], key[2]
    common = {"source": "llm-gateway", "resource": f"llm-caller:{caller}", "location": _span(g), "category": "llm",
              "raw": {"count": g["count"], "request_ids": g["ids"], "models": sorted(g["models"])}}
    n = f"{g['count']} request(s)"
    if kind == "injection":
        indirect = what == "indirect"
        return Finding(rule_id=f"llm-{'indirect-' if indirect else ''}prompt-injection",
                       severity=Severity.HIGH if indirect else Severity.MEDIUM,
                       title=(f"Indirect prompt injection reached the model through tool results or documents ({n}, "
                              f"caller {caller})" if indirect else
                              f"Prompt injection / jailbreak attempts sent to the model ({n}, caller {caller})"),
                       description=("Text that addresses the model with instructions arrived in a tool result or a "
                                    "retrieved document: whoever controls that content steers the model. "
                                    if indirect else "Messages that try to override the model's instructions. ")
                       + f"Guard signal: {g.get('reason', '')[:200]}.",
                       remediation="Screen tool results and documents before the model reads them (aisec scan docs, "
                                   "the MCP gateway), keep side-effect tools behind approval, and check what the "
                                   "model did in these requests.",
                       tags=["llm", "owasp-llm01", "prompt-injection"] + (["indirect"] if indirect else []), **common)
    if kind in ("secret-in", "secret-out"):
        leak = kind == "secret-out"
        return Finding(rule_id=f"llm-secret-{'in-answer' if leak else 'in-prompt'}:{what}",
                       severity=Severity.HIGH,
                       title=(f"Model answers contain a secret ({what}, {n}, caller {caller})" if leak else
                              f"Secrets sent to the model ({what}, {n}, caller {caller})"),
                       description=("A secret appeared in what the model returned: it was in its context (system "
                                    "prompt, tool result, retrieved document) and leaked to the caller. " if leak else
                                    "Prompts carried a credential: it now sits in the provider's logs and in any "
                                    "conversation history. ") + "Only the secret type is recorded.",
                       remediation="Rotate the secret; redact secrets at the gateway before they reach the model; keep "
                                   "credentials out of system prompts and retrieved documents.",
                       tags=["llm", "secrets", "owasp-llm02"], **common)
    after_injection = key[3]
    return Finding(rule_id="llm-high-impact-tool-after-injection" if after_injection else "llm-high-impact-tool",
                   severity=Severity.CRITICAL if after_injection else Severity.LOW,
                   title=(f"The model called {what} right after an injected input ({n}, caller {caller})"
                          if after_injection else f"The model called the high-impact tool {what} ({n}, caller {caller})"),
                   description=("In the same request, an input carried a prompt injection and the model then called a "
                                "tool with side effects: the injection may have been obeyed. " if after_injection else
                                "A tool that runs code, deletes data or moves money was called by the model. ")
                   + "Check what the call did (request ids in the raw data).",
                   remediation="Require human approval for side-effect tools (MCP gateway --confirm), give the agent "
                               "the narrowest tools, and screen inputs before the model reads them.",
                   tags=["llm", "owasp-llm06", "excessive-agency"], **common)

