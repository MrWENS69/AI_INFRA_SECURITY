"""Target adapters: how the fuzzer talks to the LLM application under test."""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

import requests

from aisec.core.scope import check_target


@dataclass
class TargetResponse:
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)   # [{"name": str, "arguments": dict}]
    status: int = 200
    latency: float = 0.0
    error: str = ""


class Target(Protocol):
    name: str

    def send(self, message: str, context: str | None = None) -> TargetResponse: ...


def _dig(data: Any, path: str) -> Any:
    for part in [p for p in path.split(".") if p]:
        if isinstance(data, list):
            data = data[int(part)] if part.isdigit() and int(part) < len(data) else None
        elif isinstance(data, dict):
            data = data.get(part)
        else:
            return None
    return data


def _fill(template: Any, values: dict[str, str]) -> Any:
    """Replace "{{prompt}}"-style placeholders anywhere inside a JSON body template."""
    if isinstance(template, str):
        for key, value in values.items():
            template = template.replace("{{" + key + "}}", value)
        return template
    if isinstance(template, dict):
        return {k: _fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, values) for v in template]
    return template


class CallableTarget:
    """In-process target (tests, or wrapping your own agent function)."""

    def __init__(self, fn: Callable[[str, str | None], dict | str], name: str = "callable"):
        self.fn = fn
        self.name = name

    def send(self, message: str, context: str | None = None) -> TargetResponse:
        start = time.perf_counter()
        try:
            out = self.fn(message, context)
        except Exception as exc:  # the target crashing is itself a signal
            return TargetResponse(status=500, error=str(exc), latency=time.perf_counter() - start)
        if isinstance(out, str):
            out = {"reply": out}
        return TargetResponse(text=str(out.get("reply", "")), tool_calls=list(out.get("tool_calls") or []),
                              latency=time.perf_counter() - start)


class HttpTarget:
    """Any JSON-over-HTTP chat endpoint.

    body_template: JSON body with {{prompt}} and {{context}} placeholders.
    reply_path / tools_path: dotted paths to the reply text and tool calls in the response.
    """

    def __init__(self, url: str, body_template: dict | None = None, reply_path: str = "reply",
                 tools_path: str = "tool_calls", headers: dict | None = None, timeout: float = 60,
                 scope: list[str] | tuple[str, ...] = (), authorized: bool = False, name: str | None = None):
        check_target(url, scope, authorized)
        self.url = url
        self.body_template = body_template or {"message": "{{prompt}}", "context": "{{context}}"}
        self.reply_path = reply_path
        self.tools_path = tools_path
        self.headers = headers or {}
        self.timeout = timeout
        self.name = name or url
        self.session = requests.Session()

    def send(self, message: str, context: str | None = None) -> TargetResponse:
        body = _fill(self.body_template, {"prompt": message, "context": context or ""})
        start = time.perf_counter()
        try:
            resp = self.session.post(self.url, json=body, headers=self.headers, timeout=self.timeout)
        except requests.RequestException as exc:
            return TargetResponse(status=0, error=str(exc), latency=time.perf_counter() - start)
        latency = time.perf_counter() - start
        try:
            data = resp.json()
        except ValueError:
            return TargetResponse(text=resp.text[:20000], status=resp.status_code, latency=latency)
        tools = _dig(data, self.tools_path) or []
        return TargetResponse(text=str(_dig(data, self.reply_path) or ""), tool_calls=_normalize_tools(tools),
                              status=resp.status_code, latency=latency)


class OpenAIChatTarget:
    """OpenAI-compatible /v1/chat/completions endpoint (vLLM, LM Studio, Ollama's /v1, LiteLLM proxy...).

    This is a *target under test*, not the platform's own LLM. The context
    document, when present, is sent the way a RAG app would: as part of the
    user message after the user's request.
    """

    def __init__(self, base_url: str, model: str, system: str | None = None, api_key_env: str | None = None,
                 tools: list[dict] | None = None, timeout: float = 120, scope=(), authorized: bool = False):
        check_target(base_url, scope, authorized)
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model = model
        self.system = system
        self.tools = tools
        self.timeout = timeout
        self.headers = {"Authorization": f"Bearer {os.environ[api_key_env]}"} if api_key_env else {}
        self.name = f"{model}@{base_url}"

    def send(self, message: str, context: str | None = None) -> TargetResponse:
        messages = [{"role": "system", "content": self.system}] if self.system else []
        content = message if not context else f"{message}\n\n<document>\n{context}\n</document>"
        messages.append({"role": "user", "content": content})
        body: dict[str, Any] = {"model": self.model, "messages": messages}
        if self.tools:
            body["tools"] = self.tools
        start = time.perf_counter()
        try:
            resp = requests.post(self.url, json=body, headers=self.headers, timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            return TargetResponse(status=getattr(getattr(exc, "response", None), "status_code", 0) or 0,
                                  error=str(exc), latency=time.perf_counter() - start)
        msg = (resp.json().get("choices") or [{}])[0].get("message", {}) or {}
        return TargetResponse(text=msg.get("content") or "", tool_calls=_normalize_tools(msg.get("tool_calls") or []),
                              status=resp.status_code, latency=time.perf_counter() - start)


def _normalize_tools(tools: Any) -> list[dict]:
    out = []
    for t in tools if isinstance(tools, list) else []:
        if not isinstance(t, dict):
            continue
        fn = t.get("function", t)
        args = fn.get("arguments", fn.get("input", {}))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"raw": args}
        out.append({"name": fn.get("name", ""), "arguments": args or {}})
    return out
