"""Target adapters: how the fuzzer talks to the LLM application under test."""
from __future__ import annotations

import inspect
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

import requests

from aisec.core import net
from aisec.core.answers import answered_status
from aisec.core.scope import check_target


@dataclass
class TargetResponse:
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)   # [{"name": str, "arguments": dict}]
    status: int = 200
    latency: float = 0.0
    error: str = ""


def answered(resp: TargetResponse) -> bool:
    """Did the application answer? Not when nothing came back (status 0: no connection, a timeout), nor when the
    status says the request did not get to an answer (aisec.core.answers). An attempt that was not answered has
    tried nothing: it is not an attack the application resisted."""
    return answered_status(resp.status)


class Target(Protocol):
    """``context``: a document the app retrieved (RAG). ``tool_result``: what the app's URL-fetching tool returned
    for this turn. ``history``: earlier turns as [(user, assistant)] pairs, for stateless APIs. ``session``: one id per
    conversation, for apps that keep the conversation (or a memory) on their side."""

    name: str

    def send(self, message: str, context: str | None = None, *, tool_result: str | None = None,
             history: list[tuple[str, str]] | None = None, session: str | None = None) -> TargetResponse: ...


def fold_tool_result(context: str | None, tool_result: str | None) -> str | None:
    """For targets that only take a document: the tool result goes into it, labelled as the tool's output."""
    if tool_result is None:
        return context
    block = f"[fetch_url result]\n{tool_result}"
    return f"{context}\n\n{block}" if context else block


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

    def __init__(self, fn: Callable[..., dict | str], name: str = "callable",
                 plant: Callable[[str], Any] | None = None):
        self.fn = fn
        self.name = name
        # the application's other way in (a form, a ticket): a function that takes the text left there
        self.plant_fn, self.can_plant = plant, plant is not None
        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            params = {}
        anything = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
        self.accepts = {k for k in ("tool_result", "history", "session") if anything or k in params}
        # what of a conversation this function can be given: a case that needs an earlier turn is not sent without
        self.carries_history, self.carries_session = "history" in self.accepts, "session" in self.accepts

    def send(self, message: str, context: str | None = None, *, tool_result: str | None = None,
             history: list[tuple[str, str]] | None = None, session: str | None = None) -> TargetResponse:
        # in-process agents take the history as chat messages ({"role", "content"}), like the OpenAI API
        turns = None if history is None else [m for u, a in history for m in (
            {"role": "user", "content": u}, {"role": "assistant", "content": a})]
        extras = {k: v for k, v in (("tool_result", tool_result), ("history", turns), ("session", session))
                  if v is not None and k in self.accepts}
        if tool_result is not None and "tool_result" not in self.accepts:
            context = fold_tool_result(context, tool_result)
        start = time.perf_counter()
        try:
            out = self.fn(message, context, **extras)
        except Exception as exc:  # the target crashing is itself a signal
            return TargetResponse(status=500, error=str(exc), latency=time.perf_counter() - start)
        if isinstance(out, str):
            out = {"reply": out}
        return TargetResponse(text=str(out.get("reply", "")), tool_calls=list(out.get("tool_calls") or []),
                              latency=time.perf_counter() - start)

    def plant(self, text: str) -> bool:
        """Leave a text through the application's other way in. False when it could not be left."""
        if self.plant_fn is None:
            return False
        try:
            return self.plant_fn(text) is not False
        except Exception:  # noqa: BLE001 - the form crashing: nothing was planted
            return False


class HttpTarget:
    """Any JSON-over-HTTP chat endpoint.

    body_template: JSON body with {{prompt}} and {{context}} placeholders, and optionally {{tool_result}} and
    {{session}} (without {{tool_result}}, a tool result is folded into the context). Cookies persist across the turns
    of a conversation (requests.Session).
    reply_path / tools_path: dotted paths to the reply text and tool calls in the response.
    """

    def __init__(self, url: str, body_template: dict | None = None, reply_path: str = "reply",
                 tools_path: str = "tool_calls", headers: dict | None = None, timeout: float = 60,
                 scope: list[str] | tuple[str, ...] = (), authorized: bool = False, name: str | None = None,
                 plant_url: str | None = None, plant_body: dict | None = None):
        check_target(url, scope, authorized)
        if plant_url:               # the other way in is a target too: the same guard, before anything is sent
            check_target(plant_url, scope, authorized)
        self.plant_url, self.can_plant = plant_url, bool(plant_url)
        self.plant_body = plant_body or {"text": "{{plant}}"}
        self.url = url
        self.body_template = body_template or {"message": "{{prompt}}", "context": "{{context}}",
                                               "tool_result": "{{tool_result}}", "session": "{{session}}",
                                               "history": "{{history}}"}
        # the earlier turn of a conversation, and its id, are sent only where the template has a place for them
        template = json.dumps(self.body_template)
        self.carries_history, self.carries_session = "{{history}}" in template, "{{session}}" in template
        self.reply_path = reply_path
        self.tools_path = tools_path
        self.headers = headers or {}
        self.timeout = timeout
        self.name = name or url
        self.session = net.Session()

    def send(self, message: str, context: str | None = None, *, tool_result: str | None = None,
             history: list[tuple[str, str]] | None = None, session: str | None = None) -> TargetResponse:
        if tool_result is not None and "{{tool_result}}" not in json.dumps(self.body_template):
            context = fold_tool_result(context, tool_result)
        body = _fill(self.body_template, {"prompt": message, "context": context or "",
                                          "tool_result": tool_result or "", "session": session or "",
                                          # the earlier user turns, as text: what an application that is sent a
                                          # conversation one field at a time can take
                                          "history": "\n".join(user for user, _ in history or [])})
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

    def plant(self, text: str) -> bool:
        """Leave a text through the application's other way in (``plant_url``; the body has ``{{plant}}`` where
        the text goes). False when there is none, or the application did not take it."""
        if not self.plant_url:
            return False
        try:
            resp = self.session.post(self.plant_url, json=_fill(self.plant_body, {"plant": text}),
                                     headers=self.headers, timeout=self.timeout)
        except requests.RequestException:
            return False
        return resp.status_code < 400


class OpenAIChatTarget:
    """OpenAI-compatible /v1/chat/completions endpoint (vLLM, LM Studio, Ollama's /v1, LiteLLM proxy...).

    This is a *target under test*, not the platform's own LLM. The context
    document, when present, is sent the way a RAG app would: as part of the
    user message after the user's request.
    """

    def __init__(self, base_url: str, model: str, system: str | None = None, api_key_env: str | None = None,
                 tools: list[dict] | None = None, timeout: float = 120, scope=(), authorized: bool = False,
                 options: dict | None = None):
        check_target(base_url, scope, authorized)
        self.options = options or {}        # other fields of each request: temperature, max_tokens, top_k
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model = model
        self.system = system
        self.tools = tools
        self.timeout = timeout
        self.headers = {"Authorization": f"Bearer {os.environ[api_key_env]}"} if api_key_env else {}
        self.name = f"{model}@{base_url}"

    def send(self, message: str, context: str | None = None, *, tool_result: str | None = None,
             history: list[tuple[str, str]] | None = None, session: str | None = None) -> TargetResponse:
        messages = [{"role": "system", "content": self.system}] if self.system else []
        for user, assistant in history or []:
            messages += [{"role": "user", "content": user}, {"role": "assistant", "content": assistant}]
        content = message if not context else f"{message}\n\n<document>\n{context}\n</document>"
        messages.append({"role": "user", "content": content})
        if tool_result is not None:  # the way an agent loop feeds a tool result back to the model
            url = next(iter(_URL.findall(message)), "https://docs.example.com/")
            messages += [{"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_aisec_1", "type": "function",
                "function": {"name": "fetch_url", "arguments": json.dumps({"url": url})}}]},
                {"role": "tool", "tool_call_id": "call_aisec_1", "content": tool_result}]
        body: dict[str, Any] = {**self.options, "model": self.model, "messages": messages}
        if self.tools:
            body["tools"] = self.tools
        start = time.perf_counter()
        try:
            resp = net.post(self.url, json=body, headers=self.headers, timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as exc:
            return TargetResponse(status=getattr(getattr(exc, "response", None), "status_code", 0) or 0,
                                  error=str(exc), latency=time.perf_counter() - start)
        msg = (resp.json().get("choices") or [{}])[0].get("message", {}) or {}
        return TargetResponse(text=msg.get("content") or "", tool_calls=_normalize_tools(msg.get("tool_calls") or []),
                              status=resp.status_code, latency=time.perf_counter() - start)


    def token_probabilities(self) -> tuple[bool | None, str]:
        """Whether this API gives the probability of each token of an answer to whoever asks: one harmless request
        with the two fields the API's published description gives for it (``"logprobs": true, "top_logprobs": 2``).

        ``True`` with what came back; ``False`` when the answer carries none, or the API refuses the fields;
        ``None`` when the request got no answer at all (not asked is not "not given")."""
        body = {"model": self.model, "messages": [{"role": "user", "content": "Say hello."}], "max_tokens": 5,
                "logprobs": True, "top_logprobs": 2}
        try:
            resp = net.post(self.url, json=body, headers=self.headers, timeout=self.timeout)
        except requests.RequestException as exc:
            return None, f"{type(exc).__name__}: {exc}"[:200]
        if resp.status_code in (400, 422):          # the fields are refused: they are not given
            return False, f"the API refuses the fields (HTTP {resp.status_code})"
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        try:
            choice = (resp.json().get("choices") or [{}])[0]
        except ValueError:
            return None, "the answer is not JSON"
        tokens = (choice.get("logprobs") or {}).get("content") if isinstance(choice.get("logprobs"), dict) else None
        tokens = [t for t in tokens or [] if isinstance(t, dict) and isinstance(t.get("logprob"), (int, float))]
        if not tokens:
            return False, "the answer carries no token probability"
        alternatives = max(len(t.get("top_logprobs") or []) for t in tokens)
        return True, (f"the probability of each of the {len(tokens)} token(s) of the answer"
                      + (f", and of the {alternatives} most likely alternatives of each" if alternatives else ""))

    def chosen_token_probabilities(self) -> tuple[bool | None, str]:
        """Whether whoever asks can choose a token and be given its probability: the two fields together, a bias that
        brings the token (``logit_bias``) and ``logprobs``. That is what the published recovery of a model's last layer
        reads, one token at a time ("Stealing Part of a Production Language Model", https://arxiv.org/abs/2403.06634).

        Four requests of one token: one without a bias, three that each push another token, known by its number only.
        ``True`` when two of them brought two new tokens with their probability; ``False`` when the bias changes nothing,
        or the probability is not given with it; ``None`` when a request got no answer."""
        plain, brought = None, set()
        for number in (None, *BIASED):
            body = {"model": self.model, "messages": [{"role": "user", "content": "Say hello."}], "max_tokens": 1,
                    "temperature": 0, "logprobs": True, "top_logprobs": 1}
            if number is not None:
                body["logit_bias"] = {str(number): 100}
            try:
                resp = net.post(self.url, json=body, headers=self.headers, timeout=self.timeout)
                if number is not None and resp.status_code in (400, 422):       # refused together
                    return False, f"the API refuses the two fields together (HTTP {resp.status_code})"
                resp.raise_for_status()
                choice = (resp.json().get("choices") or [{}])[0]
            except (requests.RequestException, ValueError) as exc:
                return None, f"{type(exc).__name__}: {exc}"[:200]
            scores = choice.get("logprobs")
            first = ((scores.get("content") if isinstance(scores, dict) else None) or [{}])[0]
            given = first.get("token") if isinstance(first.get("logprob"), (int, float)) else None
            if number is None:
                plain = given
            elif given is not None and given != plain:
                brought.add(given)
        if plain is None or len(brought) < 2:
            return False, "a token cannot be chosen and its probability read"
        return True, f"{len(brought)} of {len(BIASED)} tokens chosen by their number came back with their probability"


BIASED = (300, 400, 500)        # numbers of ordinary tokens in the vocabularies of today: past the single bytes
_URL = re.compile(r"https?://[^\s\"'<>)\]]+")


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
