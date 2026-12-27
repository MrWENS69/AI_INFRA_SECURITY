"""LLM providers used by the agents (explanations, remediation wording, fuzz payload generation).

Providers:
- ``none``      (default) no model: agents fall back to deterministic templates.
- ``ollama``    local model through the Ollama HTTP API (self-hosted, data stays local).
- ``anthropic`` Claude through the official ``anthropic`` SDK.

Select with ``AISEC_LLM`` (none|ollama|anthropic) and ``AISEC_LLM_MODEL``;
``OLLAMA_HOST`` sets the Ollama endpoint. The agents always work without a
model; the model only improves wording and payload creativity.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Protocol

import requests

from aisec.core import net

log = logging.getLogger(__name__)

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
DEFAULT_OLLAMA_MODEL = "llama3.1"


class LLM(Protocol):
    name: str

    def complete(self, system: str, user: str, max_tokens: int = 4000) -> str | None:
        """Return the model's text, or None when no answer is available (no model, refusal, error)."""


@dataclass
class NoLLM:
    name: str = "none"

    def complete(self, system: str, user: str, max_tokens: int = 4000) -> str | None:
        return None


@dataclass
class OllamaLLM:
    model: str = DEFAULT_OLLAMA_MODEL
    host: str = "http://localhost:11434"
    timeout: float = 120.0
    name: str = "ollama"

    def complete(self, system: str, user: str, max_tokens: int = 4000) -> str | None:
        try:
            resp = net.post(
                f"{self.host.rstrip('/')}/api/chat",
                json={
                    "model": self.model,
                    "stream": False,
                    "options": {"num_predict": max_tokens},
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return (resp.json().get("message") or {}).get("content")
        except requests.RequestException as exc:
            log.warning("ollama request failed: %s", exc)
            return None


class AnthropicLLM:
    """Claude via the official SDK.

    Uses adaptive thinking (the default on this model) with an explicit effort
    level, and opts into server-side refusal fallbacks: security content (attack
    paths, fuzz payloads) can trigger a policy decline, in which case the API
    retries on a fallback model in the same call. A final refusal returns None
    so the caller falls back to templates instead of crashing the loop.
    """

    name = "anthropic"

    def __init__(self, model: str = DEFAULT_ANTHROPIC_MODEL, effort: str = "medium", client: Any = None):
        self.model = model
        self.effort = effort
        if client is None:
            import anthropic  # optional dependency

            client = anthropic.Anthropic()  # resolves ANTHROPIC_API_KEY or an `ant auth login` profile
        self.client = client

    def complete(self, system: str, user: str, max_tokens: int = 4000) -> str | None:
        import anthropic

        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": self.effort},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.RateLimitError:
            log.warning("anthropic: rate limited after SDK retries")
            return None
        except anthropic.APIStatusError as exc:
            log.warning("anthropic: API error %s: %s", exc.status_code, exc.message)
            return None
        except anthropic.APIConnectionError as exc:
            log.warning("anthropic: connection error: %s", exc)
            return None
        if response.stop_reason == "refusal":
            category = getattr(getattr(response, "stop_details", None), "category", None)
            log.info("anthropic: request declined (category=%s); using template fallback", category)
            return None
        text = "".join(block.text for block in response.content if block.type == "text")
        return text or None


def get_llm(provider: str | None = None, model: str | None = None) -> LLM:
    provider = (provider or os.getenv("AISEC_LLM") or "none").lower()
    model = model or os.getenv("AISEC_LLM_MODEL")
    if provider == "ollama":
        return OllamaLLM(model=model or DEFAULT_OLLAMA_MODEL, host=os.getenv("OLLAMA_HOST", "http://localhost:11434"))
    if provider == "anthropic":
        return AnthropicLLM(model=model or DEFAULT_ANTHROPIC_MODEL, effort=os.getenv("AISEC_LLM_EFFORT", "medium"))
    if provider not in ("none", "", "off"):
        raise ValueError(f"unknown LLM provider: {provider}")
    return NoLLM()


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def extract_json(text: str | None) -> Any:
    """Parse JSON from a model answer (tolerates code fences and prose around it)."""
    if not text:
        return None
    candidates = [m.group(1) for m in _FENCE.finditer(text)] + [text]
    for cand in candidates:
        cand = cand.strip()
        # try the outermost structure first: whichever bracket opens earliest
        pairs = sorted((("[", "]"), ("{", "}")), key=lambda p: (cand.find(p[0]) == -1, cand.find(p[0])))
        for opener, closer in pairs:
            start, end = cand.find(opener), cand.rfind(closer)
            if start != -1 and end > start:
                try:
                    return json.loads(cand[start:end + 1])
                except json.JSONDecodeError:
                    continue
    return None
