from types import SimpleNamespace

import pytest

from aisec.core.llm import AnthropicLLM, NoLLM, extract_json, get_llm


def test_default_is_no_llm(monkeypatch):
    monkeypatch.delenv("AISEC_LLM", raising=False)
    assert isinstance(get_llm(), NoLLM)
    with pytest.raises(ValueError):
        get_llm("gpt")


@pytest.mark.parametrize("text,expected", [
    ('{"prompt": "x"}', {"prompt": "x"}),
    ('Sure!\n```json\n{"payloads": ["a", "b"]}\n```', {"payloads": ["a", "b"]}),
    ("no json here", None),
    (None, None),
])
def test_extract_json(text, expected):
    assert extract_json(text) == expected


class FakeMessages:
    def __init__(self, response):
        self.response = response
        self.kwargs = None

    def create(self, **kwargs):
        self.kwargs = kwargs
        return self.response


def fake_client(response):
    messages = FakeMessages(response)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def test_anthropic_provider_request_shape_and_text():
    pytest.importorskip("anthropic")
    response = SimpleNamespace(stop_reason="end_turn", stop_details=None, content=[
        SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text="explained")])
    client, messages = fake_client(response)
    llm = AnthropicLLM(client=client)
    assert llm.complete("sys", "user") == "explained"
    kw = messages.kwargs
    assert kw["model"] == "claude-opus-5-5"
    assert kw["fallbacks"] == "default" and kw["betas"] == ["server-side-fallback-2026-07-01"]
    assert kw["output_config"] == {"effort": "medium"}
    assert "thinking" not in kw and "temperature" not in kw


def test_anthropic_refusal_returns_none():
    pytest.importorskip("anthropic")
    response = SimpleNamespace(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber"), content=[])
    client, _ = fake_client(response)
    assert AnthropicLLM(client=client).complete("sys", "user") is None
