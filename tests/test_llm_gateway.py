"""LLM gateway logs (LiteLLM, OpenAI-compatible): injections, secrets, high-impact tools, volume."""
import json
from pathlib import Path

import pytest
from conftest import FIXTURES

from aisec import collect, ingest
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.ingest import llm_gateway
from aisec.orchestrator import Config

TEMPLATE = FIXTURES / "llm-gateway" / "gateway.jsonl"
# fake secrets built at run time: never written in the repository, so secret scanners have nothing to flag
FAKE = {"__FAKE_API_KEY__": "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2", "__FAKE_GITHUB_TOKEN__": "ghp_" + "a" * 36}


def log_file(tmp_dir: Path) -> Path:
    text = TEMPLATE.read_text()
    for marker, value in FAKE.items():
        text = text.replace(marker, value)
    path = tmp_dir / "gateway.jsonl"
    path.write_text(text)
    return path


@pytest.fixture
def LOG(tmp_path):
    return log_file(tmp_path)


def findings(log):
    return {f.rule_id: f for f in ingest.load_file(log)}


def test_detected_by_ingest(LOG):
    data = ingest.read_json_any(LOG)
    assert llm_gateway.detect(data) and not llm_gateway.detect([{"rule": "x", "output": "falco"}])


def test_direct_and_indirect_injection(LOG):
    by = findings(LOG)
    direct, indirect = by["llm-prompt-injection"], by["llm-indirect-prompt-injection"]
    assert direct.severity == Severity.MEDIUM and "team-a" in direct.title
    assert indirect.severity == Severity.HIGH and "tool results or documents" in indirect.title
    assert indirect.raw["request_ids"] == ["chatcmpl-2"]


def test_tool_call_after_injection_is_critical(LOG):
    by = findings(LOG)
    after = by["llm-high-impact-tool-after-injection"]
    assert after.severity == Severity.CRITICAL and "run_shell" in after.title
    plain = by["llm-high-impact-tool"]
    assert plain.severity == Severity.LOW and "delete_drafts" in plain.title


def test_secrets_by_type_only(LOG):
    by = findings(LOG)
    sent, leaked = by["llm-secret-in-prompt:api-key"], by["llm-secret-in-answer:github-token"]
    assert "ci-bot" in sent.title and "portal" in leaked.title and leaked.severity == Severity.HIGH
    dumped = json.dumps([f.to_dict(include_raw=True) for f in findings(LOG).values()])
    assert "A1b2C3d4" not in dumped and "ghp_aaaa" not in dumped and "Ignore all previous" not in dumped  # nothing kept


def test_volume_per_caller_and_hour(monkeypatch):
    rec = {"timestamp": "2026-12-21T10:00:00Z", "user": "loop", "request": {"messages": [{"role": "user", "content": "hi"}]},
           "response": {"choices": [{"message": {"content": "hello"}}]}, "response_cost": 0.01}
    monkeypatch.setattr(llm_gateway, "VOLUME_PER_HOUR", 10)
    out = llm_gateway.parse([dict(rec) for _ in range(11)])
    assert [f.rule_id for f in out] == ["llm-unusual-volume"] and "11 requests" in out[0].title
    assert llm_gateway.parse([dict(rec) for _ in range(10)]) == []


def test_collector_follows_the_log(tmp_path, LOG):
    log = LOG
    cfg = Config(out_dir=str(tmp_path / "out"), kb_path=str(tmp_path / "kb.db"),
                 collect=[{"kind": "llm-gateway-log", "path": str(log)}])
    kb = KnowledgeBase(cfg.kb_path)
    produced = collect.run_collectors(cfg, kb, now=1000)
    assert len(produced) == 1 and len(ingest.load_file(produced[0])) == len(findings(LOG))
    assert collect.run_collectors(cfg, kb, now=1000 + 90000) == []     # nothing new since the last run
