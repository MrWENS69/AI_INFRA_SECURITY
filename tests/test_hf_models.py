"""aisec scan model hf:<repo>: Hugging Face repositories read through the Hub's API (recorded answers)."""
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.ai import huggingface as hf
from aisec.ingest import detect_format, hf_repo

FIX = FIXTURES / "huggingface"
REPOS = ["openai-community/gpt2", "ykilcher/totally-harmless-model", "zai-org/chatglm2-6b",
         "nomic-ai/nomic-embed-text-v1"]


def recorded(urls=None):
    def fetch(url):
        if urls is not None:
            urls.append(url)
        repo = url.split("/api/models/", 1)[1].split("?", 1)[0].split("/revision/", 1)[0]
        f = FIX / f"{repo.replace('/', '_')}.json"
        return (200, json.loads(f.read_text())) if f.is_file() else (401, {"error": "Invalid username or password."})
    return fetch


def by_repo(findings):
    out = {}
    for f in findings:
        out.setdefault(f.resource.removeprefix("hf-model:"), set()).add(f.rule_id)
    return out


def test_recorded_repositories():
    inv = hf.check([f"hf:{r}" for r in REPOS] + ["hf:wens/missing"], fetch=recorded())
    assert detect_format(inv) == "hf-repo"
    found = by_repo(hf_repo.parse(inv))
    assert "openai-community/gpt2" not in found                                    # safetensors, no issue
    assert found["ykilcher/totally-harmless-model"] == {"hf-file-flagged-unsafe", "hf-pickle-only-weights"}
    assert found["zai-org/chatglm2-6b"] == {"hf-custom-code", "hf-pickle-only-weights"}
    assert found["nomic-ai/nomic-embed-text-v1"] == {"hf-custom-code-from-another-repo"}
    assert found["wens/missing"] == {"hf-repo-unreadable"}
    unsafe = next(f for f in hf_repo.parse(inv) if f.rule_id == "hf-file-flagged-unsafe")
    assert unsafe.severity.label == "critical" and unsafe.location.endswith("/pytorch_model.bin") and unsafe.validated
    nomic = next(r for r in inv["repos"] if r["repo"] == "nomic-ai/nomic-embed-text-v1")
    assert nomic["custom_code"]["remote_repos"] == ["nomic-ai/nomic-bert-2048"]


def test_only_the_name_and_revision_are_sent():
    urls = []
    hf.check(["hf:openai-community/gpt2@607a30d783dfa663caf39e06633721c8d4cfcd7e"], fetch=recorded(urls))
    assert urls == ["https://huggingface.co/api/models/openai-community/gpt2/revision/"
                    "607a30d783dfa663caf39e06633721c8d4cfcd7e?securityStatus=true"]


@pytest.mark.parametrize("bad", ["hf:gpt2", "hf:../etc/passwd", "hf:org/name@rev/../x", "hf:org/na me", "hf:a/b/c"])
def test_references_are_checked(bad):
    with pytest.raises(ValueError):
        hf.parse_ref(bad)


def test_token_header(monkeypatch):
    seen = {}

    class Session:
        def __init__(self):
            self.headers = {}

        def get(self, url, timeout=None):
            seen.update(self.headers)
            return type("R", (), {"status_code": 200, "json": lambda self: {"siblings": []}})()

    monkeypatch.setattr(hf.requests, "Session", Session)
    hf.http_fetch("hf_" + "x" * 20)("https://huggingface.co/api/models/a/b")
    assert seen["Authorization"].startswith("Bearer hf_")


def test_cli_hub_and_local(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "http_fetch", lambda token=None: recorded())
    out = tmp_path / "hf.json"
    assert main(["scan", "model", "hf:ykilcher/totally-harmless-model", "--out", str(out)]) == 1   # unsafe file
    assert json.loads(out.read_text())["format"] == hf.FORMAT
    (tmp_path / "w.safetensors").write_bytes(b"\x08\x00\x00\x00\x00\x00\x00\x00{}      ")
    both = tmp_path / "both.json"
    assert main(["scan", "model", str(tmp_path / "w.safetensors"), "hf:openai-community/gpt2", "--out", str(both)]) == 0
    assert json.loads(both.read_text())["format"] == "aisec-findings"
    assert main(["scan", "model", "hf:not a repo", "--out", str(out)]) == 2
