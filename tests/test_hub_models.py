"""Hugging Face models a project loads: found in code (AST), unpinned revisions, Hub checks on demand, AI-BOM (#160)."""
import json

from conftest import FIXTURES

from aisec.ai import hub_models
from aisec.cli import main
from aisec.collectors.ai import huggingface as hf
from aisec.exports import aibom
from aisec.ingest import detect_format
from aisec.ingest import hub_models as parser

SHA = "607a30d783dfa663caf39e06633721c8d4cfcd7e"
CODE = f'''
from transformers import AutoModel, AutoTokenizer, pipeline
from sentence_transformers import SentenceTransformer
from huggingface_hub import hf_hub_download

tok = AutoTokenizer.from_pretrained("openai-community/gpt2", revision="{SHA}")
model = AutoModel.from_pretrained("zai-org/chatglm2-6b", trust_remote_code=True)
clf = pipeline("text-classification", model="ykilcher/totally-harmless-model")
emb = SentenceTransformer("nomic-ai/nomic-embed-text-v1", revision="main")
path = hf_hub_download(repo_id="org-x/weights", filename="w.bin")
local = AutoModel.from_pretrained("./checkpoints/mine")          # a path, not a repository
dynamic = AutoModel.from_pretrained(name)                        # not a literal: unknown
'''


def recorded(url):
    repo = url.split("/api/models/", 1)[1].split("?", 1)[0].split("/revision/", 1)[0]
    f = FIXTURES / "huggingface" / f"{repo.replace('/', '_')}.json"
    return (200, json.loads(f.read_text())) if f.is_file() else (401, {"error": "Invalid username or password."})


def test_discovery_in_code(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    inv = hub_models.scan([tmp_path])
    assert detect_format(inv) == "hub-models"
    found = {m["repo"]: m for m in inv["models"]}
    assert set(found) == {"openai-community/gpt2", "zai-org/chatglm2-6b", "ykilcher/totally-harmless-model",
                          "nomic-ai/nomic-embed-text-v1", "org-x/weights"}
    assert found["openai-community/gpt2"]["pinned"] and not found["nomic-ai/nomic-embed-text-v1"]["pinned"]
    assert found["zai-org/chatglm2-6b"]["trust_remote_code"] and found["org-x/weights"]["call"] == "hf_hub_download"
    assert hub_models.refs(inv)[0] == f"hf:openai-community/gpt2@{SHA}"


def test_unpinned_findings(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    by = {f.resource: f for f in parser.parse(hub_models.scan([tmp_path]))}
    assert "hf-model:openai-community/gpt2" not in by                       # pinned to a commit
    assert by["hf-model:zai-org/chatglm2-6b"].severity.label == "medium"   # unpinned + trust_remote_code
    nomic = by["hf-model:nomic-ai/nomic-embed-text-v1"]
    assert nomic.severity.label == "low" and "app.py:" in nomic.location


def test_scan_model_from_code_with_and_without_the_hub(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(CODE)
    calls = []
    monkeypatch.setattr(hf, "http_fetch", lambda token=None: (lambda url: calls.append(url) or recorded(url)))
    out = tmp_path / "o.json"
    assert main(["scan", "model", "--from-code", str(tmp_path), "--out", str(out)]) == 0 and calls == []   # offline
    assert main(["scan", "model", "--from-code", str(tmp_path), "--hub", "--out", str(out)]) == 1           # unsafe file
    rules = {f["rule_id"] for f in json.loads(out.read_text())["findings"]}
    assert {"hf-file-flagged-unsafe", "hf-custom-code-from-another-repo", "hub-model-revision-unpinned"} <= rules
    assert len(calls) == 5


def test_aibom_lists_hub_models(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    bom = aibom.build(tmp_path, [], hash_models=False)
    models = {c["purl"]: c for c in bom["components"] if c.get("purl", "").startswith("pkg:huggingface/")}
    assert f"pkg:huggingface/openai-community/gpt2@{SHA}" in models
    assert "pkg:huggingface/zai-org/chatglm2-6b" in models
    props = {p["name"]: p["value"] for p in models[f"pkg:huggingface/openai-community/gpt2@{SHA}"]["properties"]}
    assert props["aisec:pinned"] in (True, "true")
