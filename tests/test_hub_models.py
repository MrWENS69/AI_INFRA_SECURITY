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


DATA = f'''
from datasets import load_dataset, load_dataset_builder
from huggingface_hub import hf_hub_download, snapshot_download
from transformers import AutoModel

train = load_dataset("org-a/reviews", split="train")
pinned = load_dataset("org-a/pinned", revision="{SHA}")
branch = load_dataset(path="org-a/on-a-branch", revision="main", trust_remote_code=True)
info = load_dataset_builder("org-b/builder")
one = hf_hub_download(repo_id="org-c/files", filename="a.parquet", repo_type="dataset")
whole = snapshot_download("org-c/snapshot", repo_type="dataset", revision="{SHA}")
space = hf_hub_download(repo_id="org-d/demo", filename="app.py", repo_type="space")   # neither a model nor data
squad = load_dataset("squad")                         # no namespace: may be a builder reading local files
csv = load_dataset("csv", data_files="rows.csv")
mine = load_dataset("data/train")                     # a folder beside the code
other = load_dataset(name_from_config)                # not a literal: unknown
model = AutoModel.from_pretrained("org-e/encoder", revision="{SHA}")
'''


def test_datasets_loaded_from_the_hub_are_found_apart_from_models(tmp_path):
    """#542. The calls of the datasets library and the two download calls told to fetch a dataset; a Space is
    neither; a name without a namespace and a folder beside the code are not repositories."""
    (tmp_path / "data" / "train").mkdir(parents=True)
    (tmp_path / "train.py").write_text(DATA)
    inv = hub_models.scan([tmp_path])
    data = {m["repo"]: m for m in inv["datasets"]}
    assert set(data) == {"org-a/reviews", "org-a/pinned", "org-a/on-a-branch", "org-b/builder", "org-c/files",
                         "org-c/snapshot"}
    assert data["org-a/pinned"]["pinned"] and data["org-c/snapshot"]["pinned"]
    assert not data["org-a/on-a-branch"]["pinned"] and data["org-a/on-a-branch"]["trust_remote_code"]
    assert data["org-c/files"]["call"] == "hf_hub_download" and data["org-b/builder"]["call"] == "load_dataset_builder"
    assert [m["repo"] for m in inv["models"]] == ["org-e/encoder"]
    assert hub_models.refs(inv) == [f"hf:org-e/encoder@{SHA}"]              # only models are scanned as models
    # without the folder, the same line names a repository
    (tmp_path / "data" / "train").rmdir()
    assert "data/train" in {m["repo"] for m in hub_models.scan([tmp_path])["datasets"]}


def test_an_unpinned_dataset_is_a_finding(tmp_path):
    """#542."""
    (tmp_path / "data" / "train").mkdir(parents=True)
    (tmp_path / "train.py").write_text(DATA)
    found = parser.parse(hub_models.scan([tmp_path]))
    by = {f.resource: f for f in found}
    assert set(by) == {"hf-dataset:org-a/reviews", "hf-dataset:org-a/on-a-branch", "hf-dataset:org-b/builder",
                       "hf-dataset:org-c/files"}
    assert {f.rule_id for f in found} == {"hub-dataset-revision-unpinned"}
    low = by["hf-dataset:org-a/reviews"]
    assert low.severity.label == "low" and "train.py:" in low.location and "main branch" in low.description
    assert "https://huggingface.co/datasets/org-a/reviews" in low.references
    script = by["hf-dataset:org-a/on-a-branch"]
    assert script.severity.label == "medium" and "loading script" in script.description


def test_an_inventory_written_before_datasets_were_read_still_parses():
    """#542. The format did not change: an older inventory has no ``datasets`` key."""
    old = {"format": "aisec-hub-models/1", "scanned": 1, "models": [
        {"repo": "org/m", "revision": None, "pinned": False, "trust_remote_code": False, "call": "from_pretrained",
         "location": "a.py:1"}]}
    assert [f.rule_id for f in parser.parse(old)] == ["hub-model-revision-unpinned"]


def test_a_model_published_without_its_restrictions_is_a_finding_pinned_or_not(tmp_path):
    """#541. The word is read in the model's name, not in its owner's."""
    (tmp_path / "app.py").write_text(
        "from transformers import AutoModelForCausalLM as M\n"
        f'a = M.from_pretrained("org-e/Qwen-7B-abliterated", revision="{SHA}")\n'
        f'b = M.from_pretrained("org-e/Qwen-7B", revision="{SHA}")\n'
        'c = M.from_pretrained("org-f/Llama-3-Uncensored-GGUF")\n'
        f'd = M.from_pretrained("uncensored-labs/bert-base", revision="{SHA}")\n')
    found = parser.parse(hub_models.scan([tmp_path]))
    removed = {f.resource: f for f in found if f.rule_id == "hub-model-restrictions-removed"}
    assert set(removed) == {"hf-model:org-e/Qwen-7B-abliterated", "hf-model:org-f/Llama-3-Uncensored-GGUF"}
    first = removed["hf-model:org-e/Qwen-7B-abliterated"]
    assert first.severity.label == "medium" and '"abliterated"' in first.description and "app.py:2" in first.location
    assert [f.resource for f in found if f.rule_id == "hub-model-revision-unpinned"] == [
        "hf-model:org-f/Llama-3-Uncensored-GGUF"]
