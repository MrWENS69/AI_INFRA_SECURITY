"""AI bill of materials (aisec.exports.aibom), validated against the official CycloneDX 1.6 JSON schema."""
import copy
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from aisec import cli
from aisec.core.targets import NothingThere
from aisec.exports import aibom

FIX = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent


def _validator():
    jsonschema = pytest.importorskip("jsonschema")
    from referencing import Registry, Resource

    schemas = [json.loads((FIX / "cyclonedx" / f).read_text())
               for f in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")]
    registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in schemas])
    return jsonschema.Draft7Validator(schemas[0], registry=registry, format_checker=jsonschema.FormatChecker())


def _valid(doc):
    errors = [f"{e.json_path}: {e.message}" for e in _validator().iter_errors(doc)]
    assert errors == []


def _props(component):
    out = {}
    for p in component.get("properties", []):
        out.setdefault(p["name"].removeprefix("aisec:"), []).append(p["value"])
    return {k: v[0] if len(v) == 1 else v for k, v in out.items()}


def test_ai_packages_in_this_repository_lockfile():
    pinned = {(eco, name): v for eco, name, v in aibom.parse_lockfile(ROOT / "uv.lock")}
    doc = aibom.build(ROOT, hash_models=False)
    libs = {c["name"]: c for c in doc["components"] if c["type"] == "library"}
    assert libs["anthropic"]["purl"] == f"pkg:pypi/anthropic@{pinned[('pypi', 'anthropic')]}"
    assert _props(libs["mcp"])["ai-category"] == "mcp" and _props(libs["anthropic"])["found-in"] == "uv.lock"
    assert "requests" not in libs and "pyyaml" not in libs  # only AI packages
    assert any(c["type"] == "machine-learning-model" and c["name"] == "tests/fixtures/models/tiny-bert-pickle-only.pt"
               for c in doc["components"])
    _valid(doc)


def test_real_npm_lockfile(tmp_path):
    shutil.copy(FIX / "aibom" / "package-lock.json", tmp_path / "package-lock.json")  # npm 10, lockfileVersion 3
    doc = aibom.build(tmp_path)
    libs = {c["name"]: c for c in doc["components"]}
    assert libs["@modelcontextprotocol/sdk"]["purl"] == "pkg:npm/%40modelcontextprotocol/sdk@1.17.0"
    assert libs["openai"]["version"] == "4.104.0" and _props(libs["openai"])["ai-category"] == "llm-sdk"
    assert set(libs) == {"@modelcontextprotocol/sdk", "openai"}  # express, zod, content-type are not AI packages
    _valid(doc)


@pytest.mark.parametrize("fixture,name", [("yarn-v1.lock", "yarn.lock"), ("yarn-berry.lock", "yarn.lock"),
                                          ("pnpm-v9.yaml", "pnpm-lock.yaml"), ("pnpm-v6.yaml", "pnpm-lock.yaml")])
def test_real_yarn_and_pnpm_lockfiles(tmp_path, fixture, name):
    # yarn 1.22, yarn 4.5 (Berry), pnpm 10 (lockfile 9.0) and pnpm 8 (lockfile 6.0) on the same two AI packages
    shutil.copy(FIX / "aibom" / fixture, tmp_path / name)
    assert sorted(aibom.parse_lockfile(tmp_path / name)) == [
        ("npm", "@modelcontextprotocol/sdk", "1.17.0"), ("npm", "express", "5.3.0"), ("npm", "openai", "4.104.0"),
        ("npm", "zod", "3.25.76")]  # Berry's workspace entry and pnpm's peer suffix "(zod@3.25.76)" are dropped
    doc = aibom.build(tmp_path)
    assert {c["purl"] for c in doc["components"]} == {"pkg:npm/%40modelcontextprotocol/sdk@1.17.0",
                                                      "pkg:npm/openai@4.104.0"}
    _valid(doc)


def test_pnpm_v5_keys_and_broken_lockfiles(tmp_path):
    # lockfile v5 keys: '/name/version' with '_peer' suffixes
    assert aibom._pnpm("lockfileVersion: 5.4\npackages:\n  /@ai-sdk/openai/1.0.0_zod@3.0.0:\n    resolution: {}\n"
                       "  /my_pkg/2.0.0:\n    resolution: {}\n") == [("npm", "@ai-sdk/openai", "1.0.0"),
                                                                     ("npm", "my_pkg", "2.0.0")]
    (tmp_path / "pnpm-lock.yaml").write_text("packages: [unclosed")
    (tmp_path / "uv.lock").write_text("not = toml = at all")
    assert aibom.build(tmp_path)["components"] == []  # unreadable lockfiles are skipped, not fatal


def test_other_lockfile_formats(tmp_path):
    (tmp_path / "requirements-ml.txt").write_text("torch==2.5.1\ntransformers[torch]==4.47.0 \\\n  --hash=sha256:00\n"
                                                  "langchain-openai>=0.2\nrequests==2.32.3\n-r base.txt\n")
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "poetry.lock").write_text('[[package]]\nname = "Llama_Index-Core"\nversion = "0.12.5"\n\n'
                                                  '[[package]]\nname = "httpx"\nversion = "0.28.1"\n')
    (tmp_path / "svc" / "Pipfile.lock").write_text(json.dumps({"default": {"qdrant-client": {"version": "==1.12.1"}},
                                                               "develop": {"pytest": {"version": "==8.3.4"}}}))
    (tmp_path / "node_modules" / "x").mkdir(parents=True)  # dependencies' own lockfiles are not read
    (tmp_path / "node_modules" / "x" / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/openai": {"version": "4.0.0"}}}))
    found = {(c["name"], c["version"]) for c in aibom.build(tmp_path)["components"]}
    assert found == {("torch", "2.5.1"), ("transformers", "4.47.0"), ("llama-index-core", "0.12.5"),
                     ("qdrant-client", "1.12.1")}  # unpinned langchain-openai is not a version


def test_models_hashed(tmp_path):
    shutil.copy(FIX / "models" / "tiny-bert-pickle-only.pt", tmp_path / "model.pt")
    model = next(c for c in aibom.build(tmp_path)["components"] if c["type"] == "machine-learning-model")
    assert model["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256((tmp_path / "model.pt").read_bytes()).hexdigest()}]
    assert _props(model)["format"] == "pytorch-zip" and _props(model)["holds-pickles"] == "true"
    assert "hashes" not in next(c for c in aibom.build(tmp_path, hash_models=False)["components"])


def test_mcp_servers_and_inventories():
    k8s = json.loads((FIX / "k8s-inventory.json").read_text())
    k8s["pods"].append({"namespace": "ml", "name": "ray-head", "images": ["rayproject/ray:2.40.0"], "gpu": 2,
                        "labels": {}, "service_account": "default"})
    aws = {"format": "aisec-inventory", "cloud": "aws", "account": "123456789012", "region": "eu-west-1", "roles": [],
           "sagemaker_models": [{"name": "churn", "arn": "arn:aws:sagemaker:eu-west-1:123456789012:model/churn",
                                 "role": "ml", "network_isolation": False}],
           "sagemaker_notebooks": [], "bedrock": {"invocation_logging": False, "guardrails": None, "custom_models": 1}}
    host = {"format": "aisec-host-inventory", "host": "lab",  # container fields as recon host records them
            "docker": {"containers": [{"name": "dk-vectors", "image": "qdrant/qdrant:v1.12.4", "gpu": False},
                                      {"name": "dk-web", "image": "nginx:1.27", "gpu": False}]}}
    doc = aibom.build(FIX / "mcp" / "project", [k8s, aws, host], hash_models=False, name="demo")
    by_name = {c["name"]: c for c in doc["components"]}
    fs = by_name["@modelcontextprotocol/server-filesystem"]
    assert fs["purl"] == "pkg:npm/%40modelcontextprotocol/server-filesystem@2.5.0" and fs["type"] == "application"
    k8s_mcp = by_name["mcp-server-kubernetes"]
    assert k8s_mcp["purl"] == "pkg:npm/mcp-server-kubernetes" and "version" not in k8s_mcp  # "latest" is a tag
    assert _props(k8s_mcp)["version-spec"] == "latest"
    services = {s["name"]: s for s in doc["services"]}
    assert services["docs"]["endpoints"] == ["http://docs-mcp.example.com/mcp?api_key=***"]  # redacted
    assert _props(services["Amazon Bedrock"])["guardrails"] == "unknown"
    ray = by_name["rayproject/ray"]
    assert ray["type"] == "container" and ray["purl"] == "pkg:docker/rayproject/ray@2.40.0"
    assert _props(ray)["kubernetes-pod"] == "ml/ray-head" and _props(ray)["gpu"] == "2"
    assert _props(by_name["qdrant/qdrant"])["host"] == "lab"  # AI container on a host
    assert by_name["churn"]["type"] == "machine-learning-model"
    assert doc["metadata"]["component"]["name"] == "demo"
    _valid(doc)
    assert aibom.summary(doc)["services"] == len(doc["services"])


def test_nothing_secret_leaves():
    doc = json.dumps(aibom.build(FIX / "mcp" / "project", hash_models=False))
    for config in (FIX / "mcp" / "project").rglob("*"):
        if config.is_file():
            for token in re.findall(r"(?:ghp_|sk-|xox[bp]-)[A-Za-z0-9_-]{8,}", config.read_text()):
                assert token not in doc


def test_purls():
    assert aibom.purl("pypi", "Llama_Index.Core", "0.12.5") == "pkg:pypi/llama-index-core@0.12.5"
    assert aibom.purl("npm", "@ai-sdk/openai", "1.0.0") == "pkg:npm/%40ai-sdk/openai@1.0.0"
    assert aibom.ai_category("npm", "ai") == "llm-sdk" and aibom.ai_category("npm", "aid") is None
    assert aibom.ai_category("pypi", "LangChain_Community") == "agent-framework"


def test_cli(tmp_path, capsys):
    inv = tmp_path / "k8s.json"
    data = copy.deepcopy(json.loads((FIX / "k8s-inventory.json").read_text()))
    data["pods"].append({"namespace": "ml", "name": "q", "images": ["qdrant/qdrant:v1.12.4"]})
    inv.write_text(json.dumps(data))
    out = tmp_path / "aibom.cdx.json"
    assert cli.main(["export", "aibom", "--no-repo", "--inventory", str(inv), "--out", str(out)]) == 0
    assert "1 AI containers" in capsys.readouterr().out
    _valid(json.loads(out.read_text()))
    assert cli.main(["export", "aibom", "--no-repo", "--inventory", str(tmp_path / "missing.json"),
                     "--out", str(out)]) == 2


def _project(root, mcp=True, model=b"", lock=""):
    root.mkdir(parents=True, exist_ok=True)
    if mcp:
        shutil.copy(FIX / "mcp" / "project" / ".mcp.json", root / ".mcp.json")
    if model:
        (root / "models").mkdir(exist_ok=True)
        (root / "models" / "clf.pt").write_bytes(model)
    if lock:
        (root / "requirements.txt").write_text(lock)
    return root


def test_diff_new_and_changed_components(tmp_path):
    import pickle

    class _Payload:
        def __reduce__(self):
            return __import__("os").system, ("true",)  # never unpickled: the scan decodes, it does not load

    safe = (FIX / "models" / "tiny-bert-pickle-only.pt").read_bytes()
    before = aibom.build(_project(tmp_path / "base", mcp=False, model=safe, lock="anthropic==0.40.0\n"))
    after_root = _project(tmp_path / "pr", model=pickle.dumps(_Payload()), lock="anthropic==0.42.0\nopenai==1.58.1\n")
    after = aibom.build(after_root)
    changes = aibom.diff(before, after)
    assert {(e["what"], (e.get("new") or e.get("old"))["name"]) for e in changes["added"]} >= {
        ("AI library", "openai"), ("MCP server", "@modelcontextprotocol/server-filesystem"), ("MCP server", "docs")}
    assert any(e["new"]["name"] == "anthropic" and e["changes"] == ["version 0.40.0 -> 0.42.0"] for e in changes["changed"])
    findings = {f.rule_id: f for f in aibom.diff_findings(changes)}
    assert findings["aibom-model-replaced"].resource == "models/clf.pt"
    assert findings["aibom-new-mcp-server"].severity.label == "medium"
    assert findings["aibom-new-ai-library"].title == "New AI library: openai 1.58.1"
    assert "aibom-new-model" not in findings  # same path: a replaced model, not a new one
    assert all(f.rule_id != "aibom-new-ai-library" or f.resource != "anthropic" for f in aibom.diff_findings(changes))

    third = aibom.build(_project(tmp_path / "pr2", mcp=False, model=pickle.dumps(_Payload())))
    # a project with no AI component at all, as the state to compare with
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "README.md").write_text("a project with nothing of an AI system in it\n")
    new_model = next(f for f in aibom.diff_findings(aibom.diff(aibom.build(tmp_path / "plain"), third))
                     if f.rule_id == "aibom-new-model")
    # a folder that is not there is not such a project: it is refused (#367)
    with pytest.raises(NothingThere, match="does not exist"):
        aibom.build(tmp_path / "missing")
    assert new_model.severity.label == "high" and "system" in new_model.description  # os.system / posix.system
    assert aibom.diff(after, after) == {"added": [], "removed": [], "changed": []}


def test_diff_cli_fail_on_and_accepted(tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps(aibom.build(_project(tmp_path / "a", mcp=False, lock="torch==2.5.1\n"))))
    root = _project(tmp_path / "b", mcp=False, lock="torch==2.5.1\n")
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"notes": {"command": "npx",
                                                                         "args": ["-y", "@example/notes-mcp@1.2.0"]}}}))
    new.write_text(json.dumps(aibom.build(root)))
    out = tmp_path / "review.json"
    assert cli.main(["aibom", "diff", str(old), str(new), "--out", str(out), "--fail-on", "medium"]) == 1
    text = capsys.readouterr().out
    assert "added    MCP server: @example/notes-mcp" in text and "1 added, 0 changed, 0 removed; 1 to review" in text
    from aisec import ingest

    assert {f.source for f in ingest.load_file(out)} == {"aibom-diff"}  # the loop ingests the review file
    approved = tmp_path / "accepted.yaml"
    approved.write_text("accepted:\n  - rule: ^aibom-new-mcp-server$\n    resource: \"*\"\n    reason: x\n    by: wens\n")
    assert cli.main(["aibom", "diff", str(old), str(new), "--accepted", str(approved), "--fail-on", "medium"]) == 2
    approved.write_text("accepted:\n  - rule: aibom-new-mcp-server\n    resource: \"@example/notes-mcp\"\n"
                        "    reason: reviewed in the pull request\n    by: wens\n    until: 2099-01-01\n")
    assert cli.main(["aibom", "diff", str(old), str(new), "--accepted", str(approved), "--fail-on", "medium"]) == 0
    assert "accepted New MCP server" in capsys.readouterr().out
    assert cli.main(["aibom", "diff", str(old), str(tmp_path / "missing.json")]) == 2


def test_diff_refuses_a_file_that_is_not_an_ai_bom(tmp_path, capsys):
    """#378. Measured: with `{}` or a findings document as the new file, `aisec aibom diff --fail-on low` printed
    "0 added, 0 changed, 15 removed; 0 to review" and exited 0: every component read as removed, a removal is not
    something to review, and the gate of the pull request passed."""
    root = _project(tmp_path / "a", lock="anthropic==0.42.0\n")
    real = tmp_path / "real.json"
    real.write_text(json.dumps(aibom.build(root)))
    held = len(json.loads(real.read_text())["components"]) + len(json.loads(real.read_text()).get("services", []))
    assert held > 0
    for name, text in (("empty.json", "{}"), ("findings.json", '{"format": "aisec-findings", "findings": []}'),
                       ("list.json", "[]")):
        other = tmp_path / name
        other.write_text(text)
        for old, new in ((real, other), (other, real), (other, other)):
            assert cli.main(["aibom", "diff", str(old), str(new), "--fail-on", "low"]) == 2
            printed = capsys.readouterr()
            assert printed.err.strip().startswith(f"{other} is not an AI-BOM") and "nothing was compared" in printed.err
            assert "to review" not in printed.out
    # a real AI-BOM that holds nothing: a result (the AI components were removed), said in a line
    emptied = json.loads(real.read_text())
    emptied["components"], emptied["services"] = [], []
    nothing = tmp_path / "nothing.json"
    nothing.write_text(json.dumps(emptied))
    assert cli.main(["aibom", "diff", str(real), str(nothing), "--fail-on", "low"]) == 0
    printed = capsys.readouterr().out
    assert f"holds no component and no service: all {held} of the old one read as removed" in printed
    assert f"0 added, 0 changed, {held} removed; 0 to review" in printed
    # two real AI-BOMs: as before, and no such line when nothing was removed
    assert cli.main(["aibom", "diff", str(real), str(real), "--fail-on", "low"]) == 0
    assert capsys.readouterr().out.strip() == "0 added, 0 changed, 0 removed; 0 to review"
    assert aibom.is_bom(json.loads(real.read_text())) and not aibom.is_bom({}) and not aibom.is_bom([])


def test_exclude(tmp_path):
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    shutil.copy(FIX / "aibom" / "package-lock.json", tmp_path / "tests" / "fixtures" / "package-lock.json")
    shutil.copy(FIX / "models" / "tiny-bert-pickle-only.pt", tmp_path / "tests" / "fixtures" / "m.pt")
    (tmp_path / "requirements.txt").write_text("openai==1.58.1\n")
    assert len(aibom.build(tmp_path)["components"]) == 4
    kept = aibom.build(tmp_path, exclude=("tests/fixtures/*",))["components"]
    assert [(c["name"], c["version"]) for c in kept] == [("openai", "1.58.1")]
