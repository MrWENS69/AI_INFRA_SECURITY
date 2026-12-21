"""hf-models remembers each repository's commit and reports a change between runs (#163)."""
import copy
import json

from conftest import FIXTURES

from aisec.collectors.ai import huggingface as hf
from aisec.ingest import hf_repo

SHA = "0123456789abcdef0123456789abcdef01234567"


def answers(changes=None):
    data = {name: json.loads((FIXTURES / "huggingface" / f"{name}.json").read_text())
            for name in ("openai-community_gpt2", "nomic-ai_nomic-embed-text-v1")}
    for name, change in (changes or {}).items():
        change(data[name])

    def fetch(url):
        repo = url.split("/api/models/", 1)[1].split("?", 1)[0].split("/revision/", 1)[0]
        return 200, copy.deepcopy(data[repo.replace("/", "_")])
    return fetch


REFS = ["hf:openai-community/gpt2", "hf:nomic-ai/nomic-embed-text-v1"]


def _rules(inv):
    return {(f.resource, f.rule_id): f for f in hf_repo.parse(inv)}


def test_first_run_records_and_unchanged_reports_nothing(tmp_path):
    state = tmp_path / "state.json"
    hf.remember(hf.check(REFS, fetch=answers()), state)
    assert set(json.loads(state.read_text())) == {"openai-community/gpt2", "nomic-ai/nomic-embed-text-v1"}
    again = _rules(hf.remember(hf.check(REFS, fetch=answers()), state))
    assert not [k for k in again if k[1] == "hf-repo-changed"]


def test_a_new_commit_is_reported_higher_when_it_brings_code_or_flagged_files(tmp_path):
    state = tmp_path / "state.json"
    hf.remember(hf.check(REFS, fetch=answers()), state)

    def new_commit(d):
        d["sha"] = "f" * 40

    def malicious(d):
        d["sha"] = "e" * 40
        d["config"]["auto_map"] = {"AutoModel": "modeling_x.Model"}
        d["securityRepoStatus"]["filesWithIssues"] = [{"path": "pytorch_model.bin", "level": "unsafe"}]

    found = _rules(hf.remember(hf.check(REFS, fetch=answers({"nomic-ai_nomic-embed-text-v1": new_commit,
                                                              "openai-community_gpt2": malicious})), state))
    plain = found[("hf-model:nomic-ai/nomic-embed-text-v1", "hf-repo-changed")]
    assert plain.severity.label == "medium" and "-> ffffffffffff" in plain.title
    risky = found[("hf-model:openai-community/gpt2", "hf-repo-changed")]
    assert risky.severity.label == "high" and "custom code" in risky.description and "pytorch_model.bin" in \
        risky.description
    assert json.loads(state.read_text())["openai-community/gpt2"]["sha"] == "e" * 40


def test_a_pinned_reference_is_not_a_change(tmp_path):
    state = tmp_path / "state.json"
    ref = [f"hf:openai-community/gpt2@{SHA}"]
    hf.remember(hf.check(ref, fetch=answers()), state)

    def moved(d):
        d["sha"] = "f" * 40
    assert not [k for k in _rules(hf.remember(hf.check(ref, fetch=answers({"openai-community_gpt2": moved})), state))
                if k[1] == "hf-repo-changed"]
