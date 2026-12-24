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

PHI3 = json.loads((FIXTURES / "huggingface" / "phi3-commits.json").read_text())
PHI = PHI3["repo"]
C = {sha[:8]: sha for sha in PHI3["trees"]}     # the real commits, by their first characters


def hub(calls=None):
    """Replays the recorded answers of the Hub for a real repository: its files at a commit, and the chat template
    of its tokenizer configuration at a commit."""
    def fetch(url):
        if calls is not None:
            calls.append(url)
        if "/tree/" in url:
            sha = url.split("/tree/", 1)[1].split("?", 1)[0]
            return (200, copy.deepcopy(PHI3["trees"][sha])) if sha in PHI3["trees"] else (404, {"error": "not found"})
        if "/raw/" in url:
            sha = url.split("/raw/", 1)[1].split("/", 1)[0]
            known = PHI3["tokenizer_config"].get(sha)
            return (200, dict(known)) if known else (404, None)
        raise AssertionError(url)
    return fetch


def _moved(tmp_path, old, new, fetch):
    """The repository loaded by name, seen at ``old`` on the last run and at ``new`` now."""
    state = tmp_path / "state.json"
    state.write_text(json.dumps({PHI: {"sha": old, "custom_code": True, "remote_code": [], "unsafe": []}}))
    inv = {"format": hf.FORMAT, "repos": [{"repo": PHI, "revision": None, "sha": new, "files": 19,
                                            "custom_code": {"auto_map": True, "remote_repos": [], "python_files": []}}]}
    found = {f.rule_id: f for f in hf_repo.parse(hf.remember(inv, state, fetch))}
    assert "hf-custom-code" in found      # the real repository needs its own code: said as before, not looked at here
    return {rule: f for rule, f in found.items() if rule != "hf-custom-code"}


def test_which_part_of_a_real_model_changed_between_real_commits():
    """#578. Read on the Hub, recorded: one commit changed the chat template and no weight, one the tokenizer
    configuration and not the template, one the configuration, one is a new training."""
    assert hf.changed_files(PHI, C["291e9e30"], C["300945e9"], hub()) == {
        "weights": [], "architecture": [], "processing": ["tokenizer_config.json"], "other": 1,
        "chat_template": True, "partial": False}
    assert hf.changed_files(PHI, C["29216027"], C["4eea1a7b"], hub())["chat_template"] is False
    only_config = hf.changed_files(PHI, C["d269012b"], C["ff07dc01"], hub())
    assert only_config["architecture"] == ["config.json"] and not only_config["weights"] and not only_config["processing"]
    training = hf.changed_files(PHI, C["ff07dc01"], C["4f818b18"], hub())
    assert training["weights"] == ["model-00001-of-00002.safetensors", "model-00002-of-00002.safetensors",
                                   "model.safetensors.index.json"]
    assert training["architecture"] == ["config.json", "configuration_phi3.py", "modeling_phi3.py"]
    assert "tokenizer.json" in training["processing"] and training["other"] == 8
    assert hf.changed_files(PHI, "0" * 40, C["4f818b18"], hub()) == {
        "error": "the list of files of one of the two commits could not be read on the Hub"}
    for name, part in (("onnx/model.onnx", "weights"), ("adapter_config.json", "architecture"),
                       ("chat_template.jinja", "processing"), ("tokenization_x.py", "processing"),
                       ("sample_finetune.py", "other"), ("README.md", "other"), ("generation_config.json", "other")):
        assert hf.part_of(name) == part, name


def test_a_chat_template_that_changed_while_the_weights_did_not_is_said_and_is_high(tmp_path):
    """#578. The real commit 300945e9: the template no longer treats a system message as one."""
    calls = []
    found = _moved(tmp_path, C["291e9e30"], C["300945e9"], hub(calls))
    assert set(found) == {"hf-repo-changed", "hf-processing-changed"}
    special = found["hf-processing-changed"]
    assert special.severity.label == "high" and "its chat template changed, and its weights did not" in special.title
    assert "tokenizer_config.json" in special.description and "not a new training" in special.description
    assert "Changed: tokenizer or input processing (tokenizer_config.json); 1 other file(s)." in found["hf-repo-changed"].description
    assert len(calls) == 4 and sum("/raw/" in u for u in calls) == 2      # two listings, the file at both commits
    # the same file changed without its template: said, and not high
    plain = _moved(tmp_path, C["29216027"], C["4eea1a7b"], hub())["hf-processing-changed"]
    assert plain.severity.label == "medium" and "its tokenizer or its input processing changed" in plain.title


def test_a_new_training_names_the_three_parts_and_a_listing_that_cannot_be_read_is_said(tmp_path):
    """#578."""
    found = _moved(tmp_path, C["ff07dc01"], C["4f818b18"], hub())
    assert {"hf-weights-changed", "hf-architecture-changed", "hf-processing-changed"} <= set(found)
    assert found["hf-weights-changed"].severity.label == "low" and "model-00001-of-00002.safetensors" in found["hf-weights-changed"].description
    assert "modeling_phi3.py" in found["hf-architecture-changed"].description
    assert found["hf-processing-changed"].severity.label == "medium"       # the weights changed too
    unread = _moved(tmp_path, "0" * 40, C["4f818b18"], hub())
    assert set(unread) == {"hf-repo-changed"} and "Which files changed was not looked at" in unread["hf-repo-changed"].description
    # without a way to ask the Hub, nothing is said of the files, as before
    old = _moved(tmp_path, C["ff07dc01"], C["4f818b18"], None)
    assert set(old) == {"hf-repo-changed"} and "Changed:" not in old["hf-repo-changed"].description
