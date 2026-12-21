"""aisec intel draft: an LLM-drafted version check is kept only if it passes on lab targets built for it (#102)."""
import json
import runpy
import threading

import pytest
import yaml
from conftest import FIXTURES, ROOT

from aisec.cli import main
from aisec.core.llm import NoLLM
from aisec.core.scope import ScopeError
from aisec.redteam import draft_detection as dd

KEV = json.loads((FIXTURES / "kev" / "CVE-2025-3248.json").read_text())
LAB = runpy.run_path(str(ROOT / "lab" / "web" / "ai_services_lab.py"))
GOOD = {"cve": "CVE-2025-3248", "product": "Langflow", "title": "Langflow before 1.3.0",
        "request": {"path": "/api/v1/version"}, "match": {"status": 200, "json_field": "version"},
        "identify": {"json_field": "package", "equals": "Langflow"}, "vulnerable": {"introduced": "", "fixed": "1.3.0"}}


class Stub:
    """A stub model: answers with the given draft (as text, like a model would)."""

    def __init__(self, spec):
        self.spec, self.prompts = spec, []

    def complete(self, system, user, max_tokens=4000):
        self.prompts.append(user)
        return "Here is the check:\n```json\n" + json.dumps(self.spec) + "\n```"


@pytest.fixture()
def labs():
    servers = [LAB["serve"]("langflow-old"), LAB["serve"]("langflow")]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield [f"http://127.0.0.1:{s.server_address[1]}/" for s in servers]
    for s in servers:
        s.shutdown()


def test_a_good_draft_is_validated_and_exported(labs):
    stub = Stub(GOOD)
    spec = dd.draft(KEV, stub, references=["https://nvd.nist.gov/vuln/detail/CVE-2025-3248"])
    assert "validate/code" in stub.prompts[0] and spec["request"]["method"] == "GET"
    result = dd.validate(spec, *labs)
    assert result["ok"], result["reasons"]
    assert result["positive"]["version"] == "1.2.0" and not result["negative"]["vulnerable"]
    template = dd.to_nuclei(spec)
    assert template["http"][0]["path"] == ["{{BaseURL}}/api/v1/version"]
    assert template["http"][0]["matchers"][1]["dsl"] == ["compare_versions(version, '< 1.3.0')"]


@pytest.mark.parametrize("change,why", [
    ({"vulnerable": {"introduced": "", "fixed": "1.0.0"}}, "not reported vulnerable"),        # wrong range
    ({"vulnerable": {"introduced": "", "fixed": "9.0.0"}}, "reported vulnerable"),            # fixed twin flagged
    ({"request": {"path": "/api/v1/nothing"}}, "not reported vulnerable"),                    # does not identify
    ({"identify": {"json_field": "package", "equals": "Flowise"}}, "not reported vulnerable"),
])
def test_a_draft_that_fails_a_lab_target_is_rejected(labs, change, why):
    result = dd.validate(dd.check_spec({**GOOD, **change}), *labs)
    assert not result["ok"] and any(why in r for r in result["reasons"])


@pytest.mark.parametrize("bad", [
    {**GOOD, "request": {"path": "/../etc/passwd"}},
    {**GOOD, "request": {"path": "http://example.com/x"}},
    {**GOOD, "match": {"status": 200, "version_regex": "version: \\\\d+"}},                     # no group
    {**GOOD, "match": {"status": 200, "json_field": "version", "version_regex": "(x)"}},
    {**GOOD, "vulnerable": {"fixed": "latest"}},
])
def test_unsafe_or_invalid_drafts_are_refused(bad):
    with pytest.raises(ValueError):
        dd.check_spec(bad)
    assert dd.draft(KEV, Stub(bad)) is None


def test_no_model_no_draft_and_never_a_third_party_host():
    assert dd.draft(KEV, NoLLM()) is None
    with pytest.raises(ScopeError):
        dd.run(dd.check_spec(GOOD), "https://langflow.example.com/")


def test_cli(labs, tmp_path, monkeypatch):
    from aisec.commands import intel_draft
    monkeypatch.setattr(intel_draft, "get_llm", lambda: Stub(GOOD))
    out = tmp_path / "drafts"
    args = ["intel", "draft", "--kev-file", str(FIXTURES / "kev" / "CVE-2025-3248.json"), "--cve", "CVE-2025-3248",
            "--positive", labs[0], "--negative", labs[1], "--out", str(out)]
    assert main(args) == 0
    assert json.loads((out / "CVE-2025-3248.check.json").read_text())["vulnerable"]["fixed"] == "1.3.0"
    assert yaml.safe_load((out / "CVE-2025-3248.nuclei.yaml").read_text())["id"] == "aisec-cve-2025-3248-version"
    monkeypatch.setattr(intel_draft, "get_llm", lambda: Stub({**GOOD, "vulnerable": {"fixed": "9.0.0"}}))
    assert main(args[:-1] + [str(tmp_path / "rejected")]) == 1 and not (tmp_path / "rejected").exists()
    monkeypatch.setattr(intel_draft, "get_llm", lambda: NoLLM())
    assert main(args) == 2
