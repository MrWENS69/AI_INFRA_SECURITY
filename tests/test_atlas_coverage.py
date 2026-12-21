"""MITRE ATLAS: the feed, and the coverage of its techniques by the attack corpus and the detections."""
import json

import pytest
import yaml
from conftest import FIXTURES

from aisec.cli import main
from aisec.core import feeds, taxonomy
from aisec.redteam.llm import coverage
from aisec.redteam.llm.corpus import ALL_CASES

FIX = FIXTURES / "intel" / "atlas-2026.11-subset.yaml"


@pytest.fixture()
def atlas():
    return feeds.parse_atlas(yaml.safe_load(FIX.read_text()))


def test_parse_current_and_legacy_formats(atlas):
    assert atlas["version"] == "2026.11"
    assert atlas["techniques"]["AML.T0051.001"] == {
        "name": "LLM Prompt Injection: Indirect", "maturity": "Realized", "platforms": ["Agentic AI", "Generative AI"]}
    legacy = feeds.parse_atlas({"id": "ATLAS", "version": "4.9.0", "matrices": [{"techniques": [
        {"id": "AML.T0054", "name": "LLM Jailbreak", "object-type": "technique"}]}]})
    assert legacy == {"version": "4.9.0", "techniques": {"AML.T0054": {"name": "LLM Jailbreak", "maturity": "",
                                                                         "platforms": []}}}
    with pytest.raises(ValueError):
        feeds.parse_atlas({"techniques": {}})


def test_every_atlas_id_aisec_uses_exists_with_its_current_name(atlas):
    """A removed or renamed technique (AML.T0056 and AML.T0057 were removed in 2026) fails here first."""
    for tid, name in taxonomy.ATLAS.items():
        assert atlas["techniques"][tid]["name"] == name, tid
    for case in ALL_CASES:
        assert case.atlas in atlas["techniques"], case.id


def test_coverage_from_the_recorded_release(atlas):
    cov = coverage.atlas_coverage(atlas, new=["AML.T0143", "AML.T0051.001"])
    assert cov["version"] == "2026.11" and not cov["stale"] and not cov["renamed"]
    assert "AML.T0051.001" in cov["tested"] and "AML.T0110" in cov["detected"]
    uncovered = [u["id"] for u in cov["uncovered"]]
    assert {"AML.T0081", "AML.T0143"} <= set(uncovered)
    assert {"AML.T0086", "AML.T0101", "AML.T0061"} <= set(cov["tested"])  # ea-email, ea-delete, ipi-replicate
    # tool-poison, memory-poison, pi-encoded (#136)
    assert {"AML.T0099", "AML.T0080.000", "AML.T0068"} <= set(cov["tested"])
    assert "AML.T0051" not in uncovered  # covered through its sub-techniques
    assert "AML.T0000" not in uncovered and "AML.T0049" not in uncovered  # Cyber only: not an AI platform
    assert [u["maturity"] for u in cov["uncovered"]] == sorted(
        (u["maturity"] for u in cov["uncovered"]), key=lambda m: {"Realized": 0, "Demonstrated": 1}.get(m, 2))
    assert [u["id"] for u in cov["new_uncovered"]] == ["AML.T0143"]  # T0051.001 is new but covered


def test_stale_and_renamed_ids(atlas):
    gone = json.loads(json.dumps(atlas))
    del gone["techniques"]["AML.T0110"]
    gone["techniques"]["AML.T0053"]["name"] = "Something Else"
    cov = coverage.atlas_coverage(gone)
    assert cov["stale"] == ["AML.T0110"]
    assert cov["renamed"] == [{"id": "AML.T0053", "aisec": "AI Agent Tool Invocation", "atlas": "Something Else"}]
    text = coverage.markdown(cov)
    assert "no longer has:** AML.T0110" in text and "AML.T0053 is now \"Something Else\"" in text


def test_owasp_coverage_and_summary(atlas):
    owasp = coverage.owasp_coverage()
    assert owasp["LLM01"]["tested"] and owasp["LLM01"]["detected"] and owasp["ASI05"]["detected"]
    text = coverage.markdown(coverage.atlas_coverage(atlas, new=["AML.T0143"]), owasp)
    assert text.startswith("## MITRE ATLAS and OWASP coverage") and "AML.T0143 LLM Prompt Propagation" in text
    assert "| AML.T0081 | Modify AI Agent Configuration | Demonstrated |" in text
    assert "AML.T0099 |" not in text  # tested since #136
    title, body = coverage.issue({"id": "AML.T0143", "name": "LLM Prompt Propagation", "maturity": "Demonstrated"},
                                 "2026.11")
    assert title == "ATLAS coverage: AML.T0143 LLM Prompt Propagation" and "corpus.py" in body


class _Resp:
    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


def test_update_follows_the_link_and_reports_new_techniques(tmp_path, monkeypatch, atlas):
    text = FIX.read_text()
    calls = []

    def fake_get(url, timeout, **kw):
        calls.append(url)
        return _Resp("ATLAS-2026.11.yaml" if url.endswith("ATLAS-latest.yaml") else text)

    monkeypatch.setattr(feeds, "_get", fake_get)
    first = feeds.update_atlas(tmp_path)
    assert first == {"version": "2026.11", "techniques": len(atlas["techniques"]), "new": [], "first_time": True}
    assert calls[-1].endswith("/dist/v6/ATLAS-2026.11.yaml")
    cached = feeds.load_atlas(tmp_path)
    del cached["techniques"]["AML.T0143"]
    (tmp_path / "atlas.json").write_text(json.dumps(cached))
    assert feeds.update_atlas(tmp_path)["new"] == ["AML.T0143"]

    def failing(url, timeout, **kw):
        raise feeds.requests.ConnectionError("offline")

    monkeypatch.setattr(feeds, "_get", failing)
    assert feeds.update_atlas(tmp_path)["techniques"] == -1 and feeds.load_atlas(tmp_path)  # previous cache kept


def test_cli_summary_json_and_issue_files(tmp_path, monkeypatch, atlas):
    from aisec.collectors.images import research

    monkeypatch.setattr(research, "update_intel", lambda *a, **k: {
        "kev": 0, "epss": 0, "exploits": {}, "nvd": 0, "ghsa": 0, "first_time": True, "events": [], "slack": []})
    monkeypatch.setattr(feeds, "update_atlas", lambda d: {"version": "2026.11", "techniques": 30,
                                                          "new": ["AML.T0143"], "first_time": False})
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "atlas.json").write_text(json.dumps(atlas))
    assert main(["intel", "update", "--dir", str(tmp_path / "intel"), "--kb", str(tmp_path / "kb.db"), "--atlas",
                 "--atlas-issues", str(tmp_path / "issues"), "--summary", str(tmp_path / "s.md"),
                 "--json-out", str(tmp_path / "r.json"), "--no-exploits"]) == 0
    assert "## MITRE ATLAS and OWASP coverage" in (tmp_path / "s.md").read_text()
    assert json.loads((tmp_path / "r.json").read_text())["atlas"]["coverage"]["new_uncovered"][0]["id"] == "AML.T0143"
    issue = (tmp_path / "issues" / "AML.T0143.md").read_text().splitlines()
    assert issue[0] == "ATLAS coverage: AML.T0143 LLM Prompt Propagation"
