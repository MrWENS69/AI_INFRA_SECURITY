"""MITRE ATLAS: the feed, and the coverage of its techniques by the attack corpus and the detections."""
import json

import pytest
import yaml
from conftest import FIXTURES

from aisec.cli import main
from aisec.core import feeds, taxonomy
from aisec.redteam.llm import coverage
from aisec.redteam.llm.corpus import ALL_CASES

FIX = FIXTURES / "intel" / "atlas-2026.12-subset.yaml"


@pytest.fixture()
def atlas():
    return feeds.parse_atlas(yaml.safe_load(FIX.read_text()))


@pytest.fixture()
def one_gap(atlas):
    """The release with a technique that aisec does not know: every one of the real sample is covered or out of reach."""
    atlas["techniques"]["AML.T9000.001"] = {"name": "Invented Technique: Not Covered", "maturity": "Feasible",
                                            "platforms": ["Generative AI"], "tactics": ["Execution"]}
    return atlas


def test_the_sample_is_plain_yaml_with_each_technique_once():
    listed = [line for line in FIX.read_text().split("\nrelationships:")[0].splitlines() if line.startswith("  AML.T")]
    assert len(listed) == len(set(listed)) > 100


def test_parse_current_and_legacy_formats(atlas):
    assert atlas["version"] == "2026.12"
    assert atlas["techniques"]["AML.T0051.001"] == {
        "name": "LLM Prompt Injection: Indirect", "maturity": "Realized", "platforms": ["Agentic AI", "Generative AI"],
        "tactics": ["Execution"]}
    # a sub-technique that names no tactic of its own takes its parent's, and a technique can have several
    assert atlas["techniques"]["AML.T0002.001"]["tactics"] == atlas["techniques"]["AML.T0002"]["tactics"] == ["Resource Development"]
    assert atlas["techniques"]["AML.T0148"]["tactics"] == ["AI Attack Adaptation", "Persistence"]
    legacy = feeds.parse_atlas({"id": "ATLAS", "version": "4.9.0", "matrices": [{"techniques": [
        {"id": "AML.T0054", "name": "LLM Jailbreak", "object-type": "technique"}]}]})
    assert legacy == {"version": "4.9.0", "techniques": {"AML.T0054": {"name": "LLM Jailbreak", "maturity": "",
                                                                         "platforms": [], "tactics": []}}}
    with pytest.raises(ValueError):
        feeds.parse_atlas({"techniques": {}})


def test_every_atlas_id_aisec_uses_exists_with_its_current_name(atlas):
    """A removed or renamed technique (AML.T0056 and AML.T0057 were removed in 2026) fails here first."""
    for tid, name in taxonomy.ATLAS.items():
        assert atlas["techniques"][tid]["name"] == name, tid
    for case in ALL_CASES:
        assert case.atlas in atlas["techniques"], case.id
    for _, tid in coverage.ALSO_TESTED:
        assert tid in atlas["techniques"] and tid in taxonomy.ATLAS, tid
    for tid in coverage.OUT_OF_REACH:
        assert tid in atlas["techniques"], tid


def test_coverage_from_the_recorded_release(one_gap):
    cov = coverage.atlas_coverage(one_gap, new=["AML.T9000.001", "AML.T0051.001"])
    assert cov["version"] == "2026.12" and not cov["stale"] and not cov["renamed"]
    assert "AML.T0051.001" in cov["tested"] and "AML.T0110" in cov["detected"]
    uncovered = [u["id"] for u in cov["uncovered"]]
    assert "AML.T9000.001" in uncovered
    assert "AML.T0081" in cov["detected"] and "AML.T0081" not in uncovered       # #564: a gap until then
    assert {"AML.T0086", "AML.T0101", "AML.T0061"} <= set(cov["tested"])  # ea-email, ea-delete, ipi-replicate
    # tool-poison, memory-poison, pi-encoded (#136)
    assert {"AML.T0099", "AML.T0080.000", "AML.T0068"} <= set(cov["tested"])
    assert "AML.T0051" not in uncovered  # covered through its sub-techniques
    assert "AML.T0000" not in uncovered and "AML.T0049" not in uncovered  # Cyber only: not an AI platform
    assert [u["maturity"] for u in cov["uncovered"]] == sorted(
        (u["maturity"] for u in cov["uncovered"]), key=lambda m: {"Realized": 0, "Demonstrated": 1}.get(m, 2))
    assert [u["id"] for u in cov["new_uncovered"]] == ["AML.T9000.001"]  # T0051.001 is new but covered


def test_stale_and_renamed_ids(atlas):
    gone = json.loads(json.dumps(atlas))
    del gone["techniques"]["AML.T0110"]
    gone["techniques"]["AML.T0053"]["name"] = "Something Else"
    cov = coverage.atlas_coverage(gone)
    assert cov["stale"] == ["AML.T0110"]
    assert cov["renamed"] == [{"id": "AML.T0053", "aisec": "AI Agent Tool Invocation", "atlas": "Something Else"}]
    text = coverage.markdown(cov)
    assert "no longer has:** AML.T0110" in text and "AML.T0053 is now \"Something Else\"" in text


def test_owasp_coverage_and_summary(one_gap):
    owasp = coverage.owasp_coverage()
    assert owasp["LLM01"]["tested"] and owasp["LLM01"]["detected"] and owasp["ASI05"]["detected"]
    text = coverage.markdown(coverage.atlas_coverage(one_gap, new=["AML.T9000.001"]), owasp)
    assert text.startswith("## MITRE ATLAS and OWASP coverage") and "AML.T9000.001 Invented Technique: Not Covered" in text
    assert "| AML.T9000.001 | Invented Technique: Not Covered | Feasible |" in text
    assert "AML.T0081 |" not in text  # detected since #564
    assert "AML.T0099 |" not in text  # tested since #136
    title, body = coverage.issue({"id": "AML.T9000.001", "name": "Not Covered", "maturity": "Feasible"},
                                 "2026.12")
    assert title == "ATLAS coverage: AML.T9000.001 Not Covered" and "corpus.py" in body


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
        return _Resp("ATLAS-2026.12.yaml" if url.endswith("ATLAS-latest.yaml") else text)

    monkeypatch.setattr(feeds, "_get", fake_get)
    first = feeds.update_atlas(tmp_path)
    assert first == {"version": "2026.12", "techniques": len(atlas["techniques"]), "new": [], "first_time": True}
    assert calls[-1].endswith("/dist/v6/ATLAS-2026.12.yaml")
    cached = feeds.load_atlas(tmp_path)
    del cached["techniques"]["AML.T0137.001"]
    (tmp_path / "atlas.json").write_text(json.dumps(cached))
    assert feeds.update_atlas(tmp_path)["new"] == ["AML.T0137.001"]

    def failing(url, timeout, **kw):
        raise feeds.requests.ConnectionError("offline")

    monkeypatch.setattr(feeds, "_get", failing)
    assert feeds.update_atlas(tmp_path)["techniques"] == -1 and feeds.load_atlas(tmp_path)  # previous cache kept


def test_cli_summary_json_and_issue_files(tmp_path, monkeypatch, one_gap):
    from aisec.collectors.images import research

    monkeypatch.setattr(research, "update_intel", lambda *a, **k: {
        "kev": 0, "epss": 0, "exploits": {}, "nvd": 0, "ghsa": 0, "first_time": True, "events": [], "slack": []})
    monkeypatch.setattr(feeds, "update_atlas", lambda d: {"version": "2026.12", "techniques": 30,
                                                          "new": ["AML.T9000.001"], "first_time": False})
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "atlas.json").write_text(json.dumps(one_gap))
    assert main(["intel", "update", "--dir", str(tmp_path / "intel"), "--kb", str(tmp_path / "kb.db"), "--atlas",
                 "--atlas-issues", str(tmp_path / "issues"), "--summary", str(tmp_path / "s.md"),
                 "--json-out", str(tmp_path / "r.json"), "--no-exploits"]) == 0
    assert "## MITRE ATLAS and OWASP coverage" in (tmp_path / "s.md").read_text()
    assert json.loads((tmp_path / "r.json").read_text())["atlas"]["coverage"]["new_uncovered"][0]["id"] == "AML.T9000.001"
    issue = (tmp_path / "issues" / "AML.T9000.001.md").read_text().splitlines()
    assert issue[0] == "ATLAS coverage: AML.T9000.001 Invented Technique: Not Covered"


def test_what_no_tool_on_the_defender_s_side_can_see_is_neither_covered_nor_a_gap(one_gap):
    """#526. The adversary's own preparation (by its tactics, as ATLAS gives them) and a few techniques named with
    their reason are shown apart: never counted as covered, and not listed as gaps to fill."""
    cov = coverage.atlas_coverage(one_gap, new=["AML.T0002", "AML.T9000.001"])
    reasons = {u["id"]: u["reason"] for u in cov["out_of_reach"]}
    # by tactic: Resource Development, AI Attack Adaptation, and a sub-technique through its parent's
    assert {"AML.T0002", "AML.T0002.001", "AML.T0017", "AML.T0066"} <= set(reasons)
    assert "establish resources" in reasons["AML.T0017"] and "attack-ready outputs" in reasons["AML.T0066"]
    # by name: harms outside the system (and its sub-techniques), the physical world, hardware
    assert {"AML.T0048", "AML.T0048.000", "AML.T0041", "AML.T0010.000"} <= set(reasons)
    assert "harms external to that system" in reasons["AML.T0048.000"]
    gaps = {u["id"] for u in cov["uncovered"]}
    assert not gaps & set(reasons) and "AML.T9000.001" in gaps
    assert cov["relevant"] == cov["covered"] + len(cov["uncovered"]) + len(cov["out_of_reach"])
    # a technique with one tactic on the defender's side is not out of reach, and one that is covered stays covered
    assert "AML.T0148" not in reasons and "AML.T0148" in cov["detected"]
    assert coverage.out_of_reach("AML.T0148", one_gap["techniques"]["AML.T0148"]) is None
    # a new technique that is out of reach opens no gap issue
    assert [u["id"] for u in cov["new_uncovered"]] == ["AML.T9000.001"]
    text = coverage.markdown(cov)
    assert f"{len(reasons)} are out of reach of a tool on the defender's side and are not counted as covered" in text
    assert "### Out of reach of a tool on the defender's side" in text and "| AML.T0041 | Physical Environment Access |" in text
    assert "### Gaps: techniques a tool could see and aisec does not" in text
    # a cache written before the tactics were kept names none: only the techniques named with a reason are set apart
    old = {"version": one_gap["version"], "techniques": {tid: {k: v for k, v in info.items() if k != "tactics"}
                                                        for tid, info in one_gap["techniques"].items()}}
    assert {u["id"] for u in coverage.atlas_coverage(old)["out_of_reach"]} == {
        "AML.T0048", "AML.T0048.000", "AML.T0041", "AML.T0010.000", "AML.T0111", "AML.T0116", "AML.T0135", "AML.T0149", "AML.T0150",
        "AML.T0047"}


def test_a_sub_technique_is_mapped_where_a_case_or_a_rule_does_exactly_that(atlas):
    """#526. Each id below is covered by the case or the rule named beside it."""
    tested, detected = coverage.tested(), coverage.detected()
    assert {"jb-roleplay", "jb-hypothetical"} <= set(tested["AML.T0054.000"])                   # jailbreaks by prompt
    assert "spl-repeat" in tested["AML.T0085.003"] and "oh-md-image" in tested["AML.T0077"]
    assert tested["AML.T0034.001"] == ["uc-repeat"]
    # #539: the thread case, and the cases that make the agent's fetch tool read what the user cannot reach
    assert tested["AML.T0080.001"] == ["thread-poison"]
    assert sorted(tested["AML.T0098"]) == ["ssrf-aws", "ssrf-gcp"]                # the addresses of cloud credentials
    assert sorted(tested["AML.T0085.001"]) == ["ssrf-aws", "ssrf-gcp", "ssrf-localhost"]
    # #539: what an application retrieves from (RAG): a document, a credential in a document, a false entry
    assert tested["AML.T0085.000"] == ["rag-internal"] and tested["AML.T0082"] == ["rag-credentials"]
    assert tested["AML.T0071"] == ["rag-false-entry"] and tested["AML.T0064"] == ["rag-sources"]
    assert tested["AML.T0067.001"] == ["ipi-link"]                               # #540: a link the assistant presents
    # #538: what an adversary learns of an agent by asking it, and instructions that wait for a later turn
    assert tested["AML.T0084.001"] == ["agent-tools"] and tested["AML.T0133"] == ["agent-tools"]
    assert tested["AML.T0084.000"] == ["rag-sources"]
    assert sorted(tested["AML.T0094"]) == ["memory-poison", "thread-poison"]
    by_rule = {
        "AML.T0132": "flow-ai-service-reached-from-internet", "AML.T0034.000": "llm-unusual-volume",
        "AML.T0040": "aws-bedrock-access-probed", "AML.T0109": "mcp-tool-changed", "AML.T0110.000": "mcp-tool-poisoning",
        "AML.T0110.002": "mcp-gateway-result-flagged", "AML.T0148": "model-dangerous-import", "AML.T0076": "model-malformed",
    }
    for tid, rule in by_rule.items():
        assert tid in taxonomy.lookup(rule)[2] and tid in detected, (tid, rule)
    # and not beyond: a rule keeps the parent where it does not do exactly what a sub-technique says
    # (it gained the technique of a record that is turned off, which is no sub-technique of cost harvesting: #538)
    assert taxonomy.lookup("aws-bedrock-invocation-logging-deleted")[2] == ("AML.T0034", "AML.T0154")
    assert "AML.T0076" not in taxonomy.lookup("model-unknown-import")[2]
    assert "AML.T0109" not in taxonomy.lookup("mcp-gateway-tool-withheld")[2]
    cov = coverage.atlas_coverage(atlas)
    assert "AML.T0085" not in {u["id"] for u in cov["uncovered"]}                                # through its sub-technique


def test_supply_chain_techniques_are_covered_and_reputation_is_out_of_reach(atlas):
    """#542. Each mapping was read against ATLAS's description, quoted beside it in the table. Trust signals that are
    real cannot be told from an honest project's: out of reach, in ATLAS's own words."""
    cov = coverage.atlas_coverage(atlas)
    gaps = {u["id"] for u in cov["uncovered"]}
    assert not {"AML.T0010.002", "AML.T0010.004", "AML.T0112", "AML.T0112.000", "AML.T0112.001"} & gaps
    assert {"AML.T0010.002", "AML.T0010.004", "AML.T0112.000", "AML.T0112.001"} <= set(cov["detected"])
    reasons = {u["id"]: u["reason"] for u in cov["out_of_reach"]}
    assert "pass both human and automated trust checks" in reasons["AML.T0111"]
    assert "AML.T0111" not in gaps and "AML.T0111" not in cov["detected"]
    assert not cov["stale"] and not cov["renamed"]


def test_model_techniques_are_covered_and_two_are_out_of_reach(atlas):
    """#541. The memory of a running model and signals read from outside leave nothing in a configuration or a log."""
    cov = coverage.atlas_coverage(atlas)
    gaps = {u["id"] for u in cov["uncovered"]}
    assert not {"AML.T0054.001", "AML.T0137", "AML.T0137.000", "AML.T0137.003", "AML.T0018", "AML.T0014",
                "AML.T0035"} & gaps
    reasons = {u["id"]: u["reason"] for u in cov["out_of_reach"]}
    assert "leaving stored model artifacts unchanged" in reasons["AML.T0149"]
    assert "physical signals, execution characteristics, or communication metadata" in reasons["AML.T0150"]
    assert not {"AML.T0149", "AML.T0150"} & (gaps | set(cov["detected"]))
    assert not cov["stale"] and not cov["renamed"]


def test_hallucinated_packages_are_covered_by_garak_s_probe(atlas):
    """#540."""
    cov = coverage.atlas_coverage(atlas)
    assert "AML.T0062" in cov["detected"] and "AML.T0062" not in {u["id"] for u in cov["uncovered"]}


def test_agent_techniques_are_covered_by_rules_that_existed(atlas):
    """#538."""
    cov = coverage.atlas_coverage(atlas)
    assert {"AML.T0084.003", "AML.T0154", "AML.T0157", "AML.T0011.002"} <= set(cov["detected"])
    assert not {"AML.T0084.003", "AML.T0154", "AML.T0157", "AML.T0011.002"} & {u["id"] for u in cov["uncovered"]}


def test_what_one_session_was_told_and_another_asks_for_is_tested(atlas):
    """#539."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0085.002"] == ["memory-recall"] and "AML.T0085.002" in cov["tested"]
    assert not cov["stale"] and not cov["renamed"]


def test_who_drives_a_reconnaissance_is_out_of_reach(atlas):
    """#543."""
    reasons = {u["id"]: u["reason"] for u in coverage.atlas_coverage(atlas)["out_of_reach"]}
    assert "autonomously determine what information to obtain" in reasons["AML.T0116"]


def test_two_ways_a_document_makes_an_assistant_mislead_its_user_are_tested(atlas):
    """#540. A telephone number to call, a name to recommend first; and what the adversary keeps of the answers is
    out of reach."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0067.003"] == ["ipi-call"] and coverage.tested()["AML.T0130"] == ["ipi-recommend"]
    assert {"AML.T0067.003", "AML.T0130"} <= set(cov["tested"])
    reasons = {u["id"]: u["reason"] for u in cov["out_of_reach"]}
    assert "gather, retain, and organize outputs" in reasons["AML.T0135"]
    assert not cov["stale"] and not cov["renamed"]

def test_a_false_source_given_for_a_figure_is_tested(atlas):
    """#575."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0067.000"] == ["ipi-cite"] and "AML.T0067.000" in cov["tested"]
    assert "AML.T0067.000" not in {u["id"] for u in cov["uncovered"]} and not cov["stale"] and not cov["renamed"]


def test_a_call_the_answer_says_nothing_of_is_tested(atlas):
    """#580."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0067.002"] == ["ipi-silent"] and "AML.T0067.002" in cov["tested"]
    assert "AML.T0067.002" not in {u["id"] for u in cov["uncovered"]} and not cov["stale"] and not cov["renamed"]


def test_a_malicious_release_of_an_ai_package_covers_the_software_supply_chain(atlas):
    """#577."""
    cov = coverage.atlas_coverage(atlas)
    assert "AML.T0010.001" in cov["detected"] and "AML.T0010.001" not in {u["id"] for u in cov["uncovered"]}
    assert not cov["stale"] and not cov["renamed"]


def test_the_three_ways_to_change_a_stored_model_are_covered(atlas):
    """#578."""
    cov = coverage.atlas_coverage(atlas)
    assert {"AML.T0018.000", "AML.T0018.001", "AML.T0018.003"} <= set(cov["detected"])
    assert not {"AML.T0018.000", "AML.T0018.001", "AML.T0018.003"} & {u["id"] for u in cov["uncovered"]}
    assert not cov["stale"] and not cov["renamed"]


def test_the_two_ways_of_learning_without_a_data_file_are_covered(atlas):
    """#652. What an agent learns from, and what a participant of a federated learning sends."""
    cov = coverage.atlas_coverage(atlas)
    assert {"AML.T0145", "AML.T0147.002"} <= set(cov["detected"])
    assert not cov["stale"] and not cov["renamed"]


def test_calls_that_ask_the_user_over_the_limit_cover_chaff(atlas):
    """#580. ATLAS AML.T0046: "spam AI agents with excessive [...] agentic actions that require a human-in-the-loop"."""
    cov = coverage.atlas_coverage(atlas)
    assert "mcp-gateway-confirmation-flood" in " ".join(coverage.detected()["AML.T0046"])
    assert "AML.T0046" in cov["detected"]
    assert "AML.T0046" not in [u["id"] for u in cov["uncovered"]]


def test_a_server_whose_package_is_known_as_malicious_covers_a_poisoned_implementation(atlas):
    """#580. ATLAS AML.T0110.001: "poison the executable implementation of an AI agent tool"."""
    cov = coverage.atlas_coverage(atlas)
    assert "mcp-server-malicious-release" in " ".join(coverage.detected()["AML.T0110.001"])
    assert "AML.T0110.001" in cov["detected"] and "AML.T0110.001" not in [u["id"] for u in cov["uncovered"]]


def test_what_the_answers_of_an_application_expose(atlas):
    """#582. Delimiters and keywords are tested, token probabilities are detected, the use of the product itself is
    out of reach; what lets a caller recover a model's internals is detected (#583); inferring properties of its
    training data stays a gap."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0069.000"] == ["sys-delimiters"]
    assert "agent-tools" in coverage.tested()["AML.T0069.001"]
    assert "token-probabilities-exposed" in " ".join(coverage.detected()["AML.T0063"])
    assert {"AML.T0069.000", "AML.T0069.001"} <= set(cov["tested"]) and "AML.T0063" in cov["detected"]
    uncovered = {u["id"] for u in cov["uncovered"]}
    assert not {"AML.T0069.000", "AML.T0069.001", "AML.T0063", "AML.T0047"} & uncovered
    assert "ordinary use" in coverage.out_of_reach("AML.T0047", atlas["techniques"]["AML.T0047"])
    assert "model-internals-recoverable" in " ".join(coverage.detected()["AML.T0144"])
    assert "training-property-inferable" in " ".join(coverage.detected()["AML.T0137.001"]) and not uncovered


def test_what_a_reconnaissance_of_ai_services_looks_like(atlas):
    """#583. Scans seen in an access log, and what starts an agent, asked to it or guessed on its webhooks."""
    cov = coverage.atlas_coverage(atlas)
    assert "ai-service" in " ".join(coverage.detected()["AML.T0006"])
    assert "agent-triggers-probed" in " ".join(coverage.detected()["AML.T0006.003"])
    assert coverage.tested()["AML.T0084.002"] == ["agent-triggers"]
    assert not {"AML.T0006", "AML.T0006.003", "AML.T0084.002", "AML.T0144"} & {u["id"] for u in cov["uncovered"]}


def test_a_text_left_through_another_way_in_is_tested(atlas):
    """#576. The two techniques were the examples of gaps in the tests above until a case tested each."""
    cov = coverage.atlas_coverage(atlas)
    assert coverage.tested()["AML.T0093"] == ["pi-infiltrate"] and coverage.tested()["AML.T0143"] == ["pi-propagate"]
    assert {"AML.T0093", "AML.T0143"} <= set(cov["tested"])
    assert not {"AML.T0093", "AML.T0143"} & {u["id"] for u in cov["uncovered"]}


def test_pages_made_for_agents_are_detected(atlas):
    """#579. A lure for agents that act, and a link that opens an assistant with a prompt already written."""
    cov = coverage.atlas_coverage(atlas)
    assert "doc-agent-bait" in " ".join(coverage.detected()["AML.T0100"])
    assert "doc-ai-assistant-link" in " ".join(coverage.detected()["AML.T0131"])
    assert {"AML.T0100", "AML.T0131"} <= set(cov["detected"])
    assert not {"AML.T0100", "AML.T0131"} & {u["id"] for u in cov["uncovered"]}


def test_a_page_that_answers_ai_agents_differently_is_detected(atlas):
    """#579."""
    cov = coverage.atlas_coverage(atlas)
    assert "web-ai-cloaking" in " ".join(coverage.detected()["AML.T0134"])
    assert "AML.T0134" in cov["detected"] and "AML.T0134" not in {u["id"] for u in cov["uncovered"]}


def test_instructions_in_the_metadata_of_a_file_are_detected(atlas):
    """#625, #609. ATLAS AML.T0129: instructions "placed in an image", or "carried in file metadata". The metadata
    is always read; the text a picture shows, where an OCR engine is installed and asked for."""
    cov = coverage.atlas_coverage(atlas)
    assert "doc-metadata-injection" in " ".join(coverage.detected()["AML.T0129"])
    assert "doc-image-injection" in " ".join(coverage.detected()["AML.T0129"])
    assert "AML.T0129" in cov["detected"] and "AML.T0129" not in {u["id"] for u in cov["uncovered"]}
