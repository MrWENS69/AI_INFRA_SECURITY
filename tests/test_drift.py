"""What is marked as resolved from one run to the next is told per input (#370).

Measured before, with two findings of one tool on two sites: a second run that held none of them left both open
("0 findings ... resolved 0"), so a tool whose scan came back with nothing never had its findings resolved; and
when the collector of one site failed while the collector of the other reported, the finding of the site that was
not looked at was marked as resolved."""
import json
import sqlite3

import pytest

from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity, findings_document
from aisec.orchestrator import Config, Orchestrator, origin

A, B = "http://a.example.com/", "http://b.example.com/"


def _finding(resource, source="nuclei"):
    return Finding(source=source, rule_id="exposed-panel", title=f"exposed panel on {resource}", severity=Severity.HIGH,
                   resource=resource, location=resource, category="web")


def _doc(path, *resources, source="nuclei"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(findings_document([_finding(r, source) for r in resources]), default=str))
    return path


@pytest.fixture
def loop(tmp_path):
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"))
    kb = KnowledgeBase(cfg.kb_path)

    def status():
        return {row["resource"]: row["status"] for row in kb.db.execute("SELECT resource, status FROM findings")}

    return Orchestrator(cfg, kb=kb), status, tmp_path


def test_an_input_is_known_by_its_name_without_the_time_a_collector_adds():
    from pathlib import Path

    assert origin(Path("out/collect/site-a-1797966453.json")) == "site-a.json"
    assert origin(Path("out/collect/site-a-1797970053.jsonl")) == "site-a.jsonl"
    assert origin(Path("scans/trivy.json")) == "trivy.json"
    assert origin(Path("scans/scan-2026.sarif")) == "scan-2026.sarif"        # not a time: the name is kept as it is


def test_a_scan_that_comes_back_with_nothing_resolves_what_it_reported(loop):
    orch, status, tmp = loop
    orch.run_cycle([_doc(tmp / "c/sites-1797000001.json", A, B)])
    second = orch.run_cycle([_doc(tmp / "c/sites-1797000002.json")])           # the same collector, nothing now
    assert second.summary["total"] == 0
    assert second.summary["drift"] == {"previous_run": 1, "new": 0, "resolved": 2, "persisting": 0}      # was resolved 0
    assert status() == {A: "resolved", B: "resolved"}
    # and what it reports again is open again
    third = orch.run_cycle([_doc(tmp / "c/sites-1797000003.json", A)])
    assert third.summary["drift"]["new"] == 1 and status() == {A: "open", B: "resolved"}


def test_an_input_that_was_not_read_resolves_nothing(loop):
    orch, status, tmp = loop
    orch.run_cycle([_doc(tmp / "c/site-a-1797000001.json", A), _doc(tmp / "c/site-b-1797000001.json", B)])
    # the collector of site A failed and wrote nothing; the one of site B reports its finding again
    second = orch.run_cycle([_doc(tmp / "c/site-b-1797000002.json", B)])
    assert second.summary["drift"] == {"previous_run": 1, "new": 0, "resolved": 0, "persisting": 1}      # was resolved 1
    assert status() == {A: "open", B: "open"}                                  # A was marked as resolved
    # an input that cannot be read: the same
    third = orch.run_cycle([tmp / "c/site-a-1797000003.json", _doc(tmp / "c/site-b-1797000003.json", B)])
    assert len(third.summary["ingest_errors"]) == 1 and status() == {A: "open", B: "open"}
    # the collector of site A works again and reports the same finding: it never went away, so it is not new
    # (it was counted as new, which fired the gate and the notifications again)
    back = orch.run_cycle([_doc(tmp / "c/site-a-1797000004.json", A), _doc(tmp / "c/site-b-1797000004.json", B)])
    assert back.summary["drift"] == {"previous_run": 3, "new": 0, "resolved": 0, "persisting": 2}
    # once site A is read and reports nothing, its finding is resolved; the one of site B is not touched
    fifth = orch.run_cycle([_doc(tmp / "c/site-a-1797000005.json"), _doc(tmp / "c/site-b-1797000005.json", B)])
    assert fifth.summary["drift"]["resolved"] == 1 and status() == {A: "resolved", B: "open"}


def test_within_one_input_what_is_no_longer_reported_is_resolved_as_before(loop):
    orch, status, tmp = loop
    orch.run_cycle([_doc(tmp / "scans/nuclei.json", A, B)])
    second = orch.run_cycle([_doc(tmp / "scans/nuclei.json", B)])
    assert second.summary["drift"] == {"previous_run": 1, "new": 0, "resolved": 1, "persisting": 1}
    assert status() == {A: "resolved", B: "open"}
    # a finding that another input reports now is not resolved
    orch.run_cycle([_doc(tmp / "scans/nuclei.json", A, B)])
    moved = orch.run_cycle([_doc(tmp / "scans/nuclei.json", B), _doc(tmp / "scans/other.json", A)])
    assert moved.summary["drift"]["resolved"] == 0 and status() == {A: "open", B: "open"}


def test_a_file_given_under_a_new_name_is_compared_per_tool_as_before(loop):
    """Inputs are followed by name. A tool none of this run's inputs ever carried under its name keeps the rule per
    tool: what the previous run of that tool held and this one does not is resolved."""
    orch, status, tmp = loop
    orch.run_cycle([_doc(tmp / "scan-monday.json", A, B)])
    second = orch.run_cycle([_doc(tmp / "scan-tuesday.json", B)])
    assert second.summary["drift"] == {"previous_run": 1, "new": 0, "resolved": 1, "persisting": 1}
    assert status() == {A: "resolved", B: "open"}
    # but next to an input that is followed for that tool, a new name resolves nothing of the others
    orch.run_cycle([_doc(tmp / "scan-tuesday.json", B), _doc(tmp / "extra.json", A)])
    third = orch.run_cycle([_doc(tmp / "scan-tuesday.json", B), _doc(tmp / "adhoc.json")])
    assert third.summary["drift"]["resolved"] == 0 and status() == {A: "open", B: "open"}


def test_findings_recorded_without_an_input_keep_the_rule_per_tool(tmp_path):
    """The fuzzing campaigns of the configuration come from no file."""
    campaigns = [[_finding(A, "llm-fuzz"), _finding(B, "llm-fuzz")], [_finding(B, "llm-fuzz")]]
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"),
                 fuzz=[{"kind": "llm", "name": "chat"}])
    kb = KnowledgeBase(cfg.kb_path)
    orch = Orchestrator(cfg, kb=kb, fuzz_runner=lambda config: campaigns.pop(0))
    orch.run_cycle([])
    second = orch.run_cycle([])
    assert second.summary["drift"] == {"previous_run": 1, "new": 0, "resolved": 1, "persisting": 1}
    assert {r["resource"]: r["status"] for r in kb.db.execute("SELECT resource, status FROM findings")} == {A: "resolved", B: "open"}


def test_a_knowledge_base_created_before_inputs_were_kept_still_works(tmp_path):
    """Its tables do not have the two columns: they are added, and its rows keep the rule per tool."""
    path = tmp_path / "kb.db"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at REAL NOT NULL, finished_at REAL,
                           sources TEXT, summary TEXT);
        CREATE TABLE run_findings (run_id INTEGER, fingerprint TEXT, PRIMARY KEY (run_id, fingerprint));
    """)
    old.commit()
    old.close()
    kb = KnowledgeBase(path)
    assert "origins" in {row["name"] for row in kb.db.execute("PRAGMA table_info(runs)")}
    assert "origin" in {row["name"] for row in kb.db.execute("PRAGMA table_info(run_findings)")}
    # a run as the older version recorded it: no input kept
    run = kb.start_run({"nuclei"})
    kb.record_findings(run, [_finding(A), _finding(B)])
    kb.finish_run(run, {})
    assert kb.run_origins(run) is None and kb.origin_fingerprints(run, None) == {_finding(A).fingerprint, _finding(B).fingerprint}
    cfg = Config(kb_path=str(path), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"))
    second = Orchestrator(cfg, kb=kb).run_cycle([_doc(tmp_path / "scans/nuclei.json", B)])
    assert second.summary["drift"] == {"previous_run": run, "new": 0, "resolved": 1, "persisting": 1}
    # from then on that input is followed by its name
    third = Orchestrator(cfg, kb=kb).run_cycle([_doc(tmp_path / "scans/nuclei.json")])
    assert third.summary["drift"]["resolved"] == 1
    assert {r["status"] for r in kb.db.execute("SELECT status FROM findings")} == {"resolved"}
