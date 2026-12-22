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


# ---------------------------------------------------------------- still open, and not read again (#386)
def test_the_findings_a_run_did_not_read_again_are_in_its_report_and_its_exports(loop, capsys):
    """Measured with the Semgrep and Trivy fixtures: at a second run without the Semgrep output, the 3 Semgrep
    findings stayed open in the knowledge base (#370), the run printed "4 findings", its report and its findings
    file held 4, and its SARIF 4 results where the one before had 7: uploaded, it closes the 3 alerts."""
    from aisec.cli import main
    from aisec.exports import ocsf, sarif

    orch, status, tmp = loop
    a, b = tmp / "scans" / "site-a.json", tmp / "scans" / "site-b.json"
    first = orch.run_cycle([_doc(a, A), _doc(b, B, "http://b2.example.com/")])
    assert first.summary["still_open_not_read"] == 0
    out = tmp / "out"
    assert "Still open" not in (out / "report-run1.md").read_text() + (out / "report-run1.html").read_text()
    assert json.loads((out / "findings-run1.json").read_text())["not_read_again"] == []

    second = orch.run_cycle([a])                           # site-b.json is not given again
    assert status() == {A: "open", B: "open", "http://b2.example.com/": "open"}
    assert second.summary["total"] == 1 and second.summary["still_open_not_read"] == 2
    doc = json.loads((out / "findings-run2.json").read_text())
    assert [f["resource"] for f in doc["findings"]] == [A]
    assert sorted((f["resource"], f["last_run"], f["origin"]) for f in doc["not_read_again"]) == [
        (B, 1, "site-b.json"), ("http://b2.example.com/", 1, "site-b.json")]
    report = (out / "report-run2.md").read_text()
    assert "## Still open: findings this run did not read again" in report
    assert "2 finding(s) are still open and come from 1 input(s) that this run did not read" in report
    assert "| site-b.json | run 1 | 0 | 2 | 0 | 0 | 0 |" in report and "exposed panel on http://b.example.com/" in report
    html = (out / "report-run2.html").read_text()
    assert "Still open: findings this run did not read again" in html and "site-b.json" in html

    # the exports keep them, marked; an option leaves them out
    with_them = sarif.export(out / "findings-run2.json", tmp / "a.sarif", include_all=True)["runs"][0]["results"]
    assert len(with_them) == 3
    assert sorted(str(r["properties"].get("notReadAgain")) for r in with_them) == [
        "None", "{'lastRun': 1, 'input': 'site-b.json'}", "{'lastRun': 1, 'input': 'site-b.json'}"]
    alone = sarif.export(out / "findings-run2.json", tmp / "b.sarif", include_all=True, this_run_only=True)
    assert len(alone["runs"][0]["results"]) == 1
    events = ocsf.export(out / "findings-run2.json", tmp / "a.ocsf.json")
    assert len(events) == 3 and sum(e["unmapped"].get("not_read_again", False) for e in events) == 2
    assert len(ocsf.export(out / "findings-run2.json", tmp / "b.ocsf.json", this_run_only=True)) == 1
    capsys.readouterr()
    assert main(["export", "sarif", "--findings", str(out / "findings-run2.json"), "--out", str(tmp / "c.sarif"),
                 "--all"]) == 0
    assert "3 result(s)" in capsys.readouterr().out
    assert main(["export", "sarif", "--findings", str(out / "findings-run2.json"), "--out", str(tmp / "d.sarif"),
                 "--all", "--this-run-only"]) == 0
    printed = capsys.readouterr().out
    assert "1 result(s)" in printed and "the 2 finding(s) still open that the run did not read again are left out" in printed

    # a risk that was accepted is not "still open"; neither is what a later read of the input resolves
    orch.kb.set_status(_finding(B).fingerprint, "accepted-risk")
    third = orch.run_cycle([a])
    assert third.summary["still_open_not_read"] == 1
    fourth = orch.run_cycle([a, _doc(b, B)])               # site-b.json read again, without b2: it is resolved
    assert fourth.summary["still_open_not_read"] == 0 and status()["http://b2.example.com/"] == "resolved"
    assert "Still open" not in (out / "report-run4.md").read_text()


def test_the_command_says_how_many_findings_it_did_not_read_again(tmp_path, capsys):
    from aisec.cli import main

    a, b = _doc(tmp_path / "scans" / "site-a.json", A), _doc(tmp_path / "scans" / "site-b.json", B)
    common = ["--kb", str(tmp_path / "kb.db"), "--out", str(tmp_path / "out")]
    assert main(["run", "-i", str(a), "-i", str(b), *common]) == 0
    assert "still open" not in capsys.readouterr().out
    assert main(["run", "-i", str(a), *common]) == 0       # the gate is about what this run read: unchanged
    printed = capsys.readouterr().out
    assert "run 2: 1 findings" in printed
    assert "1 finding(s) still open were not read again in this run" in printed


def test_the_html_report_says_what_it_does_not_cover():
    """It had none of the three sections of the Markdown report: collectors that failed (#343), inputs that could
    not be read (#369), findings still open that the run did not read again."""
    from aisec.core.drift import DriftReport
    from aisec.exports.report import ReportingAgent

    agent = ReportingAgent()
    drift = DriftReport(previous_run=None, new=set(), resolved=set())
    plain = agent.html([], drift, [], 1)
    assert "Not tested" not in plain and "Not read" not in plain and "Still open" not in plain
    still = [dict(_finding(f"http://s{i}.example.com/").to_dict(), last_run=3, origin="site-<b>.json")
             for i in range(30)]
    html = agent.html([], drift, [], 4, collectors=[{"name": "web", "kind": "recon-web", "failing": True,
                                                    "error": "no site answered"},
                                                   {"name": "ok", "kind": "intel", "failing": False}],
                      unread=["scans/trivy.json: does not exist"], still_open=still)
    assert "<h2>Not tested: collectors that did not run</h2>" in html and "<b>web</b> (recon-web): no site answered" in html
    assert "<b>ok</b>" not in html
    assert "<h2>Not read: inputs that could not be read</h2>" in html and "<li>scans/trivy.json: does not exist</li>" in html
    assert "30 finding(s) are still open and come from 1 input(s)" in html
    assert "site-&lt;b&gt;.json" in html and "site-<b>.json" not in html       # scanner text is escaped
    assert html.count("exposed panel on http://s") == 25 and "The 25 most severe are listed" in html
