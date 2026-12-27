"""``aisec run -i``: an input that could not be read is not a clean run (#369).

Measured before: a scanner output that does not exist, an empty file, a file that is not JSON and a folder each
gave "ingest errors: ..." on the error output and exit code 0, with ``--fail-on`` too: the gate of a pipeline
passed when the scanner step had failed or had written somewhere else."""
import json
import os

import pytest
import yaml
from conftest import FIXTURES

from aisec.cli import main
from aisec.orchestrator import Config, Orchestrator

ROOT = FIXTURES.parent.parent


def _run(tmp_path, *inputs, extra=()):
    args = ["run", "--kb", str(tmp_path / "kb.db"), "--out", str(tmp_path / "out"), *extra]
    for one in inputs:
        args += ["-i", str(one)]
    return main(args)


def _written(path, text):
    path.write_text(text)
    return path


def _folder(path):
    path.mkdir()
    return path


@pytest.mark.parametrize("make, reason", [
    (lambda d: d / "missing.json", "No such file or directory"),
    (lambda d: _written(d / "empty.json", ""), "unrecognized scanner output format"),
    (lambda d: _written(d / "other.json", "{}"), "unrecognized scanner output format"),
    (lambda d: _written(d / "notes.txt", "not json at all\n"), "neither JSON nor a log in a format aisec reads"),
    (lambda d: _written(d / "cut.json", '{"a": 1}\n{"b": '), "Expecting value: line 1 column"),
    (lambda d: _folder(d / "folder"), "Permission denied" if os.name == "nt" else "Is a directory"),
])
def test_an_input_that_cannot_be_read_is_not_a_clean_run(tmp_path, capsys, make, reason):
    unread = make(tmp_path)
    assert _run(tmp_path, unread, extra=["--fail-on", "high"]) == 2          # was 0
    printed = capsys.readouterr()
    assert "ingest errors:" in printed.err and reason in printed.err
    assert printed.err.strip().endswith("1 input(s) could not be read: not everything was looked at")
    report = (tmp_path / "out" / "latest-report.md").read_text()
    assert "## Not read: inputs that could not be read" in report and "no finding from them does not mean there is none" in report


def test_what_was_read_is_reported_and_the_gate_keeps_its_own_code(tmp_path, capsys):
    trivy = FIXTURES / "trivy.json"
    # every input read: the exit code it gave, and no such section in the report
    assert _run(tmp_path, trivy) == 0
    assert "Not read" not in (tmp_path / "out" / "latest-report.md").read_text()
    assert "could not be read" not in capsys.readouterr().err
    # one of two could not be read: the findings of the other are in the report, and the exit code says it
    other = tmp_path / "second"
    other.mkdir()
    assert _run(other, trivy, tmp_path / "missing.json") == 2
    report = (other / "out" / "latest-report.md").read_text()
    assert "missing.json" in report and "| Critical | High |" in report and "| 0 | 0 | 0 | 0 | 0 | 0 |" not in report
    capsys.readouterr()
    # the gate fails on the findings that were read: its own code and message, as before
    third = tmp_path / "third"
    third.mkdir()
    assert _run(third, trivy, tmp_path / "missing.json", extra=["--fail-on", "low"]) == 1
    assert "GATE FAILED" in capsys.readouterr().err


def test_the_always_on_mode_says_it_in_the_report_of_the_cycle(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "trivy.json").write_text((FIXTURES / "trivy.json").read_text())
    (inbox / "broken.json").write_text("{}")                      # a file that is no scanner output
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(inbox),
                 intel_dir=str(tmp_path / "intel"))
    (result,) = Orchestrator(cfg).watch(interval=0, max_cycles=1, sleep=lambda seconds: None)
    assert len(result.summary["ingest_errors"]) == 1 and "broken.json" in result.summary["ingest_errors"][0]
    report = result.report_path.read_text()
    assert "## Not read: inputs that could not be read" in report and "broken.json" in report
    assert result.summary["total"] > 0                              # what was read is still processed


def test_the_action_tells_a_scan_that_could_not_look_from_one_that_found_something():
    """``aisec audit ai`` exits 2 when the path given is not there or is empty (#367): the action failed with the
    message of findings."""
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    last = action["runs"]["steps"][-1]
    assert last["if"] == "steps.audit.outputs.status != '0'" and last["env"]["STATUS"] == "${{ steps.audit.outputs.status }}"
    assert 'if [ "$STATUS" = "2" ]' in last["run"] and "aisec could not look at everything" in last["run"]
    assert "aisec found issues at or above" in last["run"] and last["run"].rstrip().endswith("exit 1")
    assert json.dumps(last["run"]).count("${{") == 0               # nothing of the workflow reaches the shell code
