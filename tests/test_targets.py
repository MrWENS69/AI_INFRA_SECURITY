"""A path given to a scanner has to be there, with something in it (#367).

Measured before: ``aisec scan workflows|agents|docs|model|mcp`` on a path that does not exist printed "0 ...: 0
finding(s)" and exited 0, and the four scheduled collectors (scan-mcp, scan-docs, scan-workflows, scan-model) were a
clean run with an empty result: nothing in the report for that project, and its earlier findings marked as resolved
when the cycle holds other findings of the same tool."""
import json

import pytest
from conftest import closed_port

from aisec import collect
from aisec.ai import mcp_scan, scan_agents, scan_docs, scan_model, scan_workflows
from aisec.cli import main
from aisec.core.kb import KnowledgeBase
from aisec.core.targets import NothingThere, present
from aisec.orchestrator import Config


def test_a_path_has_to_be_there_with_something_in_it(tmp_path):
    (tmp_path / "empty").mkdir()
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "notes.txt").write_text("hello\n")
    with pytest.raises(NothingThere, match="missing does not exist"):
        present([tmp_path / "project", tmp_path / "missing"])
    with pytest.raises(NothingThere, match="empty is an empty folder"):
        present([str(tmp_path / "empty")])
    assert isinstance(NothingThere("x"), FileNotFoundError)
    # a folder with files, a file, and references that are not local paths
    present([tmp_path / "project", tmp_path / "project" / "notes.txt", "hf:org/name", "https://example.com/mcp"])
    present([])


@pytest.mark.parametrize("scan", [scan_docs.scan, scan_workflows.scan, scan_model.scan, scan_agents.scan,
                                  lambda paths: mcp_scan.build_inventory(paths)])
def test_every_scanner_of_local_files_refuses_a_path_that_is_not_there(tmp_path, scan):
    (tmp_path / "empty").mkdir()
    with pytest.raises(NothingThere, match="does not exist"):
        scan([tmp_path / "missing"])
    with pytest.raises(NothingThere, match="is an empty folder"):
        scan([tmp_path / "empty"])
    # a folder that has files and none of the kind looked for is a result
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "notes.bin").write_bytes(b"\x00\x01")
    assert isinstance(scan([tmp_path / "project"]), dict)


@pytest.mark.parametrize("command", [["scan", "workflows"], ["scan", "agents"], ["scan", "docs"], ["scan", "model"],
                                     ["scan", "mcp"], ["audit", "ai"]])
def test_the_commands_say_it_and_do_not_exit_as_a_clean_scan(tmp_path, capsys, command):
    (tmp_path / "empty").mkdir()
    out = tmp_path / "out.json"
    assert main([*command, str(tmp_path / "missing"), "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert printed.err.strip() == f"nothing was looked at: {tmp_path / 'missing'} does not exist"
    assert "finding(s)" not in printed.out and not out.exists()
    assert main([*command, str(tmp_path / "empty"), "--out", str(out)]) == 2
    assert "is an empty folder" in capsys.readouterr().err and not out.exists()


def test_the_scheduled_scanners_fail_on_a_path_that_is_not_there(tmp_path):
    kinds = ("scan-mcp", "scan-docs", "scan-workflows", "scan-model")
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"),
                 collect=[{"kind": kind, "name": kind, "path": str(tmp_path / "missing")} for kind in kinds])
    kb = KnowledgeBase(cfg.kb_path)
    assert collect.run_collectors(cfg, kb) == []          # nothing is written: the run failed, and it is said
    states = collect.health(cfg, kb)
    assert [s["name"] for s in states if s["failing"]] == list(kinds)
    assert all("does not exist" in s["error"] for s in states)
    # with the project there, the same collectors run
    (tmp_path / "missing").mkdir()
    (tmp_path / "missing" / "README.md").write_text("# a project\n")
    assert len(collect.run_collectors(cfg, kb, force=True)) == 4
    assert not any(s["failing"] for s in collect.health(cfg, kb))


def test_a_remote_mcp_server_that_does_not_answer_is_not_a_clean_scan(tmp_path, capsys):
    with closed_port() as port:
        url = f"http://127.0.0.1:{port}/mcp"
        out = tmp_path / "mcp.json"
        assert main(["scan", "mcp", "--url", url, "--out", str(out)]) == 2      # was 0
        printed = capsys.readouterr()
        assert "  ! 127.0.0.1: ConnectionError" in printed.out
        assert printed.err.strip() == "1 server(s) could not be read: not everything was looked at"
        assert json.loads(out.read_text())["errors"]                           # what was read is written all the same
        # as a scheduled collector: a failed run, which names the server
        cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                     intel_dir=str(tmp_path / "intel"), collect=[{"kind": "scan-mcp", "name": "tools", "urls": [url]}])
        kb = KnowledgeBase(cfg.kb_path)
        assert collect.run_collectors(cfg, kb) == []
        (state,) = collect.health(cfg, kb)
        assert state["failing"] and state["error"].startswith("127.0.0.1: ConnectionError")


# ---------------------------------------------------------------- an inventory that cannot be read (#374)
def test_an_inventory_that_cannot_be_read_is_not_skipped(tmp_path):
    """Both loaders of the research commands dropped such a file (``except (OSError, ValueError): continue``)."""
    from aisec.collectors.intel import gaps, versions
    from aisec.core.targets import read_inventories, read_json

    good = tmp_path / "host.json"
    good.write_text(json.dumps({"format": "aisec-host-inventory", "host": "web-1", "packages": {}}))
    (tmp_path / "broken.json").write_text("{ not json")
    (tmp_path / "list.json").write_text("[1, 2]")
    assert read_inventories([good]) == [{"format": "aisec-host-inventory", "host": "web-1", "packages": {}}]
    assert read_json(tmp_path / "list.json") == [1, 2]
    for path, why in ((tmp_path / "missing.json", "cannot be read"), (tmp_path / "broken.json", "is not JSON"),
                      (tmp_path / "list.json", "is not an inventory")):
        with pytest.raises(NothingThere, match=why):
            read_inventories([good, path])
        with pytest.raises(NothingThere, match=why):
            gaps.load_inventories([path])
        with pytest.raises(NothingThere, match=why):
            versions.run([path])


@pytest.mark.parametrize("command", [
    ["research", "versions", "MISSING"], ["research", "gaps", "--inventory", "MISSING"], ["paths", "MISSING"],
    ["research", "sbom", "MISSING"], ["export", "bloodhound", "MISSING"], ["ingest", "MISSING"]])
def test_the_commands_that_read_an_inventory_say_when_it_is_not_there(tmp_path, capsys, command):
    """Measured before: ``aisec research versions`` printed "0 product version(s) looked up in OSV: 0 with known
    vulnerabilities" and exited 0, ``aisec research gaps`` "0 match(es) with the inventories" and 0; the four others
    ended in a traceback with exit code 1."""
    missing = tmp_path / "missing.json"
    assert main([arg.replace("MISSING", str(missing)) for arg in command]) == 2
    printed = capsys.readouterr()
    assert printed.err.startswith(f"nothing was looked at: {missing} ") and "Traceback" not in printed.err
    assert "0 product version(s)" not in printed.out and "0 match(es)" not in printed.out
    assert list(tmp_path.iterdir()) == []                  # nothing was written


def test_ingest_says_when_a_file_is_no_scanner_output(tmp_path, capsys):
    other = tmp_path / "other.json"
    other.write_text("{}")
    assert main(["ingest", str(other)]) == 2
    assert capsys.readouterr().err.strip() == f"nothing was read: {other}: unrecognized scanner output format"


@pytest.mark.parametrize("kind", ["version-match", "kev-match"])
def test_a_collector_with_nothing_to_look_up_fails(tmp_path, kind):
    """They dropped the collectors of ``inventories_from`` that had no output: with none at all, the run looked
    nothing up and was a clean one."""
    def config(spec):
        return Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                      intel_dir=str(tmp_path / "intel"), collect=[{"kind": kind, "name": "lookup", **spec}])

    kb = KnowledgeBase(str(tmp_path / "kb.db"))
    # the inventory collector it reads from never ran
    cfg = config({"inventories_from": ["hosts"]})
    assert collect.run_collectors(cfg, kb) == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and state["error"] == "nothing to look up: no output yet of hosts"
    # an inventory file of its configuration that is not there
    cfg = config({"inventories": [str(tmp_path / "missing.json")]})
    assert collect.run_collectors(cfg, kb, force=True) == []
    assert "cannot be read" in collect.health(cfg, kb)[0]["error"]
    # nothing configured at all
    cfg = config({})
    assert collect.run_collectors(cfg, kb, force=True) == []
    assert "no inventories_from and no inventories" in collect.health(cfg, kb)[0]["error"]


# ---------------------------------------------------------------- a file that is not a findings file (#377)
_NOT_FINDINGS = {"an empty object": "{}", "an AI-BOM": '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}',
                 "a list": "[]", "findings that are not a list": '{"findings": {"a": 1}}',
                 "findings that are not objects": '{"findings": ["x"]}', "not JSON": "not json", "missing": None}


@pytest.mark.parametrize("fmt", ["sarif", "gitlab-sast", "ocsf"])
@pytest.mark.parametrize("case", sorted(_NOT_FINDINGS))
def test_a_file_that_is_not_a_findings_file_is_not_exported_as_an_empty_report(tmp_path, capsys, fmt, case):
    """Measured before: `aisec export sarif --findings` on `{}` or on an AI-BOM printed "0 result(s), 0 rule(s)",
    exited 0 and wrote a SARIF run of the tool with no result (GitLab: "0 vulnerabilities"; OCSF: an empty array).
    Uploaded, such a report closes the open alerts of the tool. A missing file or a list ended in a traceback."""
    source, out = tmp_path / "given.json", tmp_path / "report.json"
    if _NOT_FINDINGS[case] is not None:
        source.write_text(_NOT_FINDINGS[case])
    assert main(["export", fmt, "--findings", str(source), "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert printed.err.startswith(f"nothing was looked at: {source} ") and "Traceback" not in printed.err
    assert printed.out == "" and not out.exists()          # no report with nothing in it


@pytest.mark.parametrize("fmt", ["sarif", "gitlab-sast", "ocsf"])
def test_a_findings_file_with_no_finding_is_still_exported(tmp_path, capsys, fmt):
    """It was read and holds nothing: the empty report is then a result."""
    from aisec.core.models import findings_document

    source, out = tmp_path / "findings-run1.json", tmp_path / "report.json"
    source.write_text(json.dumps(findings_document([])))
    assert main(["export", fmt, "--findings", str(source), "--out", str(out)]) == 0
    assert capsys.readouterr().out.startswith("0 ") and out.is_file()


def test_ocsf_still_reads_a_list_of_findings_that_is_not_empty(tmp_path):
    from aisec.core.models import Finding, Severity
    from aisec.core.targets import read_findings
    from aisec.exports import ocsf

    finding = Finding(source="prowler", rule_id="s3_bucket_public", title="Public bucket", severity=Severity.HIGH,
                      resource="arn:aws:s3:::logs").to_dict()
    source = tmp_path / "list.json"
    source.write_text(json.dumps([finding]))
    assert len(ocsf.export(source, tmp_path / "out.json")) == 1
    with pytest.raises(NothingThere, match="is not a findings file"):
        read_findings(source)                              # the other exports read the document only
    assert read_findings(source, bare_list=True) == [finding]


def test_bench_report_says_when_a_file_is_not_a_bench_result(tmp_path, capsys):
    """Both ended in a traceback with exit code 1."""
    other = tmp_path / "other.json"
    other.write_text("{}")
    assert main(["bench", "report", str(tmp_path / "missing.json")]) == 2
    assert capsys.readouterr().err.startswith("nothing was looked at: ")
    assert main(["bench", "report", str(other)]) == 2
    assert capsys.readouterr().err.strip() == f"nothing was read: {other}: not an aisec bench result"
