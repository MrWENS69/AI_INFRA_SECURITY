"""SARIF 2.1.0 export for GitHub code scanning, validated against the official schema (vendored)."""
import ast
import json
import re

import jsonschema
import pytest
from conftest import FIXTURES

from aisec import __version__
from aisec.ai import mcp_scan, scan_workflows
from aisec.cli import main
from aisec.exports import gitlab
from aisec.exports import sarif as export_sarif
from aisec.exports.rule_texts import RULE_TEXTS, rule_text
from aisec.orchestrator import Config, Orchestrator

ROOT = FIXTURES.parents[1]
SCHEMA = json.loads((FIXTURES / "sarif-schema-2.1.0.json").read_text())


def _cycle(tmp_path):
    wf = tmp_path / "wf.json"
    wf.write_text(json.dumps(scan_workflows.scan([FIXTURES / "workflows" / "vulnerable"])))
    mcp = tmp_path / "mcp.json"
    mcp.write_text(json.dumps(mcp_scan.build_inventory([FIXTURES / "mcp" / "project"])))
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"))
    Orchestrator(cfg).run_cycle([wf, mcp, FIXTURES / "aws-inventory.json"])
    return export_sarif.latest_findings(tmp_path / "out")


def test_file_findings_only_and_valid(tmp_path):
    sarif = export_sarif.export(_cycle(tmp_path), tmp_path / "a.sarif", root=ROOT)
    jsonschema.validate(sarif, SCHEMA)
    results = sarif["runs"][0]["results"]
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert "tests/fixtures/workflows/vulnerable/claude-issues.yml" in uris
    assert "tests/fixtures/mcp/project/.mcp.json" in uris
    assert all(not u.startswith("/") for u in uris)                         # relative to the repository root
    assert not any("logicalLocations" in r["locations"][0] for r in results)  # cloud resources left out
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["ci-agent-untrusted-trigger"]["properties"]["security-severity"] == "9.5"
    template = next(r for r in results if r["ruleId"] == "ci-template-injection")
    assert template["level"] == "error" and template["partialFingerprints"]["aisecFingerprint/v1"]


def test_all_and_severity_floor(tmp_path):
    source = _cycle(tmp_path)
    everything = export_sarif.export(source, tmp_path / "b.sarif", root=ROOT, include_all=True)
    jsonschema.validate(everything, SCHEMA)
    assert any("logicalLocations" in r["locations"][0] for r in everything["runs"][0]["results"])   # attack paths
    high = export_sarif.export(source, tmp_path / "c.sarif", root=ROOT, min_severity="high")
    assert {r["level"] for r in high["runs"][0]["results"]} == {"error"}


def test_cli(tmp_path, capsys):
    assert main(["export", "sarif", "--out-dir", str(tmp_path / "none"), "--out", str(tmp_path / "x.sarif")]) == 2
    _cycle(tmp_path)
    assert main(["export", "sarif", "--out-dir", str(tmp_path / "out"), "--out", str(tmp_path / "x.sarif"),
                 "--root", str(ROOT)]) == 0
    assert "result(s)" in capsys.readouterr().out


def test_rule_tags_are_unique():
    # A finding that already carries "security" (and a repeated tag) must not give duplicate rule tags:
    # SARIF requires unique tags and code scanning rejects the whole upload otherwise.
    finding = {"rule_id": "dup-tags", "title": "t", "severity": "high", "resource": "r",
               "tags": ["security", "mcp", "mcp", "ci"]}
    sarif = export_sarif.to_sarif([finding], root=ROOT, include_all=True)
    jsonschema.validate(sarif, SCHEMA)
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"] == ["security", "mcp", "ci"]


# --- found in a field test: the export read in GitHub code scanning (#1) --------------------------------------------
MCP = """{
  // "docker-admin": {} was tried here first
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    },
    "docker-admin":
    {
      "command": "docker",
      "args": ["run", "-v", "/home:/work", "example/admin:latest"]
    }
  }
}
"""


def _project(tmp_path, monkeypatch, name="demo"):
    """A scan of a folder named from its parent, as `aisec scan mcp demo` gives it."""
    (tmp_path / name).mkdir()
    (tmp_path / name / ".mcp.json").write_text(MCP)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "mcp.json").write_text(json.dumps(mcp_scan.build_inventory([name])))
    assert main(["run", "-i", "mcp.json", "--out", "out", "--kb", "kb.db"]) == 0
    return export_sarif.latest_findings("out")


def _driver(sarif):
    return sarif["runs"][0]["tool"]["driver"]


def test_the_file_says_its_version_and_no_path_of_the_machine(tmp_path, monkeypatch):
    source = _project(tmp_path, monkeypatch)
    sarif = export_sarif.export(source, "a.sarif")
    jsonschema.validate(sarif, SCHEMA)
    assert _driver(sarif)["version"] == __version__
    assert "%SRCROOT%" in sarif["runs"][0]["originalUriBaseIds"]
    assert str(tmp_path) not in (tmp_path / "a.sarif").read_text()


def test_an_mcp_server_is_shown_at_its_line(tmp_path, monkeypatch):
    results = export_sarif.export(_project(tmp_path, monkeypatch), "a.sarif")["runs"][0]["results"]
    lines = {(r["ruleId"], r["locations"][0]["physicalLocation"]["region"]["startLine"]) for r in results}
    assert lines == {("mcp-unpinned-package", 4), ("mcp-broad-filesystem", 4), ("mcp-unpinned-image", 8)}


@pytest.mark.parametrize("name, text, finding, line", [
    (".codex/config.toml", 'model = "m"\napproval_policy = "never"\n\n[mcp_servers.files]\ncommand = "npx"\n',
     {"resource": "mcp-server:files"}, 4),
    (".codex/config.toml", 'model = "m"\napproval_policy = "never"\n', {"resource": "agent-settings:x",
                                                                       "rule_id": "agent-never-asks"}, 2),
    (".claude/settings.json", '{\n "permissions": {\n  "allow": ["Bash"]\n }\n}\n',
     {"resource": "agent-settings:x", "rule_id": "agent-shell-auto-approved"}, 3),
    ("w.yml", "name: triage\non: issues\npermissions:\n  triage: x\njobs:\n  other:\n    steps: []\n  triage:\n    steps: []\n",
     {"resource": "workflow:w.yml#triage"}, 8),
    (".mcp.json", '{"mcpServers": {}}\n', {"resource": "mcp-server:a.b*(c"}, 1),     # not found: the file, as before
    ("a.pkl", "x", {"resource": "a.pkl", "rule_id": "model-dangerous-import"}, 1),
])
def test_the_line_of_what_a_finding_names(tmp_path, name, text, finding, line):
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    assert export_sarif._file_location({**finding, "location": str(path)}, tmp_path) == (name, line)


def test_a_line_the_scanner_gave_is_kept(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert export_sarif._file_location({"location": "a.py:7", "resource": "a.py"}, tmp_path) == ("a.py", 7)


def test_the_description_of_a_rule_holds_for_each_of_its_findings(tmp_path):
    (tmp_path / "a.json").write_text("{}")
    mine = [{"rule_id": "mcp-unpinned-image", "title": f"MCP server {n} runs an image without a digest", "severity": s,
             "description": "The tag can be moved.", "remediation": f"Pin {n}.", "tags": [n], "location": "a.json"}
            for n, s in (("one", "low"), ("two", "medium"))]
    (rule,) = _driver(export_sarif.to_sarif(mine, tmp_path))["rules"]
    assert rule["shortDescription"]["text"] == RULE_TEXTS["mcp-unpinned-image"]
    assert rule["fullDescription"]["text"] == "The tag can be moved."       # the same for both: kept
    assert rule["help"]["text"] == "Pin one.\n\nPin two."
    assert rule["properties"] == {"tags": ["security", "one", "two"], "security-severity": "5.5"}   # the worst of the two


def test_a_rule_of_another_tool_is_described_by_its_title_when_its_findings_share_it():
    assert rule_text("python.lang.eval", ["Use of eval", "Use of eval"]) == "Use of eval"
    assert rule_text("python.lang.eval", ["eval in a.py", "eval in b.py"]) == "python.lang.eval"


def test_every_rule_of_the_file_scanners_has_its_sentence():
    """A new rule without one would be described by its id, or by the title of a finding."""
    named = re.compile(r"^(mcp|agent|ci|doc|model|hub|training|federated)-[a-z0-9]+(-[a-z0-9]+)*$")
    not_rules = {"agent-config", "agent-scan", "docs-scan", "hub-models", "mcp-advisories", "model-scan",   # sources
                 "agent-bait"}                                                                            # a kind of issue
    missing = set()
    for name in ("mcp", "agent_config", "workflows", "docs", "model_scan", "agent_frameworks", "hub_models", "training"):
        tree = ast.parse((ROOT / "aisec" / "ingest" / f"{name}.py").read_text())
        titles = {id(k.value) for d in ast.walk(tree) if isinstance(d, ast.Call) for k in d.keywords if k.arg == "tags"}
        inside = {id(n) for d in ast.walk(tree) if id(d) in titles for n in ast.walk(d)}
        missing |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                    and id(n) not in inside and named.match(n.value)} - not_rules - set(RULE_TEXTS)
    assert not missing, f"add these rules to aisec/exports/rule_texts.py: {sorted(missing)}"


@pytest.mark.parametrize("root, uri", [(".", "demo/.mcp.json"), ("demo", ".mcp.json")])
def test_the_files_are_found_from_the_root_and_from_the_folder_of_the_scan(tmp_path, monkeypatch, capsys, root, uri):
    """`--root demo` after a scan of `demo` looked for demo/demo/.mcp.json: no result, exit 0, not a word."""
    _project(tmp_path, monkeypatch)
    assert main(["export", "sarif", "--out-dir", "out", "--out", "a.sarif", "--root", root]) == 0
    results = json.loads((tmp_path / "a.sarif").read_text())["runs"][0]["results"]
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {uri}
    assert len(results) == 3 and "warning" not in capsys.readouterr().err


EXPORTS = pytest.mark.parametrize("export", ["sarif", "gitlab-sast"])


def _findings_file(tmp_path, **finding):
    path = tmp_path / "f.json"
    path.write_text(json.dumps({"findings": [{"rule_id": "r", "title": "t", "severity": "high", **finding}]}))
    return str(path)


@EXPORTS
def test_an_export_that_lost_the_files_is_an_error_and_writes_nothing(tmp_path, monkeypatch, capsys, export):
    """An empty file uploaded to code scanning closes the alerts that are open: exit 2, as for nothing looked at."""
    _project(tmp_path, monkeypatch)
    (tmp_path / "elsewhere").mkdir()
    command = ["export", export, "--out-dir", str(tmp_path / "out"), "--out", str(tmp_path / "a.json")]
    assert main([*command, "--root", "elsewhere"]) == 2           # not the root of the files
    err = capsys.readouterr().err
    assert "nothing was exported" in err and "3 finding(s)" in err and "demo/.mcp.json" in err and "--root" in err
    monkeypatch.chdir(tmp_path / "elsewhere")
    assert main(command) == 2                                     # not the folder the scan was run from
    assert "nothing was exported" in capsys.readouterr().err and not (tmp_path / "a.json").exists()
    monkeypatch.chdir(tmp_path)
    assert main(command) == 0 and (tmp_path / "a.json").exists() and not capsys.readouterr().err


@EXPORTS
@pytest.mark.parametrize("finding", [
    {"source": "recon-aws", "resource": "arn:aws:s3:::b", "location": "eu-west-1"},      # not a file scanner
    {"source": "hub-models", "resource": "hf-model:org/name.v1", "location": ""},        # a model of the Hub
    {"source": "mcp", "resource": "mcp-tool:fs/read", "location": "MCP server fs (tools/list)"},
    {"source": "model-scan", "resource": "models", "location": ""},                      # a folder
    {"source": "docs-scan", "rule_id": "not-tested:docs", "resource": "gone.md", "location": ""},
])
def test_findings_that_name_no_file_leave_an_empty_export(tmp_path, monkeypatch, capsys, export, finding):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "models").mkdir()
    source = _findings_file(tmp_path, **finding)
    assert main(["export", export, "--findings", source, "--out", "a.json"]) == 0
    assert (tmp_path / "a.json").exists() and not capsys.readouterr().err


@EXPORTS
def test_files_kept_out_of_the_repository_are_not_an_error(tmp_path, monkeypatch, capsys, export):
    """Models are often kept beside the repository, and `agent-config-removed` is about a file that is gone."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "m.pkl").write_bytes(b"x")
    monkeypatch.chdir(repo)
    for finding in ({"source": "model-scan", "resource": "../m.pkl", "location": "pickle"},
                    {"source": "model-scan", "resource": str(tmp_path / "m.pkl"), "location": "pickle"},
                    {"source": "agent-config", "rule_id": "agent-config-removed", "resource": "CLAUDE.md"}):
        source = _findings_file(tmp_path, **finding)
        assert main(["export", export, "--findings", source, "--out", "a.json"]) == 0
        err = capsys.readouterr().err
        assert err.startswith("note:") and finding["resource"] in err and (repo / "a.json").exists()


@EXPORTS
@pytest.mark.parametrize("path", ["my docs/read me.md", "C:\\models\\m.pkl", "/srv/gone/m.pkl"])
def test_a_lost_file_is_seen_however_its_path_is_written(tmp_path, monkeypatch, export, path):
    monkeypatch.chdir(tmp_path)
    source = _findings_file(tmp_path, source="docs-scan", resource=path, location="zero-width")
    assert main(["export", export, "--findings", source, "--out", "a.json"]) == 2


@EXPORTS
def test_only_a_finding_about_a_file_that_is_gone_may_name_a_missing_file(tmp_path, monkeypatch, capsys, export):
    """`training-data-rows-removed` is about a file that is still there: run from another folder, it is lost."""
    monkeypatch.chdir(tmp_path)
    for rule, code in (("training-data-rows-removed", 2), ("training-code-removed", 0)):
        source = _findings_file(tmp_path, source="scan-training", rule_id=rule, resource="run/train.jsonl")
        assert main(["export", export, "--findings", source, "--out", "a.json"]) == code, rule
    # a wrong folder is not hidden by the file that is gone
    both = [{"source": "agent-config", "rule_id": "agent-config-removed", "title": "t", "severity": "high",
             "resource": "CLAUDE.md"},
            {"source": "semgrep", "rule_id": "r", "title": "t", "severity": "high", "resource": "app/a.py",
             "location": "app/a.py:3"}]
    (tmp_path / "f.json").write_text(json.dumps({"findings": both}))
    capsys.readouterr()
    assert main(["export", export, "--findings", "f.json", "--out", "b.json"]) == 2
    assert "app/a.py:3" in capsys.readouterr().err and not (tmp_path / "b.json").exists()


@EXPORTS
def test_a_root_or_a_folder_reached_through_a_link_is_the_same_folder(tmp_path, monkeypatch, capsys, export):
    """The workspace of a runner may be a link, as /var is on macOS."""
    (tmp_path / "real" / "elsewhere").mkdir(parents=True)
    (tmp_path / "real" / "a.py").write_text("x = 1\n")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    for folder, root, name in (("link", ".", "a.py"), ("link", str(tmp_path / "real"), "a.py"),
                               ("real", str(tmp_path / "link"), str(tmp_path / "link" / "a.py")),
                               ("link", ".", str(tmp_path / "real" / "a.py"))):
        monkeypatch.chdir(tmp_path / folder)
        source = _findings_file(tmp_path, source="semgrep", resource=name, location=f"{name}:1")
        assert main(["export", export, "--findings", source, "--out", "a.json", "--root", root]) == 0
        assert '"a.py"' in (tmp_path / "real" / "a.json").read_text() and not capsys.readouterr().err
        assert main(["export", export, "--findings", source, "--out", "b.json", "--root", "elsewhere"]) == 2
        capsys.readouterr()


def test_all_keeps_the_findings_whose_file_was_not_found(tmp_path, monkeypatch):
    _project(tmp_path, monkeypatch)
    (tmp_path / "elsewhere").mkdir()
    assert main(["export", "sarif", "--out-dir", "out", "--out", "a.sarif", "--root", "elsewhere", "--all"]) == 0
    assert len(json.loads((tmp_path / "a.sarif").read_text())["runs"][0]["results"]) == 3


def test_a_server_set_for_one_project_is_on_its_file(tmp_path, monkeypatch):
    """Its location is "claude.json (project /work/shop)", which was taken for the name of the file."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "claude.json").write_text('{\n "projects": {"/work/shop": {"mcpServers": {\n  "fs": {}}}}}')
    source = _findings_file(tmp_path, source="mcp", resource="mcp-server:fs", location="claude.json (project /work/shop)")
    assert main(["export", "sarif", "--findings", source, "--out", "a.sarif"]) == 0
    place = json.loads((tmp_path / "a.sarif").read_text())["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "claude.json" and place["region"]["startLine"] == 3


def test_gitlab_shows_the_same_place(tmp_path, monkeypatch):
    found = gitlab.export(_project(tmp_path, monkeypatch), "g.json")["vulnerabilities"]
    assert {(v["location"]["file"], v["location"]["start_line"]) for v in found} == {("demo/.mcp.json", 4), ("demo/.mcp.json", 8)}
