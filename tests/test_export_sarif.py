"""SARIF 2.1.0 export for GitHub code scanning, validated against the official schema (vendored)."""
import json

import jsonschema
from conftest import FIXTURES

from aisec.ai import mcp_scan, scan_workflows
from aisec.cli import main
from aisec.exports import sarif as export_sarif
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
