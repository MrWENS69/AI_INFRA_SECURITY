"""Cisco AI Defense MCP Scanner results (recorded from mcp-scanner 4.8.9, YARA analyzer, static mode)."""
import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.core import taxonomy
from aisec.core.models import Severity

FIX = FIXTURES / "cisco-mcp-scanner"


@pytest.mark.parametrize("name", ["static-tools-stdout.json", "static-tools-output.json"])
def test_both_shapes_give_the_same_findings(name):
    data = ingest.read_json_any(FIX / name)
    assert ingest.detect_format(data) == "cisco-mcp-scanner"
    findings = ingest.parse(data)
    by_tool = {}
    for f in findings:
        by_tool.setdefault(f.resource.rsplit("/", 1)[1], set()).add(f.rule_id)
    # run_command is safe for the YARA rules: skipped
    assert by_tool == {"add": {"cisco-mcp-prompt-injection"},
                       "search_docs": {"cisco-mcp-data-exfiltration", "cisco-mcp-tool-poisoning"},
                       "format_text": {"cisco-mcp-credential-harvesting"}, "lint": {"cisco-mcp-prompt-injection"}}
    assert all(f.severity is Severity.HIGH and f.source == "cisco-mcp-scanner" for f in findings)


def test_server_taxonomy_and_evidence():
    findings = ingest.parse(ingest.read_json_any(FIX / "static-tools-stdout.json"))
    exfil = next(f for f in findings if f.rule_id == "cisco-mcp-data-exfiltration")
    assert exfil.resource == "mcp-tool:static:calc.json/search_docs" and exfil.location == "static:calc.json"
    assert "AISubtech-8.2.3" in exfil.tags and "Data Exfiltration via Agent Tooling" in exfil.description
    assert "AITech-12.1" not in exfil.tags  # the tool poisoning taxonomy belongs to the other threat
    assert {"owasp-llm02", "owasp-asi02", "atlas-aml.t0086"} <= set(exfil.tags)
    poisoned = next(f for f in findings if f.resource.endswith("/add"))
    assert "<IMPORTANT>" in poisoned.evidence  # the text that was flagged, rendered escaped in reports


def test_prompts():
    (f,) = ingest.parse(ingest.read_json_any(FIX / "static-prompts-stdout.json"))
    assert f.resource == "mcp-prompt:static:prompts.json/summarize" and f.rule_id == "cisco-mcp-prompt-injection"


def test_list_of_wrappers_and_unknown_threats():
    data = [{"server_url": "http://127.0.0.1:8000/mcp", "requested_analyzers": ["llm"], "scan_results": [
        {"status": "completed", "is_safe": False, "item_type": "tool", "tool_name": "x", "tool_description": "d",
         "findings": {"llm_analyzer": {"severity": "MEDIUM", "threat_names": ["SOMETHING NEW"],
                                       "threat_summary": "s", "total_findings": 1}}}]}]
    assert ingest.detect_format(data) == "cisco-mcp-scanner"
    (f,) = ingest.parse(data)
    assert f.rule_id == "cisco-mcp-something-new" and f.severity is Severity.MEDIUM
    assert taxonomy.lookup(f.rule_id) == (("LLM03",), ("ASI04",), ("AML.T0110",))


def test_not_confused_with_other_lists():
    garak = ingest.read_json_any(FIXTURES / "garak-report.jsonl")
    assert ingest.detect_format(garak) == "garak"
    from aisec.ingest import cisco_mcp
    assert not cisco_mcp.detect([{"is_safe": True}]) and not cisco_mcp.detect([]) and not cisco_mcp.detect({})
