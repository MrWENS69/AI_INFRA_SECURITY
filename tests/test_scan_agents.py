"""aisec scan agents: dangerous switches in CrewAI, LangChain / LangGraph and AutoGen code and configuration."""
import json
import shutil

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.ai import scan_agents
from aisec.audit import audit_ai
from aisec.cli import main
from aisec.core import taxonomy
from aisec.core.models import Severity

VULN, SAFE = FIXTURES / "agents" / "vulnerable", FIXTURES / "agents" / "hardened"


def _kinds(path):
    entry = scan_agents.scan_file(path)
    return sorted({i["kind"] for i in entry["issues"]}) if entry else []


@pytest.mark.parametrize("name, kinds", [
    ("crew.py", ["code-execution-unsandboxed"]),
    ("config_agents.yaml", ["code-execution-unsandboxed"]),
    ("autogen_team.py", ["code-execution-unsandboxed", "no-human-approval"]),
    ("autogen_studio_team.json", ["code-execution-unsandboxed"]),
    ("langchain_agent.py", ["dangerous-flag", "remote-prompt-unpinned", "shell-tool", "unbounded-loop"]),
])
def test_each_framework_positive(name, kinds):
    assert _kinds(VULN / name) == kinds


@pytest.mark.parametrize("name", ["crew.py", "config_agents.yaml", "autogen_team.py", "langchain_agent.py"])
def test_each_framework_negative(name):
    assert _kinds(SAFE / name) == []


def test_lines_framework_and_details():
    entry = scan_agents.scan_file(VULN / "langchain_agent.py")
    assert entry["framework"] == "LangChain"
    by_kind = {i["kind"]: i for i in entry["issues"]}
    assert by_kind["remote-prompt-unpinned"]["line"] == 7 and "hwchase17/react" in by_kind["remote-prompt-unpinned"]["detail"]
    loops = [i for i in entry["issues"] if i["kind"] == "unbounded-loop"]
    assert {i["line"] for i in loops} == {10, 12}  # max_iterations=None, recursion_limit=5000
    assert scan_agents.scan_file(VULN / "crew.py")["framework"] == "CrewAI"
    assert scan_agents.scan_file(VULN / "autogen_team.py")["framework"] == "AutoGen"


def test_code_is_parsed_never_run(tmp_path):
    bad = tmp_path / "agent.py"
    bad.write_text("import crewai\nraise SystemExit('ran')\nAgent(allow_code_execution=True, code_execution_mode='unsafe')\n")
    assert _kinds(bad) == ["code-execution-unsandboxed"]
    broken = tmp_path / "broken.py"
    broken.write_text("from langchain import (\n")  # syntax error: skipped
    assert scan_agents.scan_file(broken) is None
    other = tmp_path / "plain.py"
    other.write_text("Agent(allow_code_execution=True, code_execution_mode='unsafe')\n")  # no framework hint
    assert scan_agents.scan_file(other) is None


def test_dependencies_are_skipped(tmp_path):
    shutil.copytree(VULN, tmp_path / "project" / "agents")
    shutil.copytree(VULN, tmp_path / "project" / ".venv" / "lib" / "agents")
    inv = scan_agents.scan([tmp_path / "project"])
    assert {f["path"].split("project/")[1].split("/")[0] for f in inv["files"]} == {"agents"}


def test_findings_severity_and_taxonomy():
    inv = scan_agents.scan([VULN])
    assert ingest.detect_format(inv) == "agent-scan"
    findings = ingest.parse(inv)
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert len(by_rule["agent-fw-code-execution-unsandboxed"]) == 4
    assert all(f.severity is Severity.HIGH for f in by_rule["agent-fw-code-execution-unsandboxed"])
    loop = by_rule["agent-fw-unbounded-loop"][0]
    assert loop.severity is Severity.MEDIUM and loop.location.endswith(":10") and "owasp-asi08" in loop.tags
    for f in findings:
        assert taxonomy.is_ai(f.rule_id) and any(t.startswith("owasp-llm") for t in f.tags), f.rule_id
        assert f.remediation and f.source == "agent-scan"


def test_cli_and_audit(tmp_path, capsys):
    out = tmp_path / "agents.json"
    assert main(["scan", "agents", str(VULN), "--out", str(out), "--fail-on", "high"]) == 1
    assert "5 with agent framework switches" in capsys.readouterr().out
    assert json.loads(out.read_text())["format"] == scan_agents.FORMAT
    assert main(["scan", "agents", str(SAFE), "--out", str(out), "--fail-on", "low"]) == 0
    project = tmp_path / "project"
    shutil.copytree(VULN, project / "agents")
    result = audit_ai(project, tmp_path / "audit")
    assert result["areas"]["agents"]["findings"]["high"] == 5  # 4 code execution, 1 shell tool


def test_exclude_globs(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(VULN, project / "tests" / "fixtures" / "agents")
    shutil.copytree(VULN, project / "app")
    inv = scan_agents.scan([project], exclude=("tests/fixtures/*",))
    assert inv["files"] and all("/app/" in f["path"] for f in inv["files"])
    result = audit_ai(project, tmp_path / "audit", exclude=("tests/fixtures/*", "app/*"))
    assert result["areas"]["agents"]["scanned"] == 0
    assert main(["audit", "ai", str(project), "--out", str(tmp_path / "a"), "--exclude", "tests/*", "--exclude",
                 "app/*", "--fail-on", "high"]) == 0
