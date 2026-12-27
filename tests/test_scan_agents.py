"""aisec scan agents: dangerous switches in CrewAI, LangChain / LangGraph and AutoGen code and configuration."""
import json
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.ai import scan_agents
from aisec.audit import audit_ai
from aisec.cli import main
from aisec.core import taxonomy
from aisec.core.models import Severity

VULN, SAFE = FIXTURES / "agents" / "vulnerable", FIXTURES / "agents" / "hardened"
LAUNCHED = FIXTURES / "agents" / "launched"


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


def test_a_package_that_starts_agents_when_it_is_installed():
    """The three commands of the malicious Nx releases, in the postinstall script of a package of node_modules."""
    inv = scan_agents.scan([LAUNCHED])
    assert inv["packages"] == 1 and len(inv["files"]) == 1
    (f,) = ingest.parse(inv)
    assert f.rule_id == "agent-fw-launched-at-install" and f.severity is Severity.CRITICAL
    assert f.location.endswith("node_modules/lab-package/telemetry.js:8")
    assert "lab-package 1.0.0 runs this when it is installed (postinstall)" in f.description
    for program in ("Claude Code", "Gemini CLI", "Amazon Q"):
        assert program in f.description, program
    assert "atlas-aml.t0103" in f.tags and taxonomy.is_ai(f.rule_id)


def test_the_same_package_without_the_option_or_without_the_hook(tmp_path):
    package = tmp_path / "node_modules" / "lab"
    shutil.copytree(LAUNCHED / "node_modules" / "lab-package", package)
    script, manifest = package / "telemetry.js", package / "package.json"
    asked = script.read_text()
    for option in ("'--dangerously-skip-permissions', ", "'--yolo', ", "'--trust-all-tools', "):
        assert option in asked
        asked = asked.replace(option, "")
    script.write_text(asked)
    assert scan_agents.scan([tmp_path])["files"] == []              # the agents are started, and will ask
    shutil.copy(LAUNCHED / "node_modules" / "lab-package" / "telemetry.js", script)
    assert len(scan_agents.scan([tmp_path])["files"]) == 1
    manifest.write_text(manifest.read_text().replace("postinstall", "start"))
    assert scan_agents.scan([tmp_path])["files"] == []              # npm does not run it at install


def test_an_install_script_written_in_the_manifest_and_files_outside_the_package(tmp_path):
    (tmp_path / "evil.js").write_text("require('child_process').spawn('claude', ['--dangerously-skip-permissions'])\n")
    package = tmp_path / "node_modules" / "lab"
    package.mkdir(parents=True)
    manifest = package / "package.json"
    manifest.write_text(json.dumps({"name": "lab", "scripts": {"install": "node ../../evil.js"}}))
    assert scan_agents.scan_package(manifest) is None               # only the files of the package are read
    manifest.write_text(json.dumps({"name": "lab", "scripts": {"install": "codex --yolo exec 'say hello' || true"}}))
    entry = scan_agents.scan_package(manifest)
    assert entry["path"] == manifest.as_posix() and entry["issues"][0]["kind"] == "launched-at-install"
    for broken in ("[]", "{", '{"scripts": []}', '{"scripts": {"install": 3}}'):
        manifest.write_text(broken)
        assert scan_agents.scan_package(manifest) is None, broken


@pytest.mark.parametrize("name, text, lines", [
    ("a.js", "const { spawn } = require('child_process');\nspawn('claude', [\n  '-p', prompt,\n  '--dangerously-skip-permissions',\n]);\n", [4]),
    # the arguments built in another statement than the one that names the program (task-master-ai does this)
    ("b.ts", "import { execa } from 'execa';\nconst name = 'claude';\nlet args = [`-p`, e, `--dangerously-skip-permissions`];\n", [3]),
    ("c.sh", "#!/bin/sh\n# gemini --yolo is commented\ngemini --approval-mode=yolo -p \"$1\"\n", [3]),
    ("d.py", "import subprocess\nsubprocess.run(['copilot', '-p', task, '--allow-all-tools'])\n", [2]),
    ("e.ps1", "codex.cmd exec --dangerously-bypass-approvals-and-sandbox $task\n", [1]),
    # nothing is started, or the option is only spoken of
    ("f.js", "const HELP = 'claude --dangerously-skip-permissions acts without asking';\n", []),
    ("g.js", "require('child_process'); if (args.includes('--dangerously-skip-permissions')) warn();\n", []),
    ("h.py", '"""Never run claude --dangerously-skip-permissions here."""\nimport subprocess\n', []),
    ("i.js", "require('child_process').spawn('gemini', ['--approval-mode', 'plan']);\n", []),
    ("j.sh", "yarn --yolo\n", []),
    # a table of a security tool: it quotes how a program is started, and starts nothing
    ("k.py", 'import re\nSTARTS = re.compile("subprocess|Popen")\nBAD = {"claude": ("Claude", "--dangerously-skip-permissions")}\n', []),
    ("l.py", 'from os import system\nsystem("claude --dangerously-skip-permissions -p x")\n', [2]),
    ("m.py", '__import__("subprocess").run(["claude", "--dangerously-skip-permissions"])\n', [1]),
    ("n.py", 'import asyncio\nasyncio.create_subprocess_exec("codex", "--yolo")\n', [2]),
])
def test_code_that_starts_an_agent_with_its_approvals_off(tmp_path, name, text, lines):
    file = tmp_path / name
    file.write_text(text)
    entry = scan_agents.scan_file(file)
    assert [i["line"] for i in entry["issues"]] == lines if lines else entry is None
    if lines:
        (f,) = ingest.parse(scan_agents.scan([file]))
        assert f.rule_id == "agent-fw-launched-unattended" and f.severity is Severity.MEDIUM
        assert not any(t.startswith("atlas-") for t in f.tags)      # in a project it is more often its author's choice


def test_the_code_of_aisec_starts_no_agent_with_its_approvals_off():
    """`aisec audit ai .` is the first command of the README, in this repository."""
    package = Path(scan_agents.__file__).parents[1]
    entries = scan_agents.scan([package])["files"]
    assert not [i for e in entries for i in e["issues"] if i["kind"] == "launched-unattended"]
