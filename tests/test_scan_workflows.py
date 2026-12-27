"""aisec scan workflows: AI agents in GitHub Actions that untrusted people can trigger."""
import json

import pytest
from conftest import FIXTURES

from aisec import collect, ingest
from aisec.ai import scan_workflows
from aisec.core.kb import KnowledgeBase
from aisec.ingest import workflows
from aisec.orchestrator import Config

WF = FIXTURES / "workflows"


def _found(folder):
    return {(f.resource.rsplit("/", 1)[1], f.rule_id): f for f in workflows.parse(scan_workflows.scan([WF / folder]))}


def test_vulnerable_workflows():
    found = _found("vulnerable")
    assert {k: f.severity.label for k, f in found.items()} == {
        ("claude-issues.yml#claude", "ci-agent-untrusted-trigger"): "critical",   # contents write, NPM_TOKEN, Bash
        ("codex-pr-target.yml#review", "ci-agent-untrusted-trigger"): "critical",
        ("codex-pr-target.yml#review", "ci-agent-pwn-request"): "critical",       # checks out the PR head
        ("gemini-triage.yml#triage", "ci-agent-untrusted-trigger"): "critical",   # default token, --yolo
        ("aider-template.yml#aider", "ci-agent-untrusted-trigger"): "high",       # read-only token, still its own key
        ("aider-template.yml#aider", "ci-template-injection"): "critical"}        # issue title in a run: step
    claude = found[("claude-issues.yml#claude", "ci-agent-untrusted-trigger")]
    for fact in ("contents", "NPM_TOKEN", "ANTHROPIC_API_KEY", "github.event.issue.body", "Bash"):
        assert fact in claude.description, fact
    assert "comment or open an issue" in claude.title
    assert "open a pull request" in found[("codex-pr-target.yml#review", "ci-agent-untrusted-trigger")].title


def test_hardened_workflows_and_yaml_on_key():
    assert _found("hardened") == {}               # members only + read token; push-triggered agent
    inv = scan_workflows.scan([WF / "hardened"])
    members = next(j for w in inv["workflows"] for j in w["jobs"] if j["job"] == "claude")
    assert members["author_check"] and members["untrusted_events"] == ["issue_comment"]   # `on:` read despite YAML 1.1
    assert members["unrestricted"] == []                                                  # Bash(npm test) is specific


def test_members_only_still_flags_strong_rights(tmp_path):
    text = (WF / "hardened" / "claude-members.yml").read_text().replace("contents: read", "contents: write")
    (tmp_path / "w.yml").write_text(text)
    found = workflows.parse(scan_workflows.scan([tmp_path / "w.yml"]))
    assert [(f.rule_id, f.severity.label) for f in found] == [("ci-agent-untrusted-trigger", "medium")]
    assert "outsider" in found[0].title


def test_cli_collector_catalog(tmp_path):
    from aisec.cli import main
    from aisec.remediations.proposals import RemediationAgent

    assert main(["scan", "workflows", str(WF / "vulnerable"), "--out", str(tmp_path / "wf.json")]) == 0
    findings = ingest.load_file(tmp_path / "wf.json")
    assert {f.source for f in findings} == {"workflow-scan"}
    assert {next(e for e in RemediationAgent().catalog if e.matches(f)).id for f in findings} == {"ci-agents"}
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"),
                 collect=[{"kind": "scan-workflows", "name": "repo", "paths": [str(WF / "vulnerable")]}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert len(json.loads(produced[0].read_text())["workflows"]) == 4


@pytest.mark.parametrize("option", ["--trust-all-tools", "--allow-all-tools", "--approval-mode=yolo", "--approval-mode yolo", "--yolo"])
def test_the_options_that_turn_the_approvals_of_an_agent_off(option):
    assert [m.group(0) for m in scan_workflows.UNRESTRICTED.finditer(f'claude_args: "{option} -p"')] == [option]
    assert not scan_workflows.UNRESTRICTED.search("--approval-mode=plan --allow-tool=read")
