"""The reusable GitHub Action (action.yml) and the pre-commit hooks (.pre-commit-hooks.yaml)."""
import shlex
import subprocess

import pytest
import yaml
from conftest import FIXTURES

from aisec.cli import build_parser, main

ROOT = FIXTURES.parents[1]


def test_pre_commit_hooks_parse_and_write_nothing():
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text())
    assert {h["id"] for h in hooks} == {"aisec-scan-workflows", "aisec-scan-mcp", "aisec-scan-docs", "aisec-scan-model"}
    for h in hooks:
        args = shlex.split(h["entry"])
        assert args[0] == "aisec" and "--out" in args and args[args.index("--out") + 1] == "-"
        build_parser().parse_args(args[1:] + ["file"])          # pre-commit appends the staged files


def test_out_dash_and_fail_on(tmp_path, capsys, monkeypatch):
    poisoned = FIXTURES / "docs" / "poisoned" / "notes.md"
    clean = FIXTURES / "docs" / "clean" / "README.md"
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "docs", str(clean), "--out", "-", "--fail-on", "high"]) == 0
    assert main(["scan", "docs", str(poisoned), "--out", "-", "--fail-on", "high"]) == 1
    assert "not written (--out -)" in capsys.readouterr().out
    assert not list(tmp_path.iterdir())                          # nothing written in the repository
    workflows = FIXTURES / "workflows" / "vulnerable"
    assert main(["scan", "workflows", str(workflows), "--out", "-"]) == 0               # no threshold: as before
    assert main(["scan", "workflows", str(workflows), "--out", "-", "--fail-on", "low"]) == 1


def test_action_definition():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {"path", "fail-on", "upload-sarif", "sarif-category", "out-dir", "exclude"}
    for step in action["runs"]["steps"]:
        if "uses" in step:   # third-party actions pinned to a commit
            ref = step["uses"].split("@", 1)[1]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), step["uses"]
        if "run" in step:    # inputs reach shell code through env only (no template injection)
            assert "${{ inputs." not in step["run"]


@pytest.mark.posix("the action runs in bash on GitHub's Linux machines")
def test_action_script_runs_on_a_project(tmp_path):
    """The audit step of the action, as GitHub runs it, on a project holding the vulnerable workflow fixtures."""
    import shutil
    project = tmp_path / "project"
    shutil.copytree(FIXTURES / "workflows" / "vulnerable", project / ".github" / "workflows")
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    script = next(s for s in action["runs"]["steps"] if s.get("id") == "audit")["run"]
    out, summary, outputs = tmp_path / "out", tmp_path / "summary.md", tmp_path / "outputs"
    env = {"GITHUB_ACTION_PATH": str(ROOT), "CHECK_PATH": str(project), "FAIL_ON": "high",
           "OUT_DIR": str(out), "GITHUB_OUTPUT": str(outputs), "GITHUB_STEP_SUMMARY": str(summary)}
    import os
    proc = subprocess.run(["bash", "-e", "-c", script], env={**os.environ, **env}, capture_output=True, text=True,
                          timeout=300)
    assert proc.returncode == 0, proc.stderr
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert int(values["findings"]) > 0 and values["status"] == "1"     # the workflow fixtures hold high findings
    assert (out / "aisec.sarif").is_file() and (out / "latest-report.html").is_file()
    assert "aisec AI security checks" in summary.read_text()


@pytest.mark.posix("the action runs in bash on GitHub's Linux machines")
def test_the_action_on_a_folder_of_the_repository_exports_its_findings(tmp_path):
    """`path: services/bot` gave an empty SARIF file with exit code 0: the folder was looked for inside itself. In a
    repository checked out in a subfolder, the paths start at the root of that repository."""
    import json
    import os
    script = next(s for s in yaml.safe_load((ROOT / "action.yml").read_text())["runs"]["steps"]
                  if s.get("id") == "audit")["run"]
    for name, repo, uri in (("whole", ".", "services/bot/.mcp.json"), ("beside", "checkout", "services/bot/.mcp.json")):
        work = tmp_path / name
        folder = work / repo / "services" / "bot"
        folder.mkdir(parents=True)
        (folder / ".mcp.json").write_text(json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["-y", "a-server"]}}}))
        subprocess.run(["git", "init", "-q", str(work / repo)], check=True)
        env = {"GITHUB_ACTION_PATH": str(ROOT), "CHECK_PATH": os.path.normpath(f"{repo}/services/bot"), "FAIL_ON": "",
               "OUT_DIR": str(work / "out"), "GITHUB_OUTPUT": str(work / "o"), "GITHUB_STEP_SUMMARY": str(work / "s")}
        proc = subprocess.run(["bash", "-e", "-c", script], env={**os.environ, **env}, capture_output=True, text=True,
                              timeout=300, cwd=work)
        assert proc.returncode == 0, proc.stderr
        results = json.loads((work / "out" / "aisec.sarif").read_text())["runs"][0]["results"]
        assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {uri}


@pytest.mark.parametrize("hook", ["aisec-scan-docs"])
def test_hook_entry_runs(hook, tmp_path):
    hooks = {h["id"]: h for h in yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text())}
    args = shlex.split(hooks[hook]["entry"])[1:] + [str(FIXTURES / "docs" / "clean" / "README.md")]
    assert main(args) == 0
