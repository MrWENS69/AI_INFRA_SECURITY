"""PHP profile: Semgrep rules in .semgrep/php-rules.yml (each with positive / negative cases in php-rules.php,
checked by `semgrep --test` in CI) and `aisec sast` for projects that live elsewhere. Fixture: the real Semgrep
output of the profile on its own test file (paths anonymised)."""
import os
import re
import shutil
from pathlib import Path

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.collectors.sast import semgrep as sast

FIX = Path(__file__).resolve().parent / "fixtures"
ROOT = FIX.parents[1]


def annotated(path: Path) -> dict[str, int]:
    """How many matches the annotations of a rule test file announce, rule by rule (`ruleid: <rule>`)."""
    counts: dict[str, int] = {}
    for rule in re.findall(r"\bruleid:\s*([\w-]+)", path.read_text()):
        counts[rule] = counts.get(rule, 0) + 1
    return counts


# What a scan of the PHP test file must report: what its annotations announce. Read from the file, so that a
# rule added there cannot leave these tests behind (they compared with a list of 8 rules when the profile had
# 12, and nothing ran them: #323)
RULES = annotated(ROOT / ".semgrep" / "php-rules.php")


def test_the_expected_matches_are_read_from_the_annotations():
    assert len(RULES) >= 12 and RULES["php-sql-built-with-string-operations"] == 4 and RULES["php-wordpress-query-without-prepare"] == 2
    import yaml

    # every rule of the profile has at least one annotated match, and no annotation names a rule that is not there
    assert set(RULES) == {r["id"] for r in yaml.safe_load((ROOT / ".semgrep" / "php-rules.yml").read_text())["rules"]}


def test_semgrep_command_scans_in_place(tmp_path):
    cmd = sast.semgrep_command(tmp_path, tmp_path / "out.json", "php", registry=["p/php"])
    assert cmd[:2] == ["uvx", f"semgrep@{sast.SEMGREP_VERSION}"] and "--metrics" in cmd
    assert str(sast.PROFILES["php"]) in cmd and cmd[-1] == str(tmp_path.resolve()) and "p/php" in cmd
    with pytest.raises(ValueError):
        sast.semgrep_command(tmp_path, "o", "cobol")
    with pytest.raises(ValueError):
        sast.semgrep_command(tmp_path, "o", "php", registry=["https://evil.example.com/rules.yml"])
    ci = (Path(sast.ROOT) / ".github/workflows/security-pipeline.yml").read_text()
    assert f'SEMGREP_VERSION: "{sast.SEMGREP_VERSION}"' in ci  # the CLI and the CI pin the same version


def test_php_findings_are_ingested_triaged_and_reported(tmp_path, capsys):
    findings = ingest.load_file(FIX / "semgrep-php.json")
    counts = {}
    for f in findings:
        counts[f.rule_id.rsplit(".", 1)[-1]] = counts.get(f.rule_id.rsplit(".", 1)[-1], 0) + 1
    assert counts == RULES
    sqli = next(f for f in findings if f.rule_id.endswith("php-sql-built-with-string-operations"))
    assert sqli.cwes == ["CWE-89"] and sqli.severity.label == "high" and sqli.location == "app/index.php:7"
    assert next(f for f in findings if "hardcoded" in f.rule_id).category == "secrets"
    assert main(["run", "-i", str(FIX / "semgrep-php.json"), "--kb", str(tmp_path / "kb.db"),
                 "--out", str(tmp_path / "out")]) == 0
    report = (tmp_path / "out" / "latest-report.md").read_text()
    assert "php-sql-built-with-string-operations" in report or "SQL text built by concatenation" in report


@pytest.mark.skipif(not (os.getenv("AISEC_RUN_SEMGREP") and shutil.which("uvx")),
                    reason="set AISEC_RUN_SEMGREP=1 (runs semgrep through uvx)")
def test_aisec_sast_on_an_external_folder(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    shutil.copy(Path(sast.ROOT) / ".semgrep/php-rules.php", app / "index.php")
    report = sast.scan(app, tmp_path / "sast.json")
    found = {}
    for r in report["results"]:
        found[r["check_id"].rsplit(".", 1)[-1]] = found.get(r["check_id"].rsplit(".", 1)[-1], 0) + 1
    assert found == RULES


LLM_RULES = {"llm-output-to-code-execution": 2, "llm-output-to-shell": 3, "llm-output-to-sql": 1,
             "llm-output-to-template": 2, "llm-agent-shell-or-repl-tool": 3, "llm-dangerous-flag-enabled": 2,
             "llm-user-input-in-system-prompt": 3, "llm-call-without-max-tokens": 1, "llm-output-to-html-js": 2,
             "llm-trust-remote-code": 3, "llm-downloaded-model-deserialized": 3, "llm-torch-load-without-weights-only": 1}


def test_llm_profile_is_registered_and_its_rules_carry_owasp_llm_ids():
    import yaml

    rules = yaml.safe_load((Path(sast.ROOT) / ".semgrep/llm-rules.yml").read_text())["rules"]
    assert sast.PROFILES["llm"].name == "llm-rules.yml" and {r["id"] for r in rules} == set(LLM_RULES)
    assert all(r["metadata"]["owasp-llm"].startswith("LLM") for r in rules)


@pytest.mark.skipif(not (os.getenv("AISEC_RUN_SEMGREP") and shutil.which("uvx")),
                    reason="set AISEC_RUN_SEMGREP=1 (runs semgrep through uvx)")
def test_llm_profile_on_an_external_folder(tmp_path):
    app = tmp_path / "llm-app"
    app.mkdir()
    shutil.copy(Path(sast.ROOT) / ".semgrep/llm-rules.py", app / "app.py")
    shutil.copy(Path(sast.ROOT) / ".semgrep/llm-rules.js", app / "chat.js")
    report = sast.scan(app, tmp_path / "sast.json", profile="llm")
    found = {}
    for r in report["results"]:
        rule = r["check_id"].rsplit(".", 1)[-1]
        found[rule] = found.get(rule, 0) + 1
    # a scan reports one result per matched range: `exec(compile(...))` and a shell call matched by two sink
    # patterns count twice, unlike `semgrep --test` which compares lines
    assert set(found) == set(LLM_RULES) and all(found[r] >= n for r, n in LLM_RULES.items())
    from aisec.ingest import semgrep

    severities = {f.rule_id.rsplit(".", 1)[-1]: f.severity.label for f in semgrep.parse(report)}
    assert severities["llm-output-to-shell"] == "high" and severities["llm-call-without-max-tokens"] in ("low", "info")


def test_every_profile_has_test_cases_run_by_the_ci():
    """Each profile's rules ship with positive / negative cases, and the CI runs `semgrep --test` on them."""
    workflow = (ROOT / ".github/workflows/security-pipeline.yml").read_text()
    for name, rules in sast.PROFILES.items():
        cases = sorted(p.name for p in rules.parent.glob(rules.stem + ".*") if p.suffix != ".yml")
        assert cases, f"profile {name}: no test file next to {rules.name}"
        for case in cases:
            assert f"--config .semgrep/{rules.name} .semgrep/{case}" in workflow, f"{case} is not tested in CI"
        text = (rules.parent / cases[0]).read_text()
        assert "# ruleid:" in text or "// ruleid:" in text


def test_new_language_profiles_are_registered_with_cwe_ids():
    import yaml
    for name, lang in (("js", "javascript"), ("go", "go"), ("java", "java"), ("shell", "bash"), ("terraform", "hcl"),
                       ("docker", "dockerfile")):
        rules = yaml.safe_load(sast.PROFILES[name].read_text())["rules"]
        prefix = "tf-" if name == "terraform" else f"{name}-"
        assert rules and all(r["id"].startswith(prefix) for r in rules)
        assert all(lang in r["languages"] and r["metadata"]["cwe"].startswith("CWE-") for r in rules)


def test_auto_profile_picks_profiles_from_the_project(tmp_path):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "index.php").write_text("<?php echo 1;")
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "server.ts").write_text('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";')
    (tmp_path / "svc.go").write_text("package main")
    (tmp_path / "bot.py").write_text("from openai import OpenAI\n")
    (tmp_path / "deploy.sh").write_text("#!/bin/sh\necho deploy\n")
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text('resource "aws_sagemaker_notebook_instance" "n" {}\n')
    (tmp_path / "infra" / "Dockerfile.gpu").write_text("FROM python:3.12-slim\n")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "A.java").write_text("class A {}")  # dependencies are skipped
    assert sast.auto_profiles(tmp_path) == ["docker", "go", "js", "llm", "mcp", "php", "shell", "terraform"]
    cmd = sast.semgrep_command(tmp_path, tmp_path / "o.json", "auto")
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "--config"] == [
        str(sast.PROFILES[p]) for p in ("docker", "go", "js", "llm", "mcp", "php", "shell", "terraform")]
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "notes.txt").write_text("nothing to scan")
    with pytest.raises(ValueError, match="no profile matches"):
        sast.semgrep_command(empty, "o", "auto")
    assert "p/python" in sast.semgrep_command(empty, "o", "auto", registry=["p/python"])


def test_docker_profile_reaches_dockerfile_variants(tmp_path):
    (tmp_path / "docker").mkdir()
    for name in ("Dockerfile", "Dockerfile.cpu", "Containerfile", "Dockerfile.dockerignore"):
        (tmp_path / "docker" / name).write_text("FROM python:3.12-slim\n")
    cmd = sast.semgrep_command(tmp_path, tmp_path / "o.json", "docker")
    assert "--scan-unknown-extensions" in cmd
    names = [Path(a).name for a in cmd[cmd.index("--scan-unknown-extensions") + 1:]]
    assert names == [tmp_path.name, "Containerfile", "Dockerfile.cpu"]       # the folder, then the variants
    (tmp_path / "main.go").write_text("package main\n")   # several profiles: the variants are not passed by name
    assert "--scan-unknown-extensions" not in sast.semgrep_command(tmp_path, tmp_path / "o.json", "auto")
