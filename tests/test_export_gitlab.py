"""GitLab SAST report export and the GitLab CI template."""
import json
import shlex
import subprocess
from pathlib import Path

import jsonschema
import yaml
from conftest import FIXTURES

from aisec.cli import build_parser, main
from aisec.exports import gitlab

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((FIXTURES / "gitlab" / "sast-report-format-15.2.5.json").read_text())


def _findings(tmp_path):
    (tmp_path / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: issues\n")
    (tmp_path / "agent.py").write_text("x = 1\n")
    return [
        {"source": "workflow-scan", "rule_id": "ci-agent-untrusted-trigger", "title": "Agent on issues",
         "severity": "critical", "resource": "workflow:.github/workflows/ci.yml", "location": ".github/workflows/ci.yml",
         "description": "anyone can steer it", "remediation": "run only for members", "fingerprint": "abc123",
         "tags": ["owasp-llm01", "owasp-asi01", "atlas-aml.t0051.001"], "references": ["https://example.com/x", "nope"]},
        {"source": "agent-scan", "rule_id": "agent-fw-shell-tool", "title": "Shell tool", "severity": "high",
         "resource": "agent.py", "location": "agent.py:1", "fingerprint": "def456", "cwes": ["CWE-250: x"],
         "cves": ["CVE-2026-0001"]},
        {"source": "prowler", "rule_id": "s3_public", "title": "bucket", "severity": "high",
         "resource": "arn:aws:s3:::b", "fingerprint": "zzz"},  # not a repository file: left out
    ]


def test_report_validates_against_the_gitlab_schema(tmp_path):
    report = gitlab.to_gitlab_sast(_findings(tmp_path), tmp_path)
    jsonschema.validate(report, SCHEMA)
    assert report["version"] == gitlab.SCHEMA_VERSION == SCHEMA["self"]["version"]
    assert [v["location"] for v in report["vulnerabilities"]] == [
        {"file": ".github/workflows/ci.yml", "start_line": 1}, {"file": "agent.py", "start_line": 1}]
    first, second = report["vulnerabilities"]
    assert first["severity"] == "Critical" and first["solution"] == "run only for members"
    assert first["identifiers"][0] == {"type": "aisec_rule", "name": "aisec ci-agent-untrusted-trigger",
                                       "value": "ci-agent-untrusted-trigger"}
    assert {"type": "owasp", "name": "OWASP ASI01", "value": "ASI01"} in first["identifiers"]
    assert any(i["type"] == "mitre_atlas" and i["value"] == "AML.T0051.001" for i in first["identifiers"])
    assert first["links"] == [{"url": "https://example.com/x"}]
    assert {i["type"] for i in second["identifiers"]} == {"aisec_rule", "cve", "cwe"}
    assert next(i for i in second["identifiers"] if i["type"] == "cwe")["value"] == "250"


def test_ids_are_stable_across_runs(tmp_path):
    a = gitlab.to_gitlab_sast(_findings(tmp_path), tmp_path)
    b = gitlab.to_gitlab_sast(_findings(tmp_path), tmp_path)
    assert [v["id"] for v in a["vulnerabilities"]] == [v["id"] for v in b["vulnerabilities"]]
    assert len({v["id"] for v in a["vulnerabilities"]}) == 2


def test_cli(tmp_path, capsys):
    findings = tmp_path / "findings-run1.json"
    findings.write_text(json.dumps({"findings": _findings(tmp_path)}))
    out = tmp_path / "gl-sast-report.json"
    assert main(["export", "gitlab-sast", "--out-dir", str(tmp_path), "--root", str(tmp_path), "--out", str(out),
                 "--min-severity", "critical"]) == 0
    report = json.loads(out.read_text())
    jsonschema.validate(report, SCHEMA)
    assert len(report["vulnerabilities"]) == 1 and "1 vulnerability" in capsys.readouterr().out
    assert main(["export", "gitlab-sast", "--out-dir", str(tmp_path / "empty")]) == 2


def test_gitlab_ci_template():
    tpl = yaml.safe_load((ROOT / "ci" / "gitlab" / "aisec.gitlab-ci.yml").read_text())
    job = tpl["aisec-ai-security"]
    assert job["artifacts"]["reports"]["sast"] == "gl-sast-report.json" and job["artifacts"]["when"] == "always"
    assert job["image"]["entrypoint"] == [""] and tpl["variables"]["AISEC_FAIL_ON"] == "high"
    assert {r["if"] for r in job["rules"]} == {'$CI_PIPELINE_SOURCE == "merge_request_event"',
                                               "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}
    # GitLab-only keys stay inside what the job schema allows
    assert set(job) <= {"stage", "image", "variables", "script", "artifacts", "rules"}
    script = "\n".join(job["script"])
    subprocess.run(["sh", "-n", "-c", script], check=True)
    assert "--root . " in script      # AISEC_PATH as the root gave `.mcp.json` for services/bot/.mcp.json
    parser = build_parser()
    for line in script.splitlines():  # the aisec commands of the template exist and parse
        line = line.strip()
        if line.startswith("aisec ") and '"$@"' not in line:
            words = shlex.split(line.split(" > ")[0].split(" || ")[0].replace("$AISEC_PATH", "."))
            parser.parse_args(words[1:])
    parser.parse_args(["audit", "ai", ".", "--out", "aisec-out", "--exclude", "tests/*", "--fail-on", "high"])
