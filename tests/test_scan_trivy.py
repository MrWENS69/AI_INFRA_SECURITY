"""aisec scan image / scan iac: Trivy on container images and infrastructure as code (fixture recorded from Trivy
0.77.0 on deploy/helm/aisec)."""
import json
import os
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.cli import main
from aisec.collectors.images import trivy

ROOT = Path(__file__).resolve().parents[1]


def test_commands_are_read_only_and_safe():
    assert trivy.image_command("trivy", "nginx:1.27", "o.json")[-2:] == ["--", "nginx:1.27"]
    assert "vuln,secret,misconfig" in trivy.image_command("trivy", "ghcr.io/org/app@sha256:" + "a" * 64, "o.json")
    for bad in ("--exec=evil", "nginx; rm -rf /", ""):
        with pytest.raises(ValueError):
            trivy.image_command("trivy", bad, "o.json")
    assert trivy.config_command("trivy", "deploy", "o.json")[:2] == ["trivy", "config"]


def test_the_pinned_version_matches_the_ci():
    ci = (ROOT / ".github/workflows/security-pipeline.yml").read_text()
    assert f'TRIVY_VERSION: "{trivy.TRIVY_VERSION}"' in ci and trivy.TRIVY_VERSION not in trivy.BAD_VERSIONS


def test_recorded_iac_report_is_ingested():
    data = ingest.read_json_any(FIXTURES / "trivy-iac" / "helm-chart.json")
    assert ingest.detect_format(data) == "trivy"
    rules = {f.rule_id for f in ingest.parse(data)}
    assert {"KSV-0011", "KSV-0125"} <= rules


def test_cli_with_a_fake_trivy(tmp_path, monkeypatch):
    report = (FIXTURES / "trivy-iac" / "helm-chart.json").read_text()

    def fake_run(cmd, **kw):
        Path(cmd[cmd.index("--output") + 1]).write_text(report)
        return type("P", (), {"returncode": 0, "stderr": ""})()

    monkeypatch.setattr(trivy, "binary", lambda: "trivy")
    monkeypatch.setattr(trivy.subprocess, "run", fake_run)
    out = tmp_path / "iac.json"
    assert main(["scan", "iac", str(ROOT / "deploy/helm/aisec"), "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())["findings"]) == 2
    assert main(["scan", "iac", str(tmp_path / "missing"), "--out", str(out)]) == 2


def test_missing_or_compromised_trivy(monkeypatch):
    monkeypatch.setattr(trivy.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="not on the PATH"):
        trivy.binary()
    monkeypatch.setattr(trivy.shutil, "which", lambda name: "/usr/bin/trivy")
    monkeypatch.setattr(trivy.subprocess, "run", lambda *a, **k: type("P", (), {"stdout": "Version: 0.69.5\n"})())
    with pytest.raises(RuntimeError, match="compromised"):
        trivy.binary()


@pytest.mark.skipif(not shutil.which("trivy") or not os.getenv("AISEC_TRIVY_LIVE"),
                    reason="needs trivy on the PATH and AISEC_TRIVY_LIVE=1")
def test_real_trivy_on_the_chart(tmp_path):
    report = trivy.scan_iac(ROOT / "deploy/helm/aisec", tmp_path / "r.json")
    assert ingest.detect_format(report) == "trivy"
