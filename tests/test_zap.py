"""OWASP ZAP: the traditional JSON report (recorded from ZAP 2.17.1, passive baseline on lab/web/cms_lab.py) and the
scope-guarded zap-baseline collector."""
import json

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.cli import main
from aisec.collectors.web import zap
from aisec.core.models import Severity
from aisec.core.scope import ScopeError

FIX = FIXTURES / "zap" / "zap-baseline.json"


def test_recorded_report_is_parsed():
    data = ingest.read_json_any(FIX)
    assert ingest.detect_format(data) == "zap"
    by_rule = {f.rule_id: f for f in ingest.parse(data)}
    assert set(by_rule) == {"zap-10038", "zap-10020", "zap-10036", "zap-10021", "zap-10109"}
    csp = by_rule["zap-10038"]
    assert csp.severity is Severity.MEDIUM and csp.cwes == ["CWE-693"] and "<p>" not in csp.description
    assert csp.remediation and csp.references and csp.resource == "site http://127.0.0.1:18090"
    assert by_rule["zap-10109"].severity is Severity.INFO and by_rule["zap-10109"].cwes == []


def test_false_positive_confidence_is_skipped():
    data = json.loads(FIX.read_text())
    data["site"][0]["alerts"][0]["confidence"] = "0"
    assert "zap-10038" not in {f.rule_id for f in ingest.parse(data)}


def test_baseline_command_is_passive_and_pinned(tmp_path):
    cmd = zap.command("http://127.0.0.1:18090/; touch /tmp/x")
    assert "zap-baseline.py" in zap.SCRIPT and " -a" not in zap.SCRIPT  # no active rules
    assert zap.IMAGE.startswith("ghcr.io/zaproxy/zaproxy:") and "@sha256:" in zap.IMAGE
    assert "-v" not in cmd and cmd[cmd.index("--tmpfs") + 1].startswith("/zap/wrk:")  # no host folder to open up
    assert cmd[-3:] == ["sh", "http://127.0.0.1:18090/; touch /tmp/x", "1"]  # the URL is an argument, not shell code


def test_scope_guard_comes_first(tmp_path, monkeypatch):
    monkeypatch.setattr(zap.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    with pytest.raises(ScopeError):
        zap.scan("https://example.com/", tmp_path)
    with pytest.raises(ScopeError):
        zap.scan("https://example.com/", tmp_path, scope=("example.com",))  # not --authorized
    assert main(["scan", "zap", "https://example.com/", "--work-dir", str(tmp_path)]) == 2


def test_lab_scan_with_a_fake_engine(tmp_path, monkeypatch):
    def fake_run(cmd, **kw):
        stdout = "Total of 5 URLs\nWARN-NEW: 5\n" + zap.MARK + "\n" + FIX.read_text()
        return type("P", (), {"returncode": 2, "stdout": stdout, "stderr": ""})()

    monkeypatch.setattr(zap, "engine", lambda: "docker")
    monkeypatch.setattr(zap.subprocess, "run", fake_run)
    monkeypatch.setattr(zap, "unreachable", lambda url: "")          # the lab site answers
    out = tmp_path / "f.json"
    assert main(["scan", "zap", "http://127.0.0.1:18090/", "--work-dir", str(tmp_path / "w"), "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())["findings"]) == 5
    assert json.loads((tmp_path / "w" / "zap-report.json").read_text())["@version"]


def test_no_report_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(zap, "engine", lambda: "docker")
    monkeypatch.setattr(zap, "unreachable", lambda url: "")
    monkeypatch.setattr(zap.subprocess, "run", lambda *a, **k: type("P", (), {
        "returncode": 3, "stdout": "Permission denied: '/zap/wrk/zap.yaml'", "stderr": ""})())
    with pytest.raises(RuntimeError, match="Permission denied"):
        zap.scan("http://127.0.0.1:18090/", tmp_path)


def test_zap_is_not_started_on_a_site_that_does_not_answer(tmp_path, monkeypatch, capsys):
    """#359: as for the web reconnaissance and nuclei (#356). What ZAP itself reports for such a site was not
    measured (no container engine where this was written): it is no longer started there."""
    import socket

    from aisec import collect
    from aisec.collectors.web.recon import NotReached
    from aisec.core.kb import KnowledgeBase
    from aisec.orchestrator import Config

    monkeypatch.setattr(zap, "engine", lambda: (_ for _ in ()).throw(AssertionError("an engine was looked for")))
    monkeypatch.setattr(zap.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = f"http://127.0.0.1:{s.getsockname()[1]}/"
    with pytest.raises(NotReached, match="did not answer: ConnectionError.*ZAP was not started"):
        zap.scan(dead, tmp_path)
    out = tmp_path / "f.json"
    assert main(["scan", "zap", dead, "--work-dir", str(tmp_path / "w"), "--out", str(out)]) == 2
    assert f"{dead} did not answer" in capsys.readouterr().err and not out.exists()
    # as a scheduled collector: a failed run, not a clean one
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[{"kind": "zap-baseline", "name": "site", "urls": [dead]}])
    kb = KnowledgeBase(cfg.kb_path)
    assert collect.run_collectors(cfg, kb) == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and "ZAP was not started" in state["error"]
