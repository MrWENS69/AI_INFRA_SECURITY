"""Scheduled collectors run by `aisec watch` (recon, SBOM -> OSV, threat intel)."""
import json
import os
import time
from pathlib import Path

import pytest

from aisec import collect
from aisec.cli import main
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config, Orchestrator

FIX = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def fake_osv(monkeypatch):
    from test_research import FakeOsv

    monkeypatch.setattr("aisec.collectors.images.research.requests.Session", FakeOsv)


def _cfg(tmp_path, collectors):
    return Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "inbox"),
                  intel_dir=str(tmp_path / "intel"), collect=collectors)


def test_schedule_and_outputs(tmp_path, fake_osv):
    cfg = _cfg(tmp_path, [{"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json"), "every_hours": 24}])
    kb = KnowledgeBase(cfg.kb_path)
    now = time.time()
    first = collect.run_collectors(cfg, kb, now=now)
    assert len(first) == 1 and len(json.loads(first[0].read_text())["findings"]) == 11
    assert collect.run_collectors(cfg, kb, now=now + 3600) == []          # not due yet
    assert len(collect.run_collectors(cfg, kb, now=now + 25 * 3600)) == 1  # due again
    assert len(collect.run_collectors(cfg, kb, now=now + 3600, force=True)) == 1


def test_a_failing_collector_does_not_stop_the_others(tmp_path, fake_osv):
    cfg = _cfg(tmp_path, [{"kind": "sbom", "name": "broken", "path": str(tmp_path / "missing.json")},
                          {"kind": "nonsense"},
                          {"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}])
    kb = KnowledgeBase(cfg.kb_path)
    produced = collect.run_collectors(cfg, kb)
    assert [p.name.split("-")[0] for p in produced] == ["deps"]
    assert any(e["action"] == "broken:error" for e in kb.events())
    assert collect.last_run(kb, "broken") is None  # failures do not count as a run: retried next cycle


def test_intel_collector_uses_update_intel(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr("aisec.collectors.images.research.update_intel",
                        lambda d, kb, notifier=None, **feeds: calls.append((d, feeds)) or {"kev": 1, "events": []})
    cfg = _cfg(tmp_path, [{"kind": "intel"}, {"kind": "intel", "name": "full", "nvd": True, "ghsa": True}])
    assert collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path)) == []  # nothing to ingest, cache refreshed
    assert calls == [(cfg.intel_dir, {"exploits": True, "nvd": False, "ghsa": False}),
                     (cfg.intel_dir, {"exploits": True, "nvd": True, "ghsa": True})]


def test_recon_k8s_collector_combines_with_the_aws_inventory(tmp_path, monkeypatch):
    from test_k8s_paths import _aws

    from aisec.paths import build_graph

    k8s = json.loads((FIX / "k8s-inventory.json").read_text())
    monkeypatch.setattr("aisec.collectors.kubernetes.recon.K8sRecon.__init__", lambda self, **kw: None)
    monkeypatch.setattr("aisec.collectors.kubernetes.recon.K8sRecon.collect", lambda self, kyverno=None: k8s)
    cfg = _cfg(tmp_path, [{"kind": "recon-k8s", "name": "eks", "combine_with": "aws"}])
    kb = KnowledgeBase(cfg.kb_path)
    alone = json.loads(collect.run_collectors(cfg, kb)[0].read_text())
    assert alone["cloud"] == "kubernetes"  # no AWS output yet: Kubernetes graph only

    aws_out = tmp_path / "aws.json"
    aws_out.write_text(json.dumps(_aws()))
    kb.log(None, "collector", "aws:done", {"output": str(aws_out)})
    combined = json.loads(collect.run_collectors(cfg, kb, force=True)[0].read_text())
    assert combined["cloud"] == "combined"
    assert ("sa:shop/storefront", "role:storefront-irsa") in {(e.src, e.dst) for e in build_graph(combined).edges}


def test_watch_ingests_collector_output(tmp_path, fake_osv):
    cfg = _cfg(tmp_path, [{"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}])
    results = Orchestrator(cfg).watch(interval=0, max_cycles=2, sleep=lambda s: None)
    assert len(results) == 1                      # second loop: nothing due, empty inbox -> no cycle
    assert results[0].summary["total"] == 11 and "osv" in results[0].summary["sources"]


def test_cli_collect(tmp_path, fake_osv, capsys):
    config = tmp_path / "aisec.yaml"
    config.write_text(json.dumps({"kb_path": str(tmp_path / "kb.db"), "out_dir": str(tmp_path / "out"),
                                  "collect": [{"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}]}))
    assert main(["collect", "-c", str(config)]) == 0
    out = capsys.readouterr().out
    assert "deps (sbom): last ok" in out and "-> " in out
    empty = tmp_path / "empty.yaml"
    empty.write_text("{}")
    assert main(["collect", "-c", str(empty)]) == 2


@pytest.mark.skipif(not os.getenv("AISEC_MOTO_ENDPOINT"), reason="set AISEC_MOTO_ENDPOINT to a running moto server")
def test_recon_collector_against_moto(tmp_path, monkeypatch):
    pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    cfg = _cfg(tmp_path, [{"kind": "recon-aws", "region": "eu-west-1", "endpoint": os.environ["AISEC_MOTO_ENDPOINT"]}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert json.loads(produced[0].read_text())["format"] == "aisec-inventory"


# ---------------------------------------------------------------- a collector that fails is said, not only logged (#343)
class _Sent:
    def __init__(self):
        self.messages = []

    def send(self, messages, attachments=None):
        self.messages += messages
        return []


def _failing(tmp_path):
    """One collector whose input does not exist (it raises at each run), and one that works."""
    return _cfg(tmp_path, [{"kind": "sbom", "name": "broken", "path": str(tmp_path / "missing.json"), "every_hours": 1},
                           {"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json"), "every_hours": 1}])


def test_health_says_which_collector_fails_since_when_and_why(tmp_path, fake_osv):
    cfg = _failing(tmp_path)
    kb = KnowledgeBase(cfg.kb_path)
    assert [(h["name"], h["failing"], h["last_ok"]) for h in collect.health(cfg, kb)] == [("broken", False, None), ("deps", False, None)]
    now = time.time()
    for cycle in range(3):
        collect.run_collectors(cfg, kb, now=now + cycle * 7200)
    broken, deps = collect.health(cfg, kb)
    assert broken["failing"] and broken["failures"] == 3 and broken["last_ok"] is None and broken["kind"] == "sbom"
    assert broken["failing_since"] <= broken["last_failure"] and "missing.json" in broken["error"]
    assert not deps["failing"] and deps["failures"] == 0 and deps["last_ok"] and deps["error"] == ""
    # it runs again: the entry goes away, and the time of that run is kept
    (tmp_path / "missing.json").write_text((FIX / "osv/sbom.cdx.json").read_text())
    collect.run_collectors(cfg, kb, now=now + 4 * 7200)
    broken = collect.health(cfg, kb)[0]
    assert not broken["failing"] and broken["failures"] == 0 and broken["last_ok"] and broken["error"] == ""


def test_a_failure_is_notified_once_when_it_starts_not_at_every_cycle(tmp_path, fake_osv):
    cfg, sent = _failing(tmp_path), _Sent()
    kb = KnowledgeBase(cfg.kb_path)
    now = time.time()
    for cycle in range(3):
        collect.run_collectors(cfg, kb, now=now + cycle * 7200, notifier=sent)
    assert len(sent.messages) == 1
    channel, text = sent.messages[0]
    assert channel == "high" and text.startswith("*Collector broken (sbom) failed*: what it covers is not tested until it runs again.")
    # after a run that worked, a new failure is a new one
    target = tmp_path / "missing.json"
    target.write_text((FIX / "osv/sbom.cdx.json").read_text())
    collect.run_collectors(cfg, kb, now=now + 4 * 7200, notifier=sent)
    target.unlink()
    collect.run_collectors(cfg, kb, now=now + 6 * 7200, notifier=sent)
    collect.run_collectors(cfg, kb, now=now + 8 * 7200, notifier=sent)
    assert len(sent.messages) == 2

    class Down:
        def send(self, *a, **k):
            raise RuntimeError("webhook down")

    # a notification that cannot be sent does not stop the loop, and the other collector still runs
    other = _cfg(tmp_path / "other", [{"kind": "sbom", "name": "broken", "path": str(tmp_path / "nope.json")},
                                      {"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}])
    produced = collect.run_collectors(other, KnowledgeBase(other.kb_path), notifier=Down())
    assert [p.name.split("-")[0] for p in produced] == ["deps"]


def test_aisec_collect_does_not_exit_0_when_a_collector_failed(tmp_path, fake_osv, capsys):
    """Measured before: 'never ran ok, last error: ...' and exit 0."""
    config = tmp_path / "aisec.yaml"
    config.write_text(json.dumps({"kb_path": str(tmp_path / "kb.db"), "out_dir": str(tmp_path / "out"), "collect": [
        {"kind": "sbom", "name": "broken", "path": str(tmp_path / "missing.json")},
        {"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}]}))
    assert main(["collect", "-c", str(config)]) == 2
    printed = capsys.readouterr()
    assert "broken (sbom): never ran ok, FAILING (1 time(s) in a row): " in printed.out and "deps (sbom): last ok" in printed.out
    assert printed.err.strip().endswith("1 collector(s) failed: broken. What they cover is not tested.")
    # a collector that failed is retried at each call, and counted
    assert main(["collect", "-c", str(config)]) == 2
    assert "FAILING (2 time(s) in a row)" in capsys.readouterr().out
    (tmp_path / "missing.json").write_text((FIX / "osv/sbom.cdx.json").read_text())
    assert main(["collect", "-c", str(config)]) == 0
    printed = capsys.readouterr()
    assert "FAILING" not in printed.out and "broken (sbom): last ok" in printed.out and printed.err == ""


def test_the_report_of_a_cycle_lists_the_collectors_that_did_not_run(tmp_path, fake_osv):
    cfg = _failing(tmp_path)
    (result,) = Orchestrator(cfg).watch(interval=0, max_cycles=1, sleep=lambda s: None)
    assert result.summary["collectors_failing"] == ["broken"]
    report = (Path(cfg.out_dir) / "latest-report.md").read_text()
    assert "## Not tested: collectors that did not run" in report
    row = next(line for line in report.splitlines() if line.startswith("| broken |"))
    assert "| sbom |" in row and "| 1 | never |" in row and "missing.json" in row
    # and says nothing when every collector ran
    fine = _cfg(tmp_path / "fine", [{"kind": "sbom", "name": "deps", "path": str(FIX / "osv/sbom.cdx.json")}])
    (result,) = Orchestrator(fine).watch(interval=0, max_cycles=1, sleep=lambda s: None)
    assert result.summary["collectors_failing"] == []
    assert "Not tested" not in (Path(fine.out_dir) / "latest-report.md").read_text()


def test_the_intel_collector_fails_when_a_source_was_not_updated(tmp_path, monkeypatch):
    """#382. The update is done, and the run is not a clean one: the always-on mode reports the collector."""
    result = {"kev": 1, "events": [], "exploits": {"metasploit": 3, "exploitdb": -1}, "ghsa": -1}
    monkeypatch.setattr("aisec.collectors.images.research.update_intel", lambda d, kb, notifier=None, **kw: result)
    cfg = _cfg(tmp_path, [{"kind": "intel"}])
    kb = KnowledgeBase(cfg.kb_path)
    assert collect.run_collectors(cfg, kb) == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and state["error"] == "not updated: public exploits from exploitdb, GitHub advisories"
    result.update(exploits={"metasploit": 3, "exploitdb": 2}, ghsa=12)
    assert collect.run_collectors(cfg, kb, force=True) == []
    assert not collect.health(cfg, kb)[0]["failing"]
