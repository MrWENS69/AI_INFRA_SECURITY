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
