"""Falco runtime alerts. `events.jsonl`: real Falco 0.45.2 output, produced by replaying Falco's own positive trace
captures (download.falco.org/fixtures/trace-files) with the stable, incubating and sandbox rules. `k8s-events.jsonl`
and `falcosidekick-payload.json`: three of those alerts with the Kubernetes fields Falco adds in a cluster (pod
ci/builder of tests/fixtures/k8s-inventory.json) and a password put in one command line."""
import dataclasses
import json
import os
from pathlib import Path

from aisec import collect, ingest
from aisec import paths as attack_path
from aisec.core.kb import KnowledgeBase
from aisec.core.triage import TriageAgent
from aisec.orchestrator import Config
from aisec.remediations.proposals import RemediationAgent

FIX = Path(__file__).resolve().parent / "fixtures"


def _blob(findings) -> str:
    return json.dumps([dataclasses.asdict(f) for f in findings], default=str)


def test_real_falco_alerts():
    findings = ingest.load_file(FIX / "falco" / "events.jsonl")
    assert len(findings) == 29  # 38 alerts, grouped per rule and workload
    by = {(f.rule_id, f.resource): f for f in findings}
    shadow = by[("falco:Read sensitive file untrusted", "container happy_vaughan")]
    assert shadow.severity.label == "medium" and shadow.raw["count"] == 3
    assert "fd.name=/etc/shadow" in shadow.description and "T1555" in shadow.tags
    assert by[("falco:Write below binary dir", "host vm")].severity.label == "high"
    assert by[("falco:Launch Privileged Container", "container laughing_pike")].location == "busybox:latest"
    assert by[("falco:System user interactive", "host vm")].severity.label == "info"
    blob = _blob(findings)
    assert "event_generator -i 1 --once" not in blob and "Sensitive file opened" not in blob  # no command line


def test_kubernetes_alerts_drop_command_lines():
    findings = ingest.load_file(FIX / "falco" / "k8s-events.jsonl")
    assert {f.resource for f in findings} == {"k8s pod ci/builder"}
    assert {f.location for f in findings} == {"jenkins/jenkins:2.479"}
    assert "lab-only-password" not in _blob(findings)
    sidekick = ingest.load_file(FIX / "falco" / "falcosidekick-payload.json")
    assert [f.rule_id for f in sidekick] == ["falco:Run shell untrusted"]


def test_alerts_on_an_attack_path_are_raised():
    inv = json.loads((FIX / "k8s-inventory.json").read_text())
    paths = attack_path.inventory_findings(inv)
    alerts = ingest.load_file(FIX / "falco" / "k8s-events.jsonl")
    elsewhere = [dataclasses.replace(a, resource="k8s pod shop/reports", location="python:3.13-slim", raw=dict(a.raw),
                                     tags=list(a.tags)) for a in alerts]
    findings = [*paths, *alerts, *elsewhere]
    assert attack_path.annotate(findings) >= len(alerts)
    triage = TriageAgent()
    on_path = triage.assess(next(a for a in alerts if a.rule_id == "falco:Read sensitive file untrusted"))
    off_path = triage.assess(next(a for a in elsewhere if a.rule_id == "falco:Read sensitive file untrusted"))
    assert any("active right now" in r and "cluster admin" in r for r in on_path.reasons)
    assert any("observed at runtime" in r for r in off_path.reasons)
    assert on_path.score - off_path.score == 25


def test_runtime_alerts_get_an_incident_proposal():
    agent = RemediationAgent()
    for f in ingest.load_file(FIX / "falco" / "events.jsonl"):
        assert next(e for e in agent.catalog if e.matches(f)).id == "falco-runtime", f.rule_id  # not "harden the pod"


def test_falco_log_collector_reads_new_lines_only(tmp_path):
    log = tmp_path / "falco.json"
    lines = (FIX / "falco" / "events.jsonl").read_text().splitlines()
    log.write_text("\n".join(lines[:2]) + "\n" + lines[2][:40])          # the third line is still being written
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[{"kind": "falco-log", "name": "falco", "path": str(log)}])
    kb = KnowledgeBase(cfg.kb_path)

    def run(now):
        produced = collect.run_collectors(cfg, kb, now=now, force=True)
        return sum(f.raw["count"] for p in produced for f in ingest.load_file(p))

    assert run(1000) == 2
    with log.open("a") as fh:
        fh.write(lines[2][40:] + "\n" + lines[3] + "\n")
    assert run(2000) == 2                                            # the completed line and the new one
    assert run(3000) == 0                                            # nothing new: nothing produced
    os.replace(log, tmp_path / "falco.json.1")                        # rotation: a new file starts from 0
    log.write_text(lines[4] + "\n")
    assert run(4000) == 1
    (tmp_path / "out" / "collect" / "falco.offset.json").write_text("")   # what a full disk left of the state
    assert run(5000) == 1                                             # read again, not a collector that fails for good
