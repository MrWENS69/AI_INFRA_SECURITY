"""The ``cloud-logs`` collector (#530): the always-on mode reads a folder a bucket of cloud logs is synced to."""
import gzip
import json
import shutil

import pytest
from conftest import FIXTURES

from aisec import collect, ingest
from aisec.collectors import base
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config


def _run(tmp_path, folder, name="logs", now=1000):
    cfg = Config(out_dir=str(tmp_path / "out"), kb_path=str(tmp_path / "kb.db"),
                 collect=[{"kind": "cloud-logs", "name": name, "path": str(folder), "every_hours": 6}])
    kb = KnowledgeBase(cfg.kb_path)
    return cfg, kb, collect.run_collectors(cfg, kb, now=now)


@pytest.mark.parametrize("fixture, rule", [
    ("cloudtrail", "aws-bedrock-access-probed"),
    ("dns-query-logs", "dns-firewall-blocked"),
    ("vpc-flow-logs", "not-tested:flow-skipped"),
])
def test_each_kind_of_log_folder_is_read_and_handed_to_the_run_as_findings(tmp_path, fixture, rule):
    folder = tmp_path / "bucket"
    folder.mkdir()
    for file in sorted((FIXTURES / fixture).iterdir()):
        if file.name.startswith(("aws-", "llmjacking")):       # the vendor's records: one cloud per folder
            shutil.copy(file, folder / file.name)
    cfg, kb, produced = _run(tmp_path, folder)
    assert len(produced) == 1
    document = json.loads(produced[0].read_text())
    assert document["format"] == "aisec-findings" and document["collector"] == "logs"
    findings = ingest.load_file(produced[0])
    assert rule in {f.rule_id for f in findings}
    assert [f.rule_id for f in findings] == [f.rule_id for f in ingest.load_file(folder)]   # the same as `aisec ingest`
    assert collect.health(cfg, kb)[0]["failing"] is False


def test_the_whole_folder_is_read_again_at_each_run_because_new_is_told_against_the_days_before(tmp_path):
    from test_dns_query_logs import NOW, query, usual
    folder = tmp_path / "dns"
    folder.mkdir()
    for n, record in enumerate(usual()):
        (folder / f"day-{n:02}.log.gz").write_bytes(gzip.compress(json.dumps(record).encode()))
    cfg, kb, first = _run(tmp_path, folder)
    assert [f.rule_id for f in ingest.load_file(first[0])] == []            # a network that asks for no model provider
    # the next sync brings today's file: the workload now asks for a model provider
    (folder / "today.log.gz").write_bytes(gzip.compress(json.dumps(query("api.openai.com", NOW)).encode()))
    assert collect.run_collectors(cfg, kb) == []                             # not due yet (every 6 hours)
    second = collect.run_collectors(cfg, kb, force=True)                     # the next run, six hours later
    rules = {f.rule_id: f for f in ingest.load_file(second[0])}
    assert rules["dns-ai-provider-new"].severity.label == "medium"           # told against the files of the days before
    assert "atlas-aml.t0096" in rules["dns-ai-provider-new"].tags


def test_a_folder_that_is_not_there_or_holds_no_log_is_a_failing_collector_not_an_empty_result(tmp_path):
    cfg, kb, produced = _run(tmp_path, tmp_path / "missing")
    assert produced == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and "not a folder" in state["error"]
    other = tmp_path / "other"
    other.mkdir()
    (other / "notes.json").write_text('{"hello": "world"}')
    cfg, kb, produced = _run(tmp_path, other, name="other")
    assert produced == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and "no log file that aisec reads" in state["error"]
    # a typo in the configuration is refused before anything runs
    with pytest.raises(ValueError):
        base.check({"kind": "cloud-logs", "paht": "x"})
