"""The audit log of Linux on the folder of the models (ATLAS AML.T0007, AML.T0044). ``audit.log`` was written by auditd
3.1.2 from the kernel's own records, not by hand, with the one rule the guide gives:

- ``llm`` runs the llama.cpp server in a container, which loads a real model;
- root writes the nightly archive of the folder (tar, from the login session of cron) and computes a checksum;
- ``webapp``, the account of a website, looks for ``*.gguf`` on the whole machine, is refused one folder, copies a model,
  packs the folder and sends a file;
- ``dev``, a person logged in, opens the weights with Python;
- somebody with a shell in the container reads the weights with cat.

Only the events of that rule were kept: nothing in them was changed.
"""
import json
import shutil
from pathlib import Path

import pytest

from aisec import collect, ingest
from aisec.core import taxonomy
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.ingest import linux_audit
from aisec.orchestrator import Config

LOG = Path(__file__).parent / "fixtures" / "linux-audit" / "audit.log"
LINES = LOG.read_text(encoding="utf-8").split("\n")
OTHER, COPIED, SEARCHED = "model-weights-read-by-other-account", "model-weights-copied", "model-folders-searched"
EVERYTHING = [(SEARCHED, Severity.MEDIUM, "model-files:webapp"), (COPIED, Severity.MEDIUM, "model-files:llm:cat"),
              (COPIED, Severity.MEDIUM, "model-files:root:tar"), (OTHER, Severity.HIGH, "model-files:webapp"),
              (OTHER, Severity.MEDIUM, "model-files:dev:python3")]


def _told(findings):
    return sorted((f.rule_id, f.severity, f.resource) for f in findings)


def _events(*wanted):
    """The lines of the events whose call was made by one of these programs."""
    ids = {line.split("msg=")[1].split(")")[0] for line in LINES if line.startswith("type=SYSCALL")
           and any(f'comm="{name}"' in line for name in wanted)}
    return [line for line in LINES if line and line.split("msg=")[1].split(")")[0] in ids]


def test_the_five_of_the_scene_are_told_and_nobody_else():
    findings = ingest.load_file(LOG)
    assert _told(findings) == sorted(EVERYTHING)
    stolen = next(f for f in findings if f.rule_id == OTHER and f.severity == Severity.HIGH)
    assert stolen.raw["programs"] == ["cp", "curl", "tar"] and "/srv/models/chat/v 2/modèle.gguf" in stolen.raw["names"]
    assert "No login started it" in stolen.description
    person = next(f for f in findings if f.resource == "model-files:dev:python3")
    assert person.raw["logins"] == ["dev"] and "Started from the login of dev" in person.description
    search = next(f for f in findings if f.rule_id == SEARCHED)
    assert "with find. It was refused private" in search.description


def test_the_server_that_loads_the_model_and_a_checksum_by_root_are_not_told():
    assert linux_audit.parse_lines(_events("llama-server", "sha256sum")) == []


@pytest.mark.parametrize("name", ["VLLM::EngineCor", "sglang::schedule", "text-generation", "ollama", "tensorflow_mode"])
def test_other_servers_are_known_by_the_name_the_kernel_keeps(name):
    """An account that does not own the files, as in most installs: root put them there."""
    lines = [line.replace('comm="llama-server" exe="/app/llama-server"', f'comm="{name}" exe="/usr/bin/python3.12"')
             .replace("ouid=901", "ouid=0") for line in _events("llama-server")]
    assert any(name in line for line in lines) and linux_audit.parse_lines(lines) == []
    unknown = linux_audit.parse_lines([line.replace(name, "my-server") for line in lines])
    assert (OTHER, Severity.MEDIUM, "model-files:llm:my-server") in _told(unknown)


def test_accepting_a_server_aisec_does_not_know_does_not_hide_a_copy_by_the_same_account():
    known = linux_audit.parse_lines([line.replace('comm="cp"', 'comm="myserver"').replace("bin/cp", "bin/myserver")
                                     for line in _events("cp")])
    later = linux_audit.parse_lines(_events("cp"))
    assert len(known) == len(later) == 1 and known[0].fingerprint != later[0].fingerprint


def test_a_finding_keeps_its_identity_when_other_files_are_read():
    def fingerprints(lines):
        return {f.rule_id + f.resource: f.fingerprint for f in linux_audit.parse_lines(lines)}
    everything, copy = fingerprints(LINES), fingerprints(_events("cp"))
    assert copy.items() <= everything.items() and len(copy) == 1


def test_a_log_without_the_names_of_the_accounts_gives_their_numbers():
    raw = [line.split("\x1d")[0] for line in LINES]                       # log_format = RAW
    resources = {f.resource for f in linux_audit.parse_lines(raw)}
    assert resources == {"model-files:uid 902", "model-files:uid 1001:python3", "model-files:uid 0:tar", "model-files:uid 901:cat"}


def test_several_machines_in_one_log_are_kept_apart():
    """``name_format`` of auditd puts the name of the machine before each record."""
    lines = [f"node={host} {line}" for host in ("gpu1", "gpu2") for line in _events("cp")]
    assert {f.resource for f in linux_audit.parse_lines(lines)} == {"model-files:gpu1:webapp", "model-files:gpu2:webapp"}
    # a server on one machine says nothing of the same number on another
    lines = [f"node=gpu1 {line}" for line in _events("llama-server")]
    server, copy = 'comm="llama-server" exe="/app/llama-server"', 'comm="cp" exe="/usr/bin/cp"'
    lines += ["node=gpu2 " + line.replace(server, copy).replace("ouid=901", "ouid=0") for line in _events("llama-server")]
    findings = linux_audit.parse_lines(lines)
    assert findings and all(":gpu2:" in f.resource for f in findings)


def test_the_records_of_two_events_may_be_mixed():
    a, b = _events("cp"), _events("sha256sum")
    mixed = [line for pair in zip(a, b) for line in pair] + a[len(b):] + b[len(a):]
    assert _told(linux_audit.parse_lines(mixed)) == [(OTHER, Severity.HIGH, "model-files:webapp")]


def test_folders_another_rule_watches_are_not_the_folders_of_the_models():
    """Hardening guides record every refused opening of the machine, under a key of their own."""
    lines = [line.replace('key="ai-models"', 'key="access"') for line in _events("find")]
    assert [f.rule_id for f in linux_audit.parse_lines(lines)] == ["not-tested:model-files"]
    # but weights are weights, whatever rule saw them
    lines = [line.replace('key="ai-models"', 'key="access"') for line in LINES]
    assert SEARCHED not in {f.rule_id for f in linux_audit.parse_lines(lines)} and len(linux_audit.parse_lines(lines)) == 4


def test_a_log_that_holds_nothing_of_the_models_is_not_a_pass():
    findings = linux_audit.parse_lines(["type=DAEMON_START msg=audit(1798394000.123:1): op=start ver=3.1.2"])
    assert [(f.rule_id, f.severity) for f in findings] == [("not-tested:model-files", Severity.INFO)]
    assert "auditctl -a always,exit -F arch=b64 -F dir=" in findings[0].remediation


@pytest.mark.parametrize("name,weights", [
    ("/srv/m/model-00001-of-00002.safetensors", True), ("/srv/m/pytorch_model.bin", True), ("/srv/m/model.onnx", True),
    ("/usr/share/ollama/.ollama/models/blobs/sha256-" + "a" * 64, True), ("/srv/m/config.json", False),
    ("/srv/m/tokenizer.json", False), ("/srv/m/firmware.bin", False), ("/var/lib/x/blobs/sha256-" + "a" * 64, False)])
def test_what_counts_as_weights(name, weights):
    assert bool(linux_audit._WEIGHTS.search(name)) is weights


def test_only_a_log_of_auditd_is_taken_for_one(tmp_path):
    other = tmp_path / "x.log"
    other.write_text('{"type": "SYSCALL"}\nDec 27 10:00:00 host sshd[1]: msg=audit\n')
    assert linux_audit.is_file(LOG) and not linux_audit.is_file(other) and not linux_audit.is_file(tmp_path)


def test_the_collector_reads_the_log_and_what_its_rotation_left(tmp_path):
    find = _events("find")
    (tmp_path / "audit.log.1").write_text("\n".join(find) + "\n", encoding="utf-8")
    (tmp_path / "audit.log").write_text("\n".join(line for line in LINES if line and line not in find) + "\n", encoding="utf-8")
    (tmp_path / "audit.log.swp").write_text("not a part of the log")
    cfg = Config(collect=[{"kind": "linux-audit-log", "name": "models", "path": str(tmp_path / "audit.log")}],
                 out_dir=tmp_path / "out", kb_path=tmp_path / "kb.json")
    written = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert len(written) == 1 and "msg=audit" not in written[0].read_text()     # the findings, not the log
    assert _told(ingest.load_file(written[0])) == sorted(EVERYTHING)
    assert len(json.loads(written[0].read_text())["findings"]) == 5


def test_a_log_that_cannot_be_read_is_an_error_and_not_an_empty_answer(tmp_path):
    cfg = Config(collect=[{"kind": "linux-audit-log", "name": "models", "path": str(tmp_path / "none.log")}],
                 out_dir=tmp_path / "out", kb_path=tmp_path / "kb.json")
    assert collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path)) == []
    shutil.copy(LOG, tmp_path / "none.log")
    assert len(collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path), force=True)) == 1


def test_the_rules_carry_their_atlas_techniques():
    assert taxonomy.lookup(SEARCHED)[2] == ("AML.T0007",)
    assert taxonomy.lookup(OTHER)[2] == taxonomy.lookup(COPIED)[2] == ("AML.T0035", "AML.T0044")
    assert all(taxonomy.is_ai(rule) for rule in (SEARCHED, OTHER, COPIED))
