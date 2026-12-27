"""The access log of a web proxy: a repository of the Hugging Face Hub used as a mailbox (ATLAS AML.T0120).

The three logs were written by Squid 6.14, not by hand. Behind it, one machine per address: a developer who uses a model
(``.65``), a CI that publishes one (``.66``), a training run that saves its checkpoints (``.67``), a bot that fills a
leaderboard, and two programs that wait for orders in a repository and answer in it, one with ``huggingface_hub`` and one
with ``git``. ``access.log`` is Squid's own format, ``combined.log`` the same requests in the format of web servers,
``tunnels.log`` a proxy that does not open TLS. The Hub was a stand-in on the same machine: it answers as the real one does.
"""
import gzip
import json
from pathlib import Path

import pytest

from aisec import collect, ingest
from aisec.core import taxonomy
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.ingest import hub_proxy
from aisec.orchestrator import Config

LOGS = Path(__file__).parent / "fixtures" / "hub-proxy"
LINES = (LOGS / "access.log").read_text(encoding="utf-8").splitlines()
MAILBOX, OUTSIDE, WRITTEN = "hub-repository-as-mailbox", "hub-write-outside-namespaces", "hub-repositories-written"
PILOTED = {"datasets/stranger/notes", "datasets/stranger/drop"}


def _of(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def _repositories(findings):
    return {f.resource.split(":")[2] for f in _of(findings, MAILBOX)}


def _line(method, path, ip="198.51.100.9", at=1798400000, code=200, user="-"):
    return f"{at}.000     12 {ip} TCP_MISS/{code} 300 {method} https://huggingface.co{path} {user} HIER_DIRECT/203.0.113.7 -"


def _mailbox(repository="other/box", rounds=4, looks=3, **more):
    """A program that looks, then answers, again and again."""
    out = []
    for _ in range(rounds):
        out += [_line("GET", f"/{repository}/resolve/main/todo.txt", **more)] * looks
        out.append(_line("POST", f"/api/models/{repository}/commit/main", **more))
    return out


@pytest.mark.parametrize("name", ["access.log", "combined.log"])
def test_the_two_piloted_programs_are_told_and_the_four_others_are_not(name):
    findings = ingest.load_file(LOGS / name)
    assert _repositories(findings) == PILOTED and {f.severity for f in _of(findings, MAILBOX)} == {Severity.MEDIUM}
    assert {f.rule_id for f in findings} == {MAILBOX, WRITTEN}
    notes = next(f for f in findings if f.resource.endswith("stranger/notes"))
    assert notes.raw["answers"] == 4 and notes.raw["looks"] == 12 and notes.raw["first"].startswith("2026-12-27T")


def test_with_your_namespaces_a_stranger_s_mailbox_is_high_and_each_write_outside_is_told():
    findings = hub_proxy.parse_file(LOGS / "access.log", ["Acme/"])
    assert _repositories(findings) == PILOTED and {f.severity for f in _of(findings, MAILBOX)} == {Severity.HIGH}
    assert {f.resource.split(":")[2] for f in _of(findings, OUTSIDE)} >= {"stranger"} and not _of(findings, WRITTEN)
    assert hub_proxy.parse_lines(_mailbox("acme/queue"), ["acme"]) == []                    # a queue of yours


def test_a_proxy_that_does_not_open_tls_is_not_a_network_where_nothing_happens():
    (said,) = ingest.load_file(LOGS / "tunnels.log")
    assert said.rule_id == "not-tested:hub-requests" and said.severity == Severity.INFO and "without being opened" in said.description


def test_what_makes_a_mailbox():
    assert _repositories(hub_proxy.parse_lines(_mailbox())) == {"other/box"}
    assert _repositories(hub_proxy.parse_lines(_mailbox(rounds=2))) == set()                 # wrote twice
    assert _repositories(hub_proxy.parse_lines(_mailbox(looks=1))) == set()                  # one look for each write: it edits
    assert _repositories(hub_proxy.parse_lines(_mailbox(code=403))) == set()                 # refused
    frozen = [line.replace("/main/todo.txt", f"/{'a' * 40}/todo.txt") for line in _mailbox()]
    assert _repositories(hub_proxy.parse_lines(frozen)) == set()                             # a commit never changes
    reads = [line for line in _mailbox() if " GET " in line]
    assert hub_proxy.parse_lines(reads) == []                                                # reads alone
    elsewhere = [line.replace("https://huggingface.co", "https://models.example.com") for line in _mailbox()]
    assert hub_proxy.parse_lines(elsewhere) == []


def test_the_client_is_the_account_when_the_proxy_knows_it():
    (found,) = _of(hub_proxy.parse_lines(_mailbox(user="svc%5Creports")), MAILBOX)
    assert found.resource == "hub:svc\\reports:other/box"
    two = _mailbox(rounds=2, ip="198.51.100.9") + _mailbox(rounds=2, ip="198.51.100.10")
    assert _repositories(hub_proxy.parse_lines(two)) == set()                                # two machines are not one


def test_the_log_of_a_web_server_is_not_one_of_a_proxy(tmp_path):
    log = tmp_path / "access.log"
    log.write_text('198.51.100.7 - - [27/Dec/2026:18:21:53 +0000] "GET /index.html HTTP/1.1" 200 5 "-" "curl/8.5.0"\n')
    assert not hub_proxy.is_file(log)
    assert all(hub_proxy.is_file(LOGS / name) for name in ("access.log", "combined.log", "tunnels.log"))


def test_lines_cut_or_strange_do_not_stop_the_reading():
    noise = ["", "garbage", "1798400000.000 12 198.51.100.9 TCP_MISS/200 300 GET http://[bad HIER - -",
             _line("GET", "/%ff%fe/resolve"), LINES[0][:40]]
    assert _repositories(hub_proxy.parse_lines([*noise, *_mailbox(), *noise])) == {"other/box"}


def test_a_cycle_reads_the_log_and_what_its_rotation_left(tmp_path):
    third = len(LINES) // 3
    log = tmp_path / "access.log"
    log.write_text("\n".join(LINES[2 * third:]) + "\n")
    (tmp_path / "access.log.1").write_text("\n".join(LINES[third:2 * third]) + "\n")
    with gzip.open(tmp_path / "access.log.2.gz", "wt") as handle:
        handle.write("\n".join(LINES[:third]) + "\n")
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"),
                 collect=[{"kind": "hub-proxy-log", "path": str(log), "namespaces": ["acme"]}])
    (written,) = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path), force=True)
    document = json.loads(Path(written).read_text())
    assert {f["resource"].split(":")[2] for f in document["findings"] if f["rule_id"] == MAILBOX} == PILOTED
    whole = hub_proxy.parse_file(LOGS / "access.log", ["acme"])
    assert sorted(f["resource"] for f in document["findings"]) == sorted(f.resource for f in whole)


def test_the_rules_are_mapped_to_the_technique():
    assert "AML.T0120" in taxonomy.lookup(MAILBOX)[2] and taxonomy.ATLAS["AML.T0120"] == "AI Artifact Repository"
    assert taxonomy.is_ai(MAILBOX) and "LLM02" in taxonomy.lookup(OUTSIDE)[0]
