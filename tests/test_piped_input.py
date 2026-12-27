"""A report given through a pipe or the standard input (#687): `trivy ... | aisec run -i -`, `aisec run -i <(trivy ...)`.
It was refused as "unrecognized scanner output format", because recognizing a format reads the file several times and a
pipe can be read once. Redirected (`< report.json`) it was read, but two reports of two tools were then one input: the
second marked the findings of the first as resolved."""
from __future__ import annotations

import gzip
import io
import json
import os
import sys
import threading
from types import SimpleNamespace

import pytest
from conftest import ROOT

from aisec import ingest
from aisec.cli import main

SEMGREP, TRIVY = (ROOT / "tests" / "fixtures" / name for name in ("semgrep.json", "trivy.json"))


@pytest.fixture
def piped(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    def run(raw: bytes, *command: str) -> int:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw)))
        return main([*command])

    return run



def test_a_report_is_read_from_the_standard_input_as_from_its_file(piped, capsys):
    def ids(findings):
        return sorted(f.fingerprint for f in findings)

    for raw in (TRIVY.read_bytes(), gzip.compress(TRIVY.read_bytes())):
        assert piped(raw, "ingest", "-", "--json") == 0
        said = json.loads(capsys.readouterr().out)["findings"]
        assert len(said) == len(ingest.load_file(TRIVY)) > 0
    with ingest.at_hand(TRIVY) as same:
        assert same == TRIVY and ids(ingest.load_file(same)) == ids(ingest.load_file(TRIVY))


def test_the_report_of_another_tool_resolves_nothing_and_the_next_one_of_the_same_tool_does(piped, capsys):
    run = ("run", "-i", "-", "--kb", "kb.db", "--out", "out")
    assert piped(SEMGREP.read_bytes(), *run) == 0
    assert "new 3 resolved 0" in capsys.readouterr().out
    assert piped(TRIVY.read_bytes(), *run) == 0
    assert "new 4 resolved 0" in capsys.readouterr().out
    fixed = json.loads(SEMGREP.read_text(encoding="utf-8"))
    fixed["results"] = fixed["results"][:1]
    assert piped(json.dumps(fixed).encode(), *run) == 0
    assert "new 0 resolved 2" in capsys.readouterr().out


def test_an_inventory_and_a_file_are_read_in_the_same_run(piped, capsys):
    inventory = (ROOT / "tests" / "fixtures" / "aws-inventory.json").read_bytes()
    assert piped(inventory, "run", "-i", "-", str(TRIVY), "--kb", "kb.db", "--out", "out") == 0
    assert "run 1: 6 findings" in capsys.readouterr().out


def test_what_is_no_report_is_said(piped, capsys):
    assert piped(b"hello", "run", "-i", "-", "--kb", "kb.db", "--out", "out") == 2
    assert "neither JSON nor a log" in capsys.readouterr().err


@pytest.mark.posix("a named pipe")
def test_a_named_pipe_is_read_once(tmp_path):
    os.mkfifo(tmp_path / "report")
    threading.Thread(target=lambda: (tmp_path / "report").write_bytes(TRIVY.read_bytes()), daemon=True).start()
    assert len(ingest.load_file(tmp_path / "report")) == len(ingest.load_file(TRIVY))
    assert ingest.unnamed("/dev/stdin") and ingest.unnamed("/dev/fd/63") and ingest.unnamed("-")
    assert not ingest.unnamed(TRIVY) and not ingest.unnamed(tmp_path / "absent.json")
