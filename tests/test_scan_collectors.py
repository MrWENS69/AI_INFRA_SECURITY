"""scan-nuclei and sast collectors for aisec watch (fake binaries: no network, no download)."""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from aisec import collect
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config

FIX = Path(__file__).resolve().parent / "fixtures"


def _fake_nuclei(tmp_path) -> tuple[Path, Path]:
    log = tmp_path / "nuclei.log"
    script = tmp_path / "nuclei"
    script.write_text(f"""#!{sys.executable}
import json, os, shutil, sys
args = sys.argv[1:]
open({str(log)!r}, "a").write(json.dumps({{"args": args, "home": os.environ.get("HOME", "")}}) + "\\n")
if "-update-templates" in args:
    sys.exit(0)
shutil.copy({str(FIX / "nuclei.jsonl")!r}, args[args.index("-o") + 1])
""")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, log


def _cfg(tmp_path, collectors):
    return Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                  intel_dir=str(tmp_path / "intel"), collect=collectors)


def test_scan_nuclei_collector(tmp_path, monkeypatch):
    from aisec.collectors.web import nuclei as scan_nuclei

    monkeypatch.setattr(scan_nuclei, "unreachable", lambda url, timeout=10: "")      # the lab site answers
    nuclei, log = _fake_nuclei(tmp_path)
    templates = tmp_path / "templates"
    cfg = _cfg(tmp_path, [{"kind": "scan-nuclei", "name": "lab", "urls": ["https://shop.lab/"], "nuclei": str(nuclei),
                           "templates": str(templates)},
                          {"kind": "scan-nuclei", "name": "prod", "urls": ["https://203.0.113.10/"],
                           "nuclei": str(nuclei), "templates": str(templates)}])  # not in scope
    kb = KnowledgeBase(cfg.kb_path)
    produced = collect.run_collectors(cfg, kb)
    from aisec import ingest

    assert len(produced) == 1 and {f.rule_id for f in ingest.load_file(produced[0])} == {
        "laravel-env", "http-missing-security-headers"}
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert [("-update-templates" in c["args"]) for c in calls] == [True, False]  # update, then scan; prod: nothing
    assert "-omit-raw" in calls[1]["args"] and str(templates) in calls[1]["args"]
    assert calls[1]["home"] != str(Path.home())  # writable temporary HOME (read-only container)
    assert any(e["action"] == "prod:error" and "out of scope" in e["detail"] for e in kb.events())
    collect.run_collectors(cfg, kb, force=True)  # templates updated less than a day ago: not again
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert sum("-update-templates" in c["args"] for c in calls) == 1


def test_sast_collector(tmp_path, monkeypatch):
    seen = {}

    def fake_scan(path, out, profile="php", registry=None, timeout=1800):
        seen.update(path=path, profile=profile, registry=registry)
        Path(out).write_text((FIX / "semgrep-php.json").read_text())
        return json.loads(Path(out).read_text())

    monkeypatch.setattr("aisec.collectors.sast.semgrep.scan", fake_scan)
    cfg = _cfg(tmp_path, [{"kind": "sast", "name": "shop", "path": str(tmp_path), "registry": "p/php"}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    from aisec import ingest

    assert seen == {"path": str(tmp_path), "profile": "php", "registry": ["p/php"]}
    assert len(ingest.load_file(produced[0])) == len(json.loads((FIX / "semgrep-php.json").read_text())["results"]) == 25


# ---------------------------------------------------------------- nuclei on a target that does not answer (#356)
def test_nuclei_is_not_run_on_a_target_that_does_not_answer(tmp_path, monkeypatch, capsys):
    """Measured with nuclei 3.11.1 before the fix, on a port where nothing listens: "0 finding(s)", exit 0, an empty
    output file. The same as a site with nothing to report."""
    import socket

    from aisec.cli import main
    from aisec.collectors.web import nuclei as scan_nuclei
    from aisec.collectors.web.recon import NotReached

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = f"http://127.0.0.1:{s.getsockname()[1]}/"
    nuclei, log = _fake_nuclei(tmp_path)
    assert list(scan_nuclei.not_reached([dead])) == [dead] and "ConnectionError" in scan_nuclei.not_reached([dead])[dead]
    with pytest.raises(NotReached, match="did not answer: ConnectionError"):
        scan_nuclei.scan([dead], tmp_path / "out.jsonl", [], False, nuclei=str(nuclei))
    assert not log.exists() or log.read_text() == ""          # nuclei was not started

    # the command: says which target, scans nothing, exits 2
    monkeypatch.setenv("PATH", f"{nuclei.parent}:{os.environ.get('PATH', '')}")
    assert main(["scan", "nuclei", "--url", dead, "--out", str(tmp_path / "cli.jsonl")]) == 2
    printed = capsys.readouterr()
    assert f"not scanned: {dead} did not answer" in printed.err and "nothing was scanned: no target answered" in printed.err
    assert "0 finding(s)" not in printed.out and not (tmp_path / "cli.jsonl").exists()

    # one target of two does not answer: the other is scanned, and the exit code says not everything was
    monkeypatch.setattr(scan_nuclei, "unreachable", lambda url, timeout=10: "ConnectionError: refused" if url == dead else "")
    assert main(["scan", "nuclei", "--url", dead, "--url", "http://127.0.0.1:8080/", "--out", str(tmp_path / "two.jsonl")]) == 2
    printed = capsys.readouterr()
    assert f"not scanned: {dead}" in printed.err and "finding(s) ->" in printed.out
    scanned = json.loads(log.read_text().splitlines()[-1])["args"]
    assert "http://127.0.0.1:8080/" in scanned and dead not in scanned

    # as a scheduled collector, one target that does not answer fails the run: a partial output would let the
    # findings of that target, from an earlier run, be marked as resolved
    cfg = _cfg(tmp_path, [{"kind": "scan-nuclei", "name": "sites", "urls": ["http://127.0.0.1:8080/", dead],
                           "nuclei": str(nuclei), "templates": str(tmp_path / "templates")}])
    kb = KnowledgeBase(cfg.kb_path)
    assert collect.run_collectors(cfg, kb) == []
    (state,) = collect.health(cfg, kb)
    assert state["failing"] and f"{dead} did not answer" in state["error"]
