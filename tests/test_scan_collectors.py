"""scan-nuclei and sast collectors for aisec watch (fake binaries: no network, no download)."""
import json
import stat
import sys
from pathlib import Path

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


def test_scan_nuclei_collector(tmp_path):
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
