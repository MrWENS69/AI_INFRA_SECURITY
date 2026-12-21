"""nuclei: parser (fixture = a real nuclei 3.11.1 -omit-raw run against the lab site) and the scope-guarded runner."""
import json
import os
import shutil
from pathlib import Path

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.collectors.web import nuclei as scan_nuclei

FIX = Path(__file__).resolve().parent / "fixtures" / "nuclei.jsonl"


def test_parse_groups_matchers_per_template_and_url():
    findings = {f.rule_id: f for f in ingest.load_file(FIX)}
    assert set(findings) == {"laravel-env", "http-missing-security-headers"}
    env = findings["laravel-env"]
    assert env.severity.label == "high" and env.location.endswith("/.env") and env.public and "nuclei" in env.tags
    headers = findings["http-missing-security-headers"]
    assert headers.severity.label == "info" and "x-frame-options" in headers.raw["matchers"]
    assert headers.cwes == ["CWE-693"] and len(headers.raw["matchers"]) == 10  # 10 results, one finding


def test_raw_responses_and_extracted_values_are_never_kept():
    result = json.loads(FIX.read_text().splitlines()[0])
    result.update({"response": "HTTP/1.1 200 OK\r\n\r\nDB_PASSWORD=from-a-leaked-env", "curl-command": "curl ...",
                   "extracted-results": ["from-a-leaked-env"]})
    findings = ingest.parse([result])
    assert "from-a-leaked-env" not in json.dumps([f.to_dict(include_raw=True) for f in findings], default=str)


def test_command_is_conservative_and_scope_is_checked_first(tmp_path):
    cmd = scan_nuclei.command("nuclei", ["https://shop.lab/"], tmp_path / "o.jsonl", templates="t/")
    assert "-omit-raw" in cmd and "-disable-update-check" in cmd and "intrusive" in cmd[cmd.index("-exclude-tags") + 1]
    assert cmd[cmd.index("-rate-limit") + 1] == "10" and cmd[-2:] == ["-u", "https://shop.lab/"]
    assert main(["scan", "nuclei", "--url", "https://203.0.113.10/", "--out", str(tmp_path / "o.jsonl")]) == 2
    assert not (tmp_path / "o.jsonl").exists()  # refused before nuclei is even looked for


@pytest.mark.skipif(not (os.getenv("AISEC_RUN_NUCLEI") and shutil.which("nuclei") and os.getenv("AISEC_WEB_TARGET")),
                    reason="set AISEC_RUN_NUCLEI=1, AISEC_WEB_TARGET (host lab) and AISEC_NUCLEI_TEMPLATES, nuclei on PATH")
def test_nuclei_against_the_lab(tmp_path):
    out = scan_nuclei.scan([os.environ["AISEC_WEB_TARGET"]], tmp_path / "n.jsonl", [], False,
                           templates=os.getenv("AISEC_NUCLEI_TEMPLATES"), severity="info,low,medium,high,critical")
    text = out.read_text()
    assert '"response"' not in text and "lab-only-not-a-real-secret" not in text
    assert any(f.rule_id == "laravel-env" for f in ingest.load_file(out))
