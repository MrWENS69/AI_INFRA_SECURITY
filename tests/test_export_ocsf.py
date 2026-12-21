"""OCSF 1.10.0 Detection Finding export, validated against the official schemas (vendored, with and without the
cloud profile, from schema.ocsf.io)."""
import json

import jsonschema
from conftest import FIXTURES

from aisec import ingest
from aisec.cli import main
from aisec.exports import ocsf as export_ocsf
from aisec.exports import sarif as export_sarif
from aisec.orchestrator import Config, Orchestrator

SCHEMAS = {profile: json.loads((FIXTURES / "ocsf" / f"detection_finding-1.10.0{suffix}.schema.json").read_text())
           for profile, suffix in (("base", ""), ("cloud", "-cloud"))}


def _valid(event):
    schema = SCHEMAS["cloud" if "cloud" in event["metadata"].get("profiles", []) else "base"]
    errors = [f"{e.json_path}: {e.message}" for e in
              jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker()).iter_errors(event)]
    assert errors == []


def _cycle(tmp_path):
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"))
    Orchestrator(cfg).run_cycle([FIXTURES / "prowler-ocsf.json", FIXTURES / "trivy.json", FIXTURES / "aws-inventory.json",
                                 FIXTURES / "semgrep.json"])
    return export_sarif.latest_findings(tmp_path / "out")


def test_events_are_valid_ocsf_and_keep_the_facts(tmp_path):
    source = _cycle(tmp_path)
    findings = json.loads(source.read_text())["findings"]
    events = export_ocsf.export(source, tmp_path / "a.json")
    assert len(events) == len(findings) and json.loads((tmp_path / "a.json").read_text()) == events
    for e in events:
        _valid(e)
    by_uid = {e["finding_info"]["uid"]: e for e in events}
    assert set(by_uid) == {f["fingerprint"] for f in findings}  # the fingerprint is the stable id
    bucket = next(e for e in events if e["resources"][0]["uid"] == "arn:aws:s3:::customer-exports")
    assert bucket["severity_id"] == 5 and bucket["cloud"]["provider"] == "AWS"
    assert bucket["cloud"]["cloud_partition"] == "aws" and bucket["metadata"]["profiles"] == ["cloud"]
    sg = next(e for e in events if "security-group" in e["resources"][0]["uid"])
    assert sg["cloud"]["account"] == {"uid": "123456789012"} and sg["cloud"]["region"] == "eu-west-1"
    assert "CVE-2021-44228" in [v["cve"]["uid"] for e in events for v in e.get("vulnerabilities", [])]
    secret = next(e for e in events if e["resources"][0]["uid"] == "config/.env")
    assert "cloud" not in secret and secret["resources"][0]["type"] == "file" and secret["is_alert"] is True
    assert secret["risk_level"] == "Critical" and secret["finding_info"]["analytic"]["type"] == "Rule"


def test_ndjson_and_severity_floor(tmp_path):
    source = _cycle(tmp_path)
    events = export_ocsf.export(source, tmp_path / "b.ndjson", min_severity="high", ndjson=True)
    lines = (tmp_path / "b.ndjson").read_text().splitlines()
    assert len(lines) == len(events) and all(json.loads(line)["severity_id"] >= 4 for line in lines)


def test_round_trip_through_the_ocsf_reader(tmp_path):
    source = _cycle(tmp_path)
    original = {f["fingerprint"]: f for f in json.loads(source.read_text())["findings"]}
    export_ocsf.export(source, tmp_path / "c.json")
    back = ingest.load_file(tmp_path / "c.json")
    assert {f.source for f in back} == {"ocsf:aisec"}  # not mistaken for Prowler
    pairs = [(next(o for o in original.values() if o["title"] == f.title and o["resource"] == f.resource), f)
             for f in back]
    assert all((o["rule_id"], o["severity"], o["category"], o["cves"]) == (f.rule_id, f.severity.label, f.category,
                                                                         f.cves) for o, f in pairs)
    prowler = ingest.load_file(FIXTURES / "prowler-ocsf.json")
    assert {f.source for f in prowler} == {"prowler"}  # real Prowler output is still Prowler


def test_cli(tmp_path, capsys):
    source = _cycle(tmp_path)
    out = tmp_path / "o.json"
    assert main(["export", "ocsf", "--findings", str(source), "--out", str(out)]) == 0
    assert "Detection Finding(s)" in capsys.readouterr().out and json.loads(out.read_text())
    assert main(["export", "ocsf", "--out-dir", str(tmp_path / "empty")]) == 2
