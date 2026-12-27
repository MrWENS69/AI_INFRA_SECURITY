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
    assert sg["cloud"]["account"]["uid"] == "123456789012" and sg["cloud"]["region"] == "eu-west-1"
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


def _event(**finding):
    event = export_ocsf.to_event({"severity": "high", "title": "t", "rule_id": "r", "fingerprint": "f", **finding}, 1)
    _valid(event)
    return event


def test_the_index_template_reads_the_time_as_a_date(tmp_path, capsys):
    """Tried on OpenSearch 2.19.0 and Elasticsearch 9.2.3: with it a search on the last day finds every event, and
    without it is an error. With the lists as nested objects, a plain search on resources.type finds nothing."""
    (tmp_path / "findings-run1.json").write_text(json.dumps({"findings": []}))
    out, template = tmp_path / "e.ndjson", tmp_path / "siem" / "template.json"
    assert main(["export", "ocsf", "--out-dir", str(tmp_path), "--ndjson", "--out", str(out),
                 "--index-template", str(template)]) == 0
    assert str(template) in capsys.readouterr().out
    written = json.loads(template.read_text())
    fields = written["template"]["mappings"]["properties"]
    assert fields["time"] == {"type": "date", "format": "epoch_millis"}
    assert fields["@timestamp"] == {"type": "alias", "path": "time"}
    assert "nested" not in template.read_text() and written["index_patterns"] == ["aisec-findings*"]
    assert main(["export", "ocsf", "--out-dir", str(tmp_path), "--out", str(out)]) == 0
    assert "index template for" not in capsys.readouterr().out


def test_the_account_is_the_one_the_scanner_names_when_the_arn_has_none(tmp_path):
    """The ARN of a bucket carries no account: a query by account would drop the finding (field test on #1)."""
    records = json.loads((FIXTURES / "prowler-ocsf.json").read_text())
    for r in records:
        r["cloud"]["account"] = {"uid": "123456789012"}         # as Prowler writes it on every record
    (tmp_path / "p.json").write_text(json.dumps(records))
    events = [export_ocsf.to_event(f.to_dict(), 1) for f in ingest.load_file(tmp_path / "p.json")]
    bucket = next(e for e in events if e["resources"][0]["uid"] == "arn:aws:s3:::customer-exports")
    assert bucket["cloud"]["account"] == {"uid": "123456789012", "type_id": 10, "type": "AWS Account"}
    assert all(e["cloud"]["account"]["uid"] == "123456789012" and e["cloud"]["region"] for e in events)
    role = next(e for e in events if ":role/" in e["resources"][0]["uid"])
    assert role["cloud"]["region"] == "global"                  # what the scanner says of a service without a region


def test_the_account_of_every_cloud_reading(tmp_path):
    custodian = ingest.load_file(FIXTURES / "custodian-output")
    assert custodian and {f.account for f in custodian} == {"123456789012"}
    assert {e["cloud"]["region"] for e in (_event(**f.to_dict()) for f in custodian)} == {"eu-west-1"}
    paths = ingest.load_file(FIXTURES / "aws-inventory.json")
    assert paths and all(_event(**f.to_dict())["cloud"]["account"]["uid"] == "123456789012" for f in paths)
    subscription = "00000000-0000-0000-0000-000000000000"
    azure = _event(source="recon-azure", cloud="azure", resource="network security group web", location=subscription,
                   account=subscription)
    assert azure["cloud"] == {"provider": "Azure", "account": {"uid": subscription, "type_id": 13,
                                                               "type": "Azure Subscription"}}
    gcp = _event(source="prowler", cloud="gcp", resource="bucket-1", location="europe-west1", account="my-project")
    assert gcp["cloud"] == {"provider": "GCP", "region": "europe-west1",
                            "account": {"uid": "my-project", "type_id": 11, "type": "GCP Project"}}


def test_the_account_is_not_guessed():
    # twelve digits are an account in AWS only, and a finding aisec recorded before it kept the account still has them
    assert "account" not in _event(source="x", cloud="gcp", resource="projects/123456789012")["cloud"]
    old = _event(source="recon-aws", cloud="aws", resource="sagemaker notebook n", location="123456789012/eu-west-1")
    assert old["cloud"]["account"]["uid"] == "123456789012" and old["cloud"]["region"] == "eu-west-1"
    # the location of an attack path is a path, not a region
    assert "region" not in _event(source="attack-path", cloud="aws", resource="bucket b", location="internet -> b")["cloud"]


def test_the_resource_has_a_type_and_the_file_is_evidence():
    server = _event(source="mcp", resource="mcp-server:billing", location=".mcp.json")
    assert server["resources"] == [{"uid": "mcp-server:billing", "name": "billing", "type": "mcp-server"}]
    assert server["evidences"] == [{"file": {"name": ".mcp.json", "path": ".mcp.json", "type_id": 1,
                                             "type": "Regular File"}}]
    job = _event(source="workflow-scan", resource="workflow:.github/workflows/a.yml#triage",
                 location=".github/workflows/a.yml")
    assert job["resources"][0]["type"] == "workflow" and job["evidences"][0]["file"]["name"] == "a.yml"
    code = _event(source="semgrep", resource="app/db.py", location="app/db.py:44")
    assert code["resources"][0]["type"] == "file" and code["evidences"][0]["file"]["path"] == "app/db.py"
    package = _event(source="trivy", resource="@scope/name@1.2.3", location="package-lock.json")
    assert package["resources"][0]["type"] == "package"
    assert package["evidences"][0]["file"]["path"] == "package-lock.json"
    secret = _event(source="trufflehog", resource="file:///srv/lab/repo:config.ini",
                    location="config.ini:2 (commit dde22ce20015)")
    assert secret["evidences"][0]["file"]["path"] == "config.ini"


def test_what_is_not_a_file_is_not_given_as_one():
    for finding in ({"source": "trivy", "resource": "musl@1.2.5-r3", "location": "alpine.cdx.json (alpine 3.20.10)"},
                    {"source": "trivy", "resource": "express@4.0.0", "location": "Node.js"},
                    {"source": "falco", "resource": "container web", "location": "busybox:latest"},
                    {"source": "nuclei", "resource": "https://lab.example.com", "location": "https://lab.example.com/a.php"},
                    {"source": "mcp", "resource": "mcp-tool:billing/pay", "location": "MCP server billing (tools)"}):
        assert "evidences" not in _event(**finding), finding


def test_the_location_of_another_aisec_comes_back_whole(tmp_path):
    """Read back from OCSF, a finding on a resource whose ARN has a region kept only the region."""
    finding = {"source": "cloudtrail", "cloud": "aws", "location": "123456789012", "category": "llm",
               "resource": "arn:aws:lambda:eu-west-1:123456789012:function:f"}
    (tmp_path / "a.json").write_text(json.dumps([_event(**finding)]))
    back = ingest.load_file(tmp_path / "a.json")
    assert [(f.location, f.account) for f in back] == [("123456789012", "123456789012")]


def test_the_log_readers_name_the_account_of_each_record(tmp_path):
    accounts = {}
    for path in (*FIXTURES.glob("cloudtrail/*.json"), *FIXTURES.glob("dns-query-logs/*.json")):
        for f in ingest.load_file(path):
            if not f.rule_id.startswith("not-tested:"):
                accounts.setdefault(f.source, set()).add(f.account)
    assert len(accounts) == 2 and all("" not in found for found in accounts.values()), accounts
    # two accounts in one flow log: each finding has its own, not the first one of the file
    line = "2 {a} eni-{a} 203.0.113.9 10.0.0.5 50000 11434 6 10 900 1766000000 1766000060 ACCEPT OK\n"
    (tmp_path / "flows.log").write_text("".join(line.format(a=a) for a in ("111122223333", "123456789012")))
    found = [f for f in ingest.load_file(tmp_path / "flows.log") if f.rule_id == "flow-ai-service-reached-from-internet"]
    assert {(f.account, f.resource[:16]) for f in found} == {("111122223333", "eni-111122223333"),
                                                             ("123456789012", "eni-123456789012")}
