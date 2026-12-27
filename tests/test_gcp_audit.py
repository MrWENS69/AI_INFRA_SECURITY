"""Google Cloud Audit Logs for Vertex AI (#545): who ran a model, who was refused, what is new, and whether it is
recorded at all. The cases are built from one published entry (``tests/fixtures/gcp-audit-log/README.md``)."""
import copy
import dataclasses
import gzip
import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.core.models import Severity
from aisec.core.taxonomy import AI_RULE, RULES
from aisec.ingest import azure_activity, cloudtrail, dns_query_logs, gcp_audit
from aisec.ingest import gcp as gcp_findings

PUBLISHED = json.loads((FIXTURES / "gcp-audit-log" / "published-stream-raw-predict.json").read_text())
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
APP, DEV, OTHER = "app@example-project.iam.gserviceaccount.com", "developer@example.com", "someone@example.com"
_ids = iter(range(10**9))


def entry(method: str = "v1.PredictionService.GenerateContent", when: datetime = NOW, who: str = APP, code: int = 0,
          location: str = "europe-west1", operation: str = "", key: bool = False, service: str = gcp_audit.VERTEX) -> dict:
    """The published entry, as another call."""
    out = copy.deepcopy(PUBLISHED)
    p = out["protoPayload"]
    p.update(methodName=f"google.cloud.aiplatform.{method}", serviceName=service, status={"code": code} if code else {},
             resourceName=f"projects/example-project/locations/{location}/publishers/google/models/gemini-2.5-flash")
    p["authenticationInfo"] = {"principalEmail": who, **({"serviceAccountKeyName": "//iam/keys/0"} if key else {})}
    out["operation"]["id"] = operation or f"op-{next(_ids)}"
    out["timestamp"] = when.strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
    return out


def history(who: str = APP, days: int = 6, **kw) -> list[dict]:
    return [entry(when=NOW - timedelta(days=d), who=who, **kw) for d in range(2, days + 1)]


def rules(entries) -> dict:
    return {f.rule_id: f for f in gcp_audit.parse(entries)}


def test_the_published_entry_is_read_and_recognised_from_a_file(tmp_path):
    e = gcp_audit._event(PUBLISHED)
    assert (e["name"], e["runs"], e["who"], e["model"], e["location"], e["project"], e["address"], e["agent"]) == (
        "PredictionService.StreamRawPredict", True, DEV, "claude-sonnet-4-6", "global", "example-project",
        "198.51.100.11", "claude-cli/2.1.104")
    assert e["when"] == datetime(2026, 4, 12, 22, 56, 15, 741821, tzinfo=timezone.utc)      # written to the nanosecond
    # what `gcloud logging read --format=json` prints, one entry alone, and the lines a sink writes to a bucket
    (tmp_path / "list.json").write_text(json.dumps([PUBLISHED]))
    (tmp_path / "one.json").write_text(json.dumps(PUBLISHED))
    (tmp_path / "lines.json").write_text(json.dumps(PUBLISHED) + "\n" + json.dumps(entry(when=NOW)) + "\n")
    for name in ("list.json", "one.json", "lines.json"):
        found = ingest.load_file(tmp_path / name)
        assert found and {f.source for f in found} == {"gcp-audit-log"}, name
    for other in (azure_activity, cloudtrail, dns_query_logs):
        assert not other.detect([PUBLISHED]), other.__name__


def test_an_audit_entry_is_known_by_its_log_or_its_type():
    for log, kind, known in ((PUBLISHED["logName"], None, True), ("folders/1/logs/cloudaudit.googleapis.com/activity", None, True),
                             (None, gcp_audit.AUDIT_TYPE, True), (None, None, False),
                             ("projects/p/logs/requests-to-cloudaudit.googleapis.com%2Factivity", None, False)):
        e = entry()
        e["logName"], e["protoPayload"]["@type"] = log, kind
        assert gcp_audit.detect([e]) is known, (log, kind)


def test_one_kind_of_log_is_not_taken_for_another():
    for path in FIXTURES.rglob("*.json"):
        if path.parent.name != "gcp-audit-log":
            try:
                data = json.loads(path.read_text())
            except ValueError:
                continue
            assert not gcp_audit.detect(data), path


def test_the_version_in_the_name_of_the_method_does_not_matter():
    for method in ("v1.PredictionService.GenerateContent", "v1beta1.PredictionService.StreamGenerateContent",
                   "internal.PredictionService.Predict", "v1beta1.LlmBidiService.BidiGenerateContent"):
        assert gcp_audit._event(entry(method))["runs"], method
    # counting the tokens of a request, or asking where a long call stands, runs no model
    for method in ("internal.PredictionService.CountTokens", "v1.PredictionService.FetchPredictOperation",
                   "v1.EndpointService.ListEndpoints"):
        assert not gcp_audit._event(entry(method))["runs"], method


def test_a_streamed_call_written_twice_counts_once():
    start, end = entry("v1.PredictionService.StreamGenerateContent", operation="same"), None
    end = copy.deepcopy(start)
    end["operation"] = {"last": True, "id": "same", "producer": gcp_audit.VERTEX}
    assert len(gcp_audit._events([start, end, entry()])) == 2
    end["protoPayload"]["status"] = {"code": gcp_audit.DENIED}      # refused, as only its second entry says
    assert "1 call(s)" in rules([start, end])["gcp-vertex-invocation-denied"].title


def test_an_identity_refused_when_it_calls_a_model():
    one = rules([entry(code=7, who=OTHER)])["gcp-vertex-invocation-denied"]
    many = rules([entry(code=7, who=OTHER, when=NOW - timedelta(minutes=m)) for m in range(4)])["gcp-vertex-invocation-denied"]
    assert (one.severity, many.severity) == (Severity.LOW, Severity.MEDIUM)
    assert many.resource == OTHER and "4 call(s) refused" in many.evidence and "gemini-2.5-flash" in many.evidence
    assert many.account == many.location == "example-project" and many.cloud == "gcp"
    # another error (a quota, a request that is not valid) is not a refusal
    assert "gcp-vertex-invocation-denied" not in rules([entry(code=8), entry(code=3)])


def test_a_model_deployed_and_the_settings_of_a_model_changed():
    done = rules([entry("v1.EndpointService.DeployModel", who=DEV),
                  entry("v1beta1.EndpointService.SetPublisherModelConfig", who=DEV)])
    assert {"gcp-vertex-model-deployed", "gcp-vertex-model-settings-changed"} <= set(done)
    assert "does not say which" in done["gcp-vertex-model-settings-changed"].description
    refused = rules([entry("v1.EndpointService.DeployModel", who=DEV, code=7)])
    assert "gcp-vertex-model-deployed" not in refused


def test_what_is_new_is_told_against_the_days_before():
    base = history() + [entry(when=NOW)]
    assert rules(base) == {}
    new = rules([*base, entry(who=OTHER, key=True)])
    assert set(new) == {"gcp-vertex-new-identity"} and new["gcp-vertex-new-identity"].resource == OTHER
    assert "service account key" in new["gcp-vertex-new-identity"].description
    # it was refused in the days before: it already tried, it is not new
    assert "gcp-vertex-new-identity" not in rules([*base, *history(OTHER, code=7), entry(who=OTHER)])
    place = rules([*base, entry(location="us-east5")])
    assert set(place) == {"gcp-vertex-new-location"} and "us-east5" in place["gcp-vertex-new-location"].title
    jump = rules([*base, *(entry(when=NOW - timedelta(seconds=s)) for s in range(1, 61))])
    assert set(jump) == {"gcp-vertex-usage-jump"} and "60 calls in an hour" in jump["gcp-vertex-usage-jump"].title


def test_too_little_history_is_said_and_nothing_is_called_new():
    found = rules([entry(when=NOW - timedelta(hours=30)), entry(who=OTHER)])
    assert set(found) == {"not-tested:gcp-vertex-history"}


def test_a_log_without_a_call_to_a_model_is_not_a_pass():
    """Data Access logs are off by default: the administration log alone says nothing of who ran a model."""
    for entries in ([entry("v1.EndpointService.ListEndpoints")], [entry("v1.X.Y", service="compute.googleapis.com")]):
        found = rules(entries)
        assert set(found) == {"not-tested:gcp-vertex-no-call"}
        assert "not write unless" in found["not-tested:gcp-vertex-no-call"].description


def test_a_folder_of_exported_files_is_read_together(tmp_path):
    folder = tmp_path / "cloudaudit.googleapis.com" / "data_access" / "2026"
    folder.mkdir(parents=True)
    (folder / "a.json").write_text("\n".join(json.dumps(e) for e in history()))
    (folder / "b.json.gz").write_bytes(gzip.compress("\n".join(json.dumps(e) for e in (entry(), entry(who=OTHER))).encode()))
    assert gcp_audit.is_dir(tmp_path)
    assert {f.rule_id for f in ingest.load_file(tmp_path)} == {"gcp-vertex-new-identity"}


def test_the_request_and_the_answer_are_never_copied():
    e = entry(code=7)
    e["protoPayload"]["request"]["contents"] = "a-prompt-nobody-should-see"
    e["protoPayload"]["authenticationInfo"]["serviceAccountKeyName"] = "//iam/a-key-name"
    text = json.dumps([dataclasses.asdict(f) for f in gcp_audit.parse([e, entry("v1.EndpointService.DeployModel")])])
    assert "a-prompt-nobody" not in text and "a-key-name" not in text


@pytest.mark.parametrize("broken", [
    {"protoPayload": None}, {"protoPayload": {"methodName": 3, "serviceName": gcp_audit.VERTEX}}, "text", None,
    {"logName": "projects/p/logs/cloudaudit.googleapis.com%2Factivity", "protoPayload": {
        "methodName": "X", "serviceName": gcp_audit.VERTEX, "status": "?", "authenticationInfo": [], "resourceName": None}}])
def test_an_entry_that_is_not_as_documented_does_not_stop_the_reading(broken):
    assert "gcp-vertex-invocation-denied" in rules([broken, entry(code=7)])


# --- is anything recorded at all: aisec recon gcp

DATA_READ = {"service": gcp_audit.VERTEX, "type": "DATA_READ", "exempted": []}


def logs(project, state="ENABLED", above=()):
    inv = {"format": "aisec-inventory", "cloud": "gcp", "project": "example-project", "vertex_ai": state, "audit_logs": project,
           "ancestors": [{"type": "folder", "id": "1", "bindings": [], "audit_logs": entries} for entries in above]}
    return {f.rule_id: f for f in gcp_findings.parse(inv) if "vertex" in f.rule_id}


def test_vertex_ai_in_use_and_nobody_records_who_calls_it():
    off = logs([])["gcp-vertex-data-access-log-off"]
    assert off.severity == Severity.MEDIUM and off.account == "example-project"
    # another type of log, or another service, does not record the calls to a model
    assert logs([{**DATA_READ, "type": "ADMIN_READ"}, {**DATA_READ, "service": "storage.googleapis.com"}])
    assert not logs([DATA_READ]) and not logs([{**DATA_READ, "service": "allServices"}])
    assert not logs([], above=[[DATA_READ]])         # turned on above the project: it counts
    assert not logs([], state="DISABLED")
    assert set(logs([{**DATA_READ, "exempted": [f"serviceAccount:{APP}"]}])) == {"gcp-vertex-data-access-log-exempted"}


def test_what_could_not_be_read_is_not_told_as_off():
    assert set(logs([], above=[None])) == set(logs([], state=None)) == {"not-tested:gcp-vertex-data-access-log"}
    assert not logs([DATA_READ], above=[None])       # on in the project is enough
    old = {"format": "aisec-inventory", "cloud": "gcp", "project": "example-project"}
    assert not [f for f in gcp_findings.parse(old) if "vertex" in f.rule_id]   # an inventory of an earlier version


def test_every_rule_is_mapped():
    source = "".join((FIXTURES.parents[1] / "aisec" / "ingest" / name).read_text() for name in ("gcp_audit.py", "gcp.py"))
    names = set(re.findall(r'"(gcp-vertex-[a-z-]+)"', source))
    assert len(names) == 8
    for name in names:
        assert AI_RULE.search(name) and any(re.search(rx, name) for rx, *_ in RULES), name
