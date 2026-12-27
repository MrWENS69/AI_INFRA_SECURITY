"""AWS CloudTrail for Amazon Bedrock (#521, #522): the steps of an attack a record shows, and what is new.

The fixtures are the vendor's own example records and the record published from a real incident
(``tests/fixtures/cloudtrail/README.md``). The longer sequences are built from them here, by changing the time, the
identity, the region and the error: records in the documented shape, not records of an account.
"""
import copy
import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.exports import sigma
from aisec.ingest import cloudtrail, falco, llm_gateway

FIX = FIXTURES / "cloudtrail"
KEY = "AKIA" + "IOSFODNN7EXAMPLE"       # AWS's documented example, put together here: no key-shaped text in the repository
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _load(name: str) -> list[dict]:
    return json.loads((FIX / name).read_text().replace("__ACCESS_KEY_ID__", KEY))["Records"]


EXAMPLES = _load("aws-examples.json")
INVOKE, GUARDRAIL, STREAM_END = EXAMPLES
PROBE = _load("llmjacking-probe.json")[0]
ROLE = {"type": "AssumedRole", "principalId": "AROAEXAMPLEROLE:app", "accountId": "123456789012",
        "arn": "arn:aws:sts::123456789012:assumed-role/chat-app/i-0abc",
        "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::123456789012:role/chat-app",
                                             "userName": "chat-app"}}}


def record(base: dict = INVOKE, when: datetime = NOW, **changes) -> dict:
    """A copy of a real record, with its time and what is given changed."""
    out = copy.deepcopy(base)
    out["eventTime"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    out["eventID"] = f"id-{when.timestamp()}-{len(changes)}-{changes.get('eventName', base['eventName'])}"
    for field, value in changes.items():
        if value is None:
            out.pop(field, None)
        else:
            out[field] = value
    return out


def found(records: list[dict]) -> dict[str, list]:
    out: dict[str, list] = {}
    for finding in ingest.parse({"Records": records}):
        out.setdefault(finding.rule_id, []).append(finding)
    return out


# ---------------------------------------------------------------- the forms CloudTrail hands its records in
def test_every_form_of_cloudtrail_records_is_recognised(tmp_path):
    as_file = {"Records": [INVOKE, PROBE]}
    as_lookup = {"Events": [{"EventId": r["eventID"], "EventName": r["eventName"], "CloudTrailEvent": json.dumps(r)}
                            for r in (INVOKE, PROBE)]}
    for data in (as_file, as_lookup, [INVOKE, PROBE], INVOKE):
        assert cloudtrail.detect(data) and ingest.detect_format(data) == "cloudtrail"
        assert not llm_gateway.detect(data) and not falco.detect(data)
    assert len(cloudtrail.records(as_lookup)) == 2
    # one record per line, and a log file as it is delivered: gzip
    lines = tmp_path / "records.jsonl"
    lines.write_text("\n".join(json.dumps(r) for r in (INVOKE, PROBE)))
    packed = tmp_path / "123456789012_CloudTrail_us-east-1_20240502T0315Z_abcdefghijklmnop.json.gz"
    packed.write_bytes(gzip.compress(json.dumps(as_file).encode()))
    for path in (lines, packed):
        assert [f.rule_id for f in ingest.load_file(path)][0] == "aws-bedrock-access-probed"
    # what is not CloudTrail is not taken for it
    for other in ({"Records": [{"eventName": "x"}]}, [{"rule": "x", "output": "falco"}], {"format": "aisec-inventory"}, []):
        assert not cloudtrail.detect(other)


def test_a_folder_of_log_files_is_read_together(tmp_path):
    """A trail delivers one small file every few minutes and region. What is new is told against all of them."""
    day = tmp_path / "AWSLogs" / "123456789012" / "CloudTrail" / "us-west-2" / "2026" / "12"
    day.mkdir(parents=True)
    for n in range(6):
        when = NOW - timedelta(days=5 - n)
        (day / f"file-{n}.json.gz").write_bytes(gzip.compress(json.dumps({"Records": [
            record(when=when, userIdentity=ROLE), {"eventVersion": "1.08", "eventSource": "s3.amazonaws.com",
                                                    "eventName": "GetObject", "eventTime": "2026-12-01T00:00:00Z"}]}).encode()))
    (day / "new.json").write_text(json.dumps({"Records": [record(when=NOW - timedelta(hours=1), awsRegion="ap-northeast-1")]}))
    assert cloudtrail.is_cloudtrail_dir(tmp_path) and not cloudtrail.is_cloudtrail_dir(FIXTURES / "llm-gateway")
    rules = [f.rule_id for f in ingest.load_file(tmp_path)]
    assert rules == ["aws-bedrock-new-identity"]       # the IAM user of the last file, against five days of the role
    assert "atlas-aml.t0034" in ingest.load_file(tmp_path)[0].tags


# ---------------------------------------------------------------- what a record shows by itself (#521)
def test_the_published_probe_is_recognised_and_one_alone_is_said_as_it_is():
    (probe,) = found([PROBE])["aws-bedrock-access-probed"]
    assert probe.severity.label == "low" and "can be a developer's malformed request" in probe.description
    assert probe.resource == "arn:aws:iam::123456789012:user/build-bot" and probe.location == "123456789012"
    assert probe.evidence == ("1 call(s) refused as invalid (ValidationException) at 2024-05-02 03:14 UTC; models: "
                              "anthropic.claude-v2; regions: us-east-1; from 203.0.113.184; client: Boto3/1.29.7")
    assert probe.cloud == "aws" and {"aws", "bedrock", "cloud-logs", "owasp-llm10", "atlas-aml.t0034"} <= set(probe.tags)


def test_a_probe_across_regions_or_followed_by_real_invocations_is_high():
    start = NOW - timedelta(hours=2)
    regions = ["us-east-1", "us-west-2", "eu-central-1"]
    probes = [record(PROBE, start + timedelta(seconds=n), awsRegion=region) for n, region in enumerate(regions)]
    (wide,) = found(probes)["aws-bedrock-access-probed"]
    assert wide.severity.label == "high" and "regions: eu-central-1, us-east-1, us-west-2" in wide.evidence
    # the logging configuration read by the same identity, as in the published incident
    read = record(PROBE, start, eventName="GetModelInvocationLoggingConfiguration", errorCode=None, errorMessage=None)
    (checked,) = found([PROBE, read])["aws-bedrock-access-probed"]
    assert checked.severity.label == "medium" and "read the model invocation logging configuration" in checked.evidence
    # then the models are run: what ran after the first probe is counted, what ran before is not
    used = [record(PROBE, start + timedelta(minutes=5 + n), errorCode=None, errorMessage=None) for n in range(4)]
    earlier = record(PROBE, start - timedelta(days=1), errorCode=None, errorMessage=None)
    (followed,) = found([record(PROBE, start), *used, earlier])["aws-bedrock-access-probed"]
    assert followed.severity.label == "high" and followed.evidence.endswith("then 4 invocation(s) that ran")
    assert followed.raw["count"] == 5 and "then ran models" in followed.description


def test_an_identity_that_may_not_invoke_models_and_tries_is_reported():
    denied = [record(PROBE, NOW + timedelta(seconds=n), errorCode="AccessDenied", errorMessage="not authorized",
                     requestParameters={"modelId": model}) for n, model in enumerate(("a.model-1", "a.model-2", "a.model-3"))]
    (finding,) = found(denied)["aws-bedrock-invocation-denied"]
    assert finding.severity.label == "medium" and "3 call(s) refused (AccessDenied)" in finding.evidence
    assert "aws-bedrock-access-probed" not in found(denied)
    # another service's spelling of the same refusal
    assert "aws-bedrock-invocation-denied" in found([record(PROBE, errorCode="AccessDeniedException")])


@pytest.mark.parametrize("event, rule, severity", [
    ("DeleteModelInvocationLoggingConfiguration", "aws-bedrock-invocation-logging-deleted", "high"),
    ("DeleteGuardrail", "aws-bedrock-guardrail-removed", "high"),
    ("UpdateGuardrail", "aws-bedrock-guardrail-changed", "medium"),
    ("PutFoundationModelEntitlement", "aws-bedrock-model-access-enabled", "medium"),
    ("CreateFoundationModelAgreement", "aws-bedrock-model-access-enabled", "medium"),
    ("PutUseCaseForModelAccess", "aws-bedrock-model-access-enabled", "medium"),
])
def test_what_turns_a_protection_off_or_model_access_on_is_reported(event, rule, severity):
    done = record(INVOKE, eventName=event, requestParameters=None, userIdentity=ROLE)
    (finding,) = found([done])[rule]
    assert finding.severity.label == severity and finding.resource == "arn:aws:iam::123456789012:role/chat-app"
    assert event in finding.evidence and "from 192.0.2.0" in finding.evidence
    # a call that was refused changed nothing
    assert rule not in found([record(done, errorCode="AccessDenied")])


def test_the_sigma_rules_for_a_siem_and_the_reader_say_the_same():
    by_name = {rule["name"]: rule for rule in sigma.RULES}
    access = by_name["aisec-bedrock-model-access-enabled"]["detection"]["selection"]
    deleted = by_name["aisec-bedrock-invocation-logging-deleted"]["detection"]["selection"]
    assert access == {"eventSource": "bedrock.amazonaws.com", "eventName": [
        "PutUseCaseForModelAccess", "CreateFoundationModelAgreement", "PutFoundationModelEntitlement"]}
    assert deleted == {"eventSource": "bedrock.amazonaws.com", "eventName": "DeleteModelInvocationLoggingConfiguration"}
    assert tuple(access["eventName"]) == cloudtrail.MODEL_ACCESS and deleted["eventName"] == cloudtrail.LOGGING_DELETED


def test_what_a_guardrail_blocked_is_counted_by_kind_of_policy():
    (finding,) = found([GUARDRAIL, record(GUARDRAIL, NOW)])["aws-bedrock-guardrail-intervened"]
    assert finding.severity.label == "low" and finding.raw["count"] == 2
    assert finding.evidence.endswith("by policy: contentPolicy 2, sensitiveInformationPolicy 2")
    # AWS's example record names no identity: said as it is, not invented
    assert finding.resource == "an identity the record does not name"
    passed = record(GUARDRAIL, responseElements={"action": "NONE", "assessments": []})
    assert "aws-bedrock-guardrail-intervened" not in found([passed])


def test_a_stream_completion_event_is_not_an_invocation():
    """AWS: "A stream-completion event isn't an API call [...] restrict your CloudTrail query to events where
    eventType is AwsApiCall". Its token counts are kept; it is not counted as a call, and an error on it is no probe."""
    history = [record(when=NOW - timedelta(days=d, hours=1), userIdentity=ROLE) for d in range(1, 6)]
    call = record(STREAM_END, NOW, eventType="AwsApiCall", serviceEventDetails=None, userIdentity=ROLE)
    end = record(STREAM_END, NOW, userIdentity=ROLE)
    assert cloudtrail._event(end)["tokens"] == 18694 + 356 and not cloudtrail._event(end)["call"]
    assert found([*history, call, end]) == {}                      # the same identity, one call: nothing new
    assert "aws-bedrock-access-probed" not in found([record(end, errorCode="ValidationException")])


def test_records_of_other_services_alone_are_said_as_not_judged():
    other = {"eventVersion": "1.08", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventTime": "2026-12-01T00:00:00Z"}
    (finding,) = found([other, other])["not-tested:aws-bedrock-no-record"]
    assert finding.severity.label == "info" and finding.description.startswith("2 record(s) were read and none is of Amazon Bedrock")


def test_of_a_record_only_what_identifies_the_activity_is_kept():
    secret = record(PROBE, requestParameters={"modelId": "anthropic.claude-v2", "body": "S3CRET in a body"},
                    errorMessage="S3CRET in a message", additionalEventData={"note": "S3CRET"})
    for finding in ingest.parse({"Records": [secret]}):
        text = json.dumps(finding.to_dict(include_raw=True))
        assert "S3CRET" not in text and KEY not in text
        assert "access key ...MPLE" in finding.description


# ---------------------------------------------------------------- the logs themselves (#583, #687)
CUT = _load("log-cut.json")
STOP, TRAIL, SELECTORS, FLOW, DNS, REFUSED = CUT


@pytest.mark.parametrize("base, severity, names", [
    (STOP, "high", "stratus-red-team-ct-stop-trail"), (TRAIL, "high", "stratus-red-team-cloudtraild-trail"),
    (SELECTORS, "medium", "stratus-red-team-ctes-trail"), (FLOW, "medium", "fl-0e17aa62a21d4bbfe"), (DNS, "medium", "rqlc-4473f20ca554c07")])
def test_a_log_that_is_cut_is_told_and_named_whether_bedrock_is_used_or_not(base, severity, names):
    out = found([base])
    (finding,) = out["aws-log-cut"]
    assert (finding.severity.label, finding.resource, finding.account) == (severity, "arn:aws:iam::123456789012:user/build-bot", "123456789012")
    assert base["eventName"] in finding.title and names in finding.evidence and "us-east-1" in finding.evidence
    assert "not-tested:aws-bedrock-no-record" in out                    # and that no model call was read is still said
    assert set(found([base, INVOKE])) - {"not-tested:aws-bedrock-history"} == {"aws-log-cut"}


def test_an_identity_that_cuts_several_logs_gives_one_finding_and_a_refusal_another():
    out = found(CUT)
    (cut,), (refused,) = out["aws-log-cut"], out["aws-log-cut-refused"]
    assert cut.severity.label == "high" and cut.raw["count"] == 5 and refused.severity.label == "medium"
    assert refused.resource.endswith(":user/level-6") and "the record does not name the log" in refused.evidence    # as recorded
    assert found([record(FLOW, errorCode="Client.UnauthorizedOperation")])["aws-log-cut-refused"]


def test_what_cuts_no_log_is_not_told():
    kept = copy.deepcopy(SELECTORS["requestParameters"])
    kept["eventSelectors"].append({"readWriteType": "All"})              # one selector that keeps them: "By default, the value is true"
    quiet = [record(SELECTORS, requestParameters=kept), record(SELECTORS, requestParameters=None),
             record(STOP, errorCode="TrailNotFoundException"), record(STOP, eventName="StartLogging"),
             record(STOP, eventSource="kinesisanalytics.amazonaws.com")]
    assert set(found(quiet)) == {"not-tested:aws-bedrock-no-record"}


def test_logs_deleted_by_an_identity_that_called_models_are_told_and_a_plain_clean_up_is_not():
    def deleted(when, **changes):       # the names and the parameter are those of AWS's API reference; no published record was found
        return record(STOP, when, eventSource="logs.amazonaws.com", eventName="DeleteLogGroup", userIdentity=INVOKE["userIdentity"],
                      requestParameters={"logGroupName": "/aws/bedrock/invocations"}, **changes)
    call, later, before = record(INVOKE, NOW), NOW + timedelta(hours=1), NOW - timedelta(hours=1)
    (finding,) = found([call, deleted(later)])["aws-bedrock-logs-deleted-after"]
    assert finding.severity.label == "medium" and "/aws/bedrock/invocations" in finding.evidence
    assert "atlas-aml.t0138" in finding.tags
    other = deleted(later) | {"userIdentity": STOP["userIdentity"]}
    for quiet in ([deleted(later)], [call, deleted(before)], [call, other], [call, deleted(later, errorCode="AccessDeniedException")]):
        assert "aws-bedrock-logs-deleted-after" not in found(quiet)


# ---------------------------------------------------------------- what is new against the account's own history (#522)
def _history(days: int = 5, per_day: int = 3) -> list[dict]:
    return [record(when=NOW - timedelta(days=d, hours=h), userIdentity=ROLE)
            for d in range(1, days + 1) for h in range(per_day)]


def test_too_little_history_is_said_and_nothing_is_called_new():
    recent = [record(when=NOW - timedelta(hours=h)) for h in range(3)]
    result = found([*_history(days=2), *recent])
    (said,) = result["not-tested:aws-bedrock-history"]
    assert said.severity.label == "info" and "3 days of them are needed" in said.description
    assert not [rule for rule in result if rule.startswith("aws-bedrock-new") or rule == "aws-bedrock-usage-jump"]


def test_an_identity_that_never_ran_a_model_and_starts_to_is_new():
    recent = [record(when=NOW - timedelta(hours=h), awsRegion="us-west-2") for h in range(3)]
    result = found([*_history(), *recent])
    (new,) = result["aws-bedrock-new-identity"]
    assert new.severity.label == "medium" and new.resource == "arn:aws:iam::123456789012:user/userxyz"
    assert "In the 4 day(s) before, this identity made no call that runs a model" in new.description
    assert "It is an IAM user: a long-lived access key" in new.description and "3 invocation(s)" in new.evidence
    assert "history" in new.tags and "not-tested:aws-bedrock-history" not in result
    # the role that was there all along is not new, and neither is an identity that had tried before
    assert all(f.resource != "arn:aws:iam::123456789012:role/chat-app" for group in result.values() for f in group)
    tried = record(PROBE, NOW - timedelta(days=3), userIdentity=INVOKE["userIdentity"])
    assert "aws-bedrock-new-identity" not in found([*_history(), tried, *recent])


def test_a_region_the_account_never_ran_a_model_in_is_new():
    there = [record(when=NOW - timedelta(hours=h), awsRegion="ap-northeast-1", userIdentity=ROLE) for h in range(2)]
    (new,) = found([*_history(), *there])["aws-bedrock-new-region"]
    assert new.title.startswith("Models were invoked in a region the account never used for it: ap-northeast-1")
    assert new.raw["regions"] == ["ap-northeast-1"] and "2 invocation(s)" in new.evidence
    assert "aws-bedrock-new-region" not in found([*_history(), record(when=NOW, userIdentity=ROLE)])


def test_a_jump_in_the_use_of_one_identity_is_told_against_its_own_usual_hours():
    busy = [record(when=NOW - timedelta(minutes=1 + m % 50, seconds=m % 60), userIdentity=ROLE) for m in range(60)]
    (jump,) = found([*_history(), *busy])["aws-bedrock-usage-jump"]
    assert jump.title.startswith("The use of models by one identity jumped: 60 invocations in an hour")
    assert "against 1 at most in an hour before" in jump.evidence
    # an identity whose usual hour is already that busy has not jumped
    usual = [record(when=NOW - timedelta(days=2, minutes=1 + m % 50, seconds=m % 60), userIdentity=ROLE) for m in range(40)]
    assert "aws-bedrock-usage-jump" not in found([*_history(), *usual, *busy])
