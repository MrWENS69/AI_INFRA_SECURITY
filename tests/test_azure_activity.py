"""The Azure Activity log for AI accounts (#525): keys taken, a model deployed, content filtering or logging removed.

The fixtures are the two examples of Microsoft's schema page (``tests/fixtures/azure-activity-log/README.md``).
Neither is about an AI account: the cases are built from them here, with the operations of Microsoft's list for
``Microsoft.CognitiveServices/accounts``.
"""
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.ingest import azure_activity, cloudtrail, dns_query_logs

FIX = FIXTURES / "azure-activity-log"
REST = json.loads((FIX / "microsoft-example-rest.json").read_text())
EXPORTED = json.loads((FIX / "microsoft-example-exported.json").read_text())
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
SUB = "00000000-0000-0000-0000-000000000000"
ACCOUNT = f"/subscriptions/{SUB}/resourceGroups/my-rg/providers/Microsoft.CognitiveServices/accounts/my-openai"
OPS = "Microsoft.CognitiveServices/accounts"


def rest(operation: str, when: datetime = NOW, caller: str = "admin@example.com", status: str = "Succeeded",
         resource: str = ACCOUNT, address: str = "198.51.100.11") -> dict:
    """Microsoft's example in the REST form, as another operation on another resource."""
    out = copy.deepcopy(REST)
    out.update(caller=caller, eventTimestamp=when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), resourceId=resource,
               operationName={"value": operation, "localizedValue": operation},
               status={"value": status, "localizedValue": status}, httpRequest={"clientIpAddress": address, "method": "POST"})
    return out


def exported(operation: str, when: datetime = NOW, result: str = "Success", resource: str = ACCOUNT) -> dict:
    """Microsoft's example in the form sent to a storage account, as another operation on another resource."""
    record = copy.deepcopy(EXPORTED["records"][0])
    record.update(operationName=operation.upper(), time=when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), resultType=result,
                  resourceId=resource.upper())
    return record


def found(data) -> dict[str, list]:
    out: dict[str, list] = {}
    for finding in ingest.parse(data):
        out.setdefault(finding.rule_id, []).append(finding)
    return out


def test_both_published_forms_are_recognised_and_hold_nothing_about_an_ai_account():
    for data in (REST, [REST], EXPORTED, [EXPORTED], {"value": [REST]}):
        assert azure_activity.detect(data) and ingest.detect_format(data) == "azure-activity-log"
        assert not cloudtrail.detect(data) and not dns_query_logs.detect(data)
        (said,) = found(data)["not-tested:azure-ai-no-record"]
        assert said.severity.label == "info" and "1 entry(ies) were read, 0 of them about an AI account" in said.description
    for other in ({"records": [{"eventName": "x"}]}, [{"operationName": "x"}], {"Records": []}, []):
        assert not azure_activity.detect(other)


@pytest.mark.parametrize("operation, rule, severity", [
    (f"{OPS}/listKeys/action", "azure-ai-keys-listed", "low"),
    (f"{OPS}/regenerateKey/action", "azure-ai-key-regenerated", "medium"),
    (f"{OPS}/deployments/write", "azure-ai-deployment-created", "medium"),
    (f"{OPS}/raiPolicies/write", "azure-ai-content-filter-changed", "medium"),
    (f"{OPS}/raiPolicies/delete", "azure-ai-content-filter-removed", "high"),
    (f"{OPS}/raiBlocklists/delete", "azure-ai-content-filter-removed", "high"),
])
def test_each_documented_operation_on_an_ai_account_is_reported_in_both_forms(operation, rule, severity):
    resource = ACCOUNT + ("/deployments/gpt" if "deployments" in operation else "")
    for entry in (rest(operation, resource=resource), exported(operation, resource=resource)):
        (finding,) = found([entry])[rule]
        assert finding.severity.label == severity and finding.cloud == "azure" and finding.location.lower() == SUB
        assert finding.resource.lower() == ACCOUNT.lower() and "my-openai" in finding.title.lower()
        assert "by admin@example.com" in finding.title and finding.evidence.endswith("from 198.51.100.11")
        assert {"azure", "ai-services", "cloud-logs"} <= set(finding.tags) and finding.references == [azure_activity.DOC]


def test_the_logging_of_an_ai_account_removed_is_high_and_another_resource_s_is_not_reported():
    setting = "/providers/Microsoft.Insights/diagnosticSettings/to-workspace"
    (finding,) = found([rest("Microsoft.Insights/diagnosticSettings/delete", resource=ACCOUNT + setting)])["azure-ai-logging-removed"]
    assert finding.severity.label == "high" and finding.resource == ACCOUNT and "leaves no record there" in finding.description
    vault = f"/subscriptions/{SUB}/resourceGroups/my-rg/providers/Microsoft.KeyVault/vaults/my-vault"
    assert "azure-ai-logging-removed" not in found([rest("Microsoft.Insights/diagnosticSettings/delete", resource=vault + setting)])


def test_only_the_end_of_an_operation_that_succeeded_is_something_done():
    """Microsoft: the log "records both the start and the final success or failure"."""
    key = f"{OPS}/listKeys/action"
    one_call = [rest(key, status="Started"), rest(key, status="Succeeded")]
    (finding,) = found(one_call)["azure-ai-keys-listed"]
    assert finding.raw["count"] == 1 and finding.evidence.startswith("1 time(s) at 2026-12-20 12:00 UTC")
    for status in ("Started", "Failed", "In Progress"):
        assert "azure-ai-keys-listed" not in found([rest(key, status=status)])
    assert "azure-ai-keys-listed" not in found([exported(key, result="Failure")])


def test_the_entries_are_grouped_by_who_did_what_to_which_account():
    key = f"{OPS}/listKeys/action"
    entries = [rest(key, NOW - timedelta(minutes=m), address=f"198.51.100.{m}") for m in (1, 2, 3)]
    entries += [rest(key, caller="pipeline@example.com"), rest(key, resource=ACCOUNT.replace("my-openai", "other"))]
    findings = found(entries)["azure-ai-keys-listed"]
    assert len(findings) == 3
    mine = next(f for f in findings if f.raw["count"] == 3)
    assert mine.evidence == ("3 time(s) between 2026-12-20 11:57 and 2026-12-20 11:59 UTC by admin@example.com "
                             "from 198.51.100.1, 198.51.100.2, 198.51.100.3")


def test_the_claims_of_the_caller_s_token_are_never_copied():
    entry = rest(f"{OPS}/listKeys/action")
    entry["claims"] = {"name": "S3CRET NAME", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname": "S3CRET",
                       "ipaddr": "198.51.100.77", "puid": "S3CRET-ID"}
    del entry["httpRequest"]
    (finding,) = found([entry])["azure-ai-keys-listed"]
    assert finding.evidence.endswith("from 198.51.100.77")          # the address of the claims, when no other is given
    assert "S3CRET" not in json.dumps(finding.to_dict(include_raw=True))
    # the exported form names the caller in its claims only
    (other,) = found([exported(f"{OPS}/listKeys/action")])["azure-ai-keys-listed"]
    assert "by admin@example.com" in other.title


def test_an_identity_that_never_touched_the_ai_accounts_and_starts_to_is_new():
    key, deploy = f"{OPS}/listKeys/action", f"{OPS}/deployments/write"
    history = [rest(key, NOW - timedelta(days=d)) for d in range(1, 6)]
    newcomer = [rest(key, NOW - timedelta(hours=2), caller="contractor@example.com", address="203.0.113.9"),
                rest(deploy, NOW - timedelta(hours=1), caller="contractor@example.com", address="203.0.113.9",
                     resource=ACCOUNT + "/deployments/gpt")]
    result = found([*history, *newcomer, rest(key, NOW)])
    (new,) = result["azure-ai-new-identity"]
    assert new.severity.label == "medium" and new.resource == "contractor@example.com" and "history" in new.tags
    assert new.evidence == ("1 deployment-created, 1 keys-listed between 2026-12-20 10:00 and 2026-12-20 11:00 UTC "
                            "on my-openai from 203.0.113.9")
    assert "In the 4 day(s) before, this identity did none of these operations" in new.description
    assert {"owasp-llm10", "atlas-aml.t0040"} <= set(new.tags) and "not-tested:azure-ai-history" not in result
    # too little history: said, and nobody is called new
    short = found([rest(key, NOW - timedelta(days=1)), *newcomer])
    assert "azure-ai-new-identity" not in short and short["not-tested:azure-ai-history"][0].severity.label == "info"


def test_a_folder_of_exported_files_is_read_together(tmp_path):
    key = f"{OPS}/listKeys/action"
    folder = tmp_path / "insights-activity-logs" / "resourceId=" / "y=2026" / "m=12"
    folder.mkdir(parents=True)
    for d in range(1, 6):
        (folder / f"d={20 - d}.json").write_text(json.dumps({"records": [exported(key, NOW - timedelta(days=d))]}))
    newcomer = exported(key, NOW)
    newcomer["identity"]["claims"]["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] = "contractor@example.com"
    (folder / "d=20.json").write_text(json.dumps({"records": [newcomer]}))
    assert azure_activity.is_dir(tmp_path) and not cloudtrail.is_cloudtrail_dir(tmp_path)
    rules = {f.rule_id for f in ingest.load_file(tmp_path)}
    assert rules == {"azure-ai-keys-listed", "azure-ai-new-identity"}
