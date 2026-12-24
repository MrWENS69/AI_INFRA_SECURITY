"""DNS query logs (#524): which workloads ask for model providers, and which one started to.

The fixture is AWS's example record (``tests/fixtures/dns-query-logs/README.md``). The other cases are built from it
here, by changing the name asked, the time, the instance and the firewall fields.
"""
import copy
import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.core import ai_providers, feeds
from aisec.ingest import bedrock_logs, cloudtrail, dns_query_logs

EXAMPLE = json.loads((FIXTURES / "dns-query-logs" / "aws-example.json").read_text())
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
APP, BATCH, FRESH = "i-0aaaaaaaaaaaaaaaa", "i-0bbbbbbbbbbbbbbbb", "i-0cccccccccccccccc"


@pytest.fixture(autouse=True)
def _shipped_list(monkeypatch, tmp_path):
    """The list shipped with aisec, whatever intelligence folder the machine that runs the tests has."""
    monkeypatch.setenv("AISEC_INTEL_DIR", str(tmp_path / "no-intel"))


def query(name: str, when: datetime = NOW, instance: str = APP, **changes) -> dict:
    """AWS's example record, asked by another instance for another name at another time, the firewall out of it."""
    out = copy.deepcopy(EXAMPLE)
    for field in ("firewall_rule_action", "firewall_rule_group_id", "firewall_domain_list_id"):
        out.pop(field)
    out.update(query_name=name + ".", query_type="A", query_timestamp=when.strftime("%Y-%m-%dT%H:%M:%SZ"),
               srcids={"instance": instance}, answers=[])
    out.update(changes)
    return out


def usual(days: int = 5, instance: str = APP, name: str = "internal.example.com") -> list[dict]:
    """A workload that is there every day and asks for a name of its own."""
    return [query(name, NOW - timedelta(days=d, hours=h), instance) for d in range(1, days + 1) for h in (1, 9)]


def found(records) -> dict[str, list]:
    out: dict[str, list] = {}
    for finding in ingest.parse(records):
        out.setdefault(finding.rule_id, []).append(finding)
    return out


# ---------------------------------------------------------------- the forms the records come in
def test_the_records_are_recognised_in_each_form_and_not_taken_for_another_log(tmp_path):
    cloudwatch = {"events": [{"logStreamName": "vpc-7example_20210204", "timestamp": 1, "message": json.dumps(EXAMPLE)}]}
    for data in (EXAMPLE, [EXAMPLE, query("api.openai.com")], cloudwatch):
        assert dns_query_logs.detect(data) and ingest.detect_format(data) == "dns-query-log"
        assert not cloudtrail.detect(data) and not bedrock_logs.detect(data)
    packed = tmp_path / "vpc-7example_vpcdnsquerylogs_20210204T1750Z.log.gz"
    packed.write_bytes(gzip.compress("\n".join(json.dumps(r) for r in (EXAMPLE, query("api.openai.com"))).encode()))
    assert ingest.detect_format(ingest.read_json_any(packed)) == "dns-query-log"
    for other in ([{"query_name": "x"}], [{"eventSource": "s3.amazonaws.com", "eventName": "x", "eventVersion": "1"}], []):
        assert not dns_query_logs.detect(other)


def test_a_folder_of_log_files_is_read_together(tmp_path):
    day = tmp_path / "AWSLogs" / "111122223333" / "vpcdnsquerylogs" / "vpc-7example" / "2026" / "12"
    day.mkdir(parents=True)
    for n, record in enumerate(usual()):
        (day / f"file-{n:02}.log.gz").write_bytes(gzip.compress(json.dumps(record).encode()))
    (day / "last.log").write_text(json.dumps(query("api.openai.com", NOW - timedelta(hours=1))))
    assert dns_query_logs.is_dir(tmp_path) and not cloudtrail.is_cloudtrail_dir(tmp_path)
    assert not dns_query_logs.is_dir(FIXTURES / "cloudtrail") and cloudtrail.is_cloudtrail_dir(FIXTURES / "cloudtrail")
    findings = {f.rule_id: f for f in ingest.load_file(tmp_path)}
    assert set(findings) == {"dns-ai-provider-queried", "dns-ai-provider-new"}
    assert {"owasp-llm02", "atlas-aml.t0096"} <= set(findings["dns-ai-provider-new"].tags)


# ---------------------------------------------------------------- AWS's example: what the firewall matched
def test_the_example_record_is_a_query_the_firewall_blocked():
    (blocked,) = found(EXAMPLE)["dns-firewall-blocked"]
    assert blocked.severity.label == "medium" and blocked.resource == "i-0d15cd0d3example"
    assert blocked.location == "vpc-7example" and blocked.category == "network"
    assert blocked.evidence == "i-0d15cd0d3example (10.0.64.102): 1 BLOCK; names: 15.3.4.32.in-addr.arpa"
    # an alert is not a block, and a blocked name that is a model provider's is said
    alerts = [query("api.openai.com", firewall_rule_action="ALERT"), query("api.openai.com", firewall_rule_action="ALERT")]
    (alert,) = found(alerts)["dns-firewall-blocked"]
    assert alert.severity.label == "low" and alert.evidence.endswith("2 ALERT; names: api.openai.com; model providers among them: OpenAI")
    assert "dns-firewall-blocked" not in found([query("api.openai.com")])


# ---------------------------------------------------------------- who asks for which provider
def test_the_inventory_names_who_asks_for_which_provider_and_keeps_no_other_name():
    records = [query("api.openai.com"), query("API.OpenAI.com"), query("api.anthropic.com", instance=BATCH),
               query("bedrock-runtime.eu-west-1.amazonaws.com", instance=BATCH), query("cdn-lfs.huggingface.co", instance=BATCH),
               query("payroll.internal.example.com"), query("api.openai.com.example.org")]
    (inventory,) = found(records)["dns-ai-provider-queried"]
    assert inventory.severity.label == "info" and inventory.resource == "vpc-7example" and inventory.location == "111122223333"
    assert inventory.title == "DNS: 2 workload(s) ask for the names of 4 model provider(s) or model hub(s) (vpc-7example)"
    assert "OpenAI: 1 workload(s), 2 queries" in inventory.evidence and "Hugging Face Hub (hub): 1 workload(s), 1 queries" in inventory.evidence
    assert inventory.raw["names"]["Amazon Bedrock"] == {"kind": "provider", "workloads": {BATCH: 1}}
    text = json.dumps(inventory.to_dict(include_raw=True))
    assert "payroll" not in text and "example.org" not in text          # the other names of the network are not kept
    # a network where nothing asks for a model provider has nothing to say
    assert found([query("payroll.internal.example.com")]) == {}


def test_a_host_without_an_instance_id_is_known_by_its_address():
    record = query("api.mistral.ai", srcids={}, srcaddr="10.0.9.9")
    assert "Workloads: 10.0.9.9" in found([record])["dns-ai-provider-queried"][0].evidence


# ---------------------------------------------------------------- what is new against the logs' own history
def test_a_workload_that_was_there_and_starts_to_ask_for_a_model_provider_is_reported():
    started = [query("api.openai.com", NOW - timedelta(hours=h)) for h in range(3)]
    result = found([*usual(), *started])
    (new,) = result["dns-ai-provider-new"]
    assert new.severity.label == "medium" and new.resource == APP and new.location == "vpc-7example"
    assert new.title == f"A workload started to ask for a model provider's API: OpenAI ({APP})"
    assert new.evidence == (f"{APP} (10.0.64.102) asked 3 time(s) for api.openai.com in the last day of the records; "
                            "never in the 4 day(s) before")
    assert "was there in the 4 day(s) before and asked for no model provider then" in new.description
    assert "AML.T0096" in new.description and "history" in new.tags and new.raw["workload_new"] is False
    assert any("sesameop" in url for url in new.references)
    assert "not-tested:dns-history" not in result


def test_one_more_provider_and_a_workload_that_is_itself_new_are_low():
    known = [query("api.openai.com", NOW - timedelta(days=d), BATCH) for d in range(1, 6)]
    more = [query("api.anthropic.com", NOW - timedelta(hours=2), BATCH), query("api.openai.com", NOW, BATCH)]
    born = [query("api.groq.com", NOW - timedelta(hours=3), FRESH)]
    result = {f.resource: f for f in found([*usual(), *known, *more, *born])["dns-ai-provider-new"]}
    assert set(result) == {BATCH, FRESH}                                   # the provider it always used is not new
    assert result[BATCH].severity.label == "low" and "already asked for OpenAI before: this is one more" in result[BATCH].description
    assert result[BATCH].raw == {"new": {"Anthropic": 1}, "before": ["OpenAI"], "history_days": 4, "workload_new": False}
    assert result[FRESH].severity.label == "low" and "The workload itself is new in these logs" in result[FRESH].description


def test_a_workload_that_starts_to_fetch_from_a_public_model_hub_is_a_supply_chain_finding():
    pulls = [query("huggingface.co", NOW - timedelta(hours=1)), query("cdn-lfs.huggingface.co", NOW - timedelta(hours=1))]
    result = found([*usual(), *pulls])
    (hub,) = result["dns-ai-model-hub-new"]
    assert hub.severity.label == "medium" and "Hugging Face Hub" in hub.title and "aisec scan model" in hub.remediation
    assert "asked 2 time(s) for cdn-lfs.huggingface.co, huggingface.co" in hub.evidence
    assert {"owasp-llm03", "atlas-aml.t0010.003"} <= set(hub.tags)
    assert "dns-ai-provider-new" not in result                             # a hub is not a provider


def test_too_little_history_is_said_and_nothing_is_called_new():
    result = found([*usual(days=2), query("api.openai.com", NOW)])
    (said,) = result["not-tested:dns-history"]
    assert said.severity.label == "info" and "3 days of them are needed" in said.description
    assert "dns-ai-provider-new" not in result and "dns-ai-provider-queried" in result
    # with no model provider in the records there is nothing to compare, and nothing is said
    assert found(usual(days=1)) == {}


# ---------------------------------------------------------------- the list of names
def test_the_checked_names_and_their_forms():
    table = ai_providers.load()
    assert not table.refreshed and len(table) > 250
    same = {"api.openai.com.": "OpenAI", "API.Anthropic.com": "Anthropic", "api.eu.mistral.ai": "Mistral AI",
            "bedrock-runtime-fips.us-west-2.amazonaws.com": "Amazon Bedrock", "bedrock.eu-west-1.amazonaws.com": "Amazon Bedrock",
            "myresource.openai.azure.com": "Azure OpenAI", "us-central1-aiplatform.googleapis.com": "Google Vertex AI",
            "aiplatform.europe-west4.rep.googleapis.com": "Google Vertex AI", "router.huggingface.co": "Hugging Face Inference Providers",
            "cdn-lfs.huggingface.co": "Hugging Face Hub", "hf.co": "Hugging Face Hub", "registry.ollama.ai": "Ollama registry"}
    for name, provider in same.items():
        assert table.match(name).name == provider, name
    assert table.match("huggingface.co").kind == "hub" and table.match("router.huggingface.co").kind == "provider"
    # a name that only looks like one, and the other services of the same clouds, are not taken
    for name in ("api.openai.com.example.org", "evil-huggingface.co", "nothf.co", "a.b.openai.azure.com",
                 "s3.us-east-1.amazonaws.com", "bedrock.example.amazonaws.com.evil.test", "storage.googleapis.com"):
        assert table.match(name) is None, name


def test_every_checked_name_says_where_it_was_read():
    import yaml

    doc = yaml.safe_load(ai_providers.BASELINE.read_text())
    entries = doc["providers"] + doc["hubs"]
    assert len(entries) >= 15
    for entry in entries:
        assert entry["hosts"] and str(entry["source"]).startswith("https://"), entry["name"]


def test_the_public_database_is_read_without_the_addresses_that_are_not_a_provider_s():
    doc = {"deepseek": {"name": "DeepSeek", "api": "https://api.deepseek.com"},
           "acme": {"id": "acme", "api": "https://Inference.Example.AI:8443/v1/"},
           "openai": {"name": "OpenAI"},                                                      # no address: left out
           "databricks": {"name": "Databricks", "api": "https://${DATABRICKS_HOST}/serving-endpoints"},
           "cloudflare": {"name": "Cloudflare", "api": "https://api.cloudflare.com/client/v4/accounts/${ID}/ai/v1"},
           "local": {"name": "LM Studio", "api": "http://127.0.0.1:1337/v1"}, "box": {"name": "Box", "api": "http://localhost/v1"}}
    assert feeds.parse_models_dev(doc) == {"api.deepseek.com": "DeepSeek", "inference.example.ai": "acme"}
    with pytest.raises(ValueError):
        feeds.parse_models_dev({"openai": {"name": "OpenAI"}})


class _Resp:
    def __init__(self, doc):
        self._doc = doc

    def json(self):
        return self._doc


def test_the_intelligence_run_refreshes_the_list_and_the_reader_uses_it(tmp_path, monkeypatch):
    doc = {"newcomer": {"name": "Newcomer", "api": "https://api.newcomer.example.ai/v1"}}
    monkeypatch.setattr(feeds, "_get", lambda url, timeout, **kw: _Resp(doc))
    assert feeds.update_ai_providers(tmp_path) == {"hosts": 1, "new": [], "first_time": True}
    doc["second"] = {"name": "Second", "api": "https://api.second.example.ai"}
    assert feeds.update_ai_providers(tmp_path) == {"hosts": 2, "new": ["api.second.example.ai"], "first_time": False}
    table = ai_providers.load(tmp_path)
    assert table.refreshed and table.match("api.newcomer.example.ai").name == "Newcomer"
    assert table.match("api.openai.com").name == "OpenAI"                 # the names checked by hand are always there
    assert table.match("api.deepseek.com") is None                         # the shipped copy is replaced, not added to
    monkeypatch.setenv("AISEC_INTEL_DIR", str(tmp_path))
    assert "Newcomer" in found([query("api.newcomer.example.ai")])["dns-ai-provider-queried"][0].evidence

    # a download that fails keeps the list of the day before, and says so
    def down(url, timeout, **kw):
        raise feeds.requests.ConnectionError("no route")

    monkeypatch.setattr(feeds, "_get", down)
    assert feeds.update_ai_providers(tmp_path) == {"hosts": -1, "new": [], "first_time": False}
    assert ai_providers.load(tmp_path).match("api.second.example.ai").name == "Second"


# ---------------------------------------------------------------- Google Cloud and Azure (#529)
GCP = json.loads((FIXTURES / "dns-query-logs" / "gcp-entry.json").read_text())
AZURE = json.loads((FIXTURES / "dns-query-logs" / "azure-row.json").read_text())
VM, PEER = "chat-app-1", "batch-7"


def gcp(name: str, when: datetime = NOW, vm: str = VM, **fields) -> dict:
    out = copy.deepcopy(GCP)
    out["timestamp"] = when.strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
    out["jsonPayload"].update(queryName=name + ".", vmInstanceName=vm, **fields)
    return out


def azure(name: str, when: datetime = NOW, address: str = "10.40.40.4", **columns) -> dict:
    out = copy.deepcopy(AZURE)
    out.update(QueryName=name + ".", TimeGenerated=when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), SourceIpAddress=address, **columns)
    return out


def test_the_three_clouds_records_are_each_recognised_and_none_is_taken_for_another():
    for record, cloud in ((EXAMPLE, "aws"), (GCP, "gcp"), (AZURE, "azure")):
        assert dns_query_logs._event(record)["cloud"] == cloud
        assert dns_query_logs.detect([record]) and ingest.detect_format([record]) == "dns-query-log"
        assert not cloudtrail.detect([record]) and not bedrock_logs.detect([record])
    # Google's page does not say where an entry carries the fields: under jsonPayload, or beside the entry's own
    flat = {"timestamp": GCP["timestamp"], "resource": GCP["resource"], **GCP["jsonPayload"]}
    assert dns_query_logs._event(flat)["source"] == VM
    # what only looks like one is not taken
    for other in ({"jsonPayload": {"queryName": "x."}}, {"QueryName": "x.", "TimeGenerated": "2026-12-20T11:00:00Z"},
                  {"timestamp": "2026-12-20T11:00:00Z", "jsonPayload": {"message": "queryName"}}, "queryName"):
        assert dns_query_logs._event(other) is None, other


def test_google_cloud_entries_give_the_same_findings_with_the_instance_and_its_project():
    history = [gcp("internal.example.com", NOW - timedelta(days=d, hours=h)) for d in range(1, 6) for h in (1, 9)]
    started = [gcp("api.openai.com", NOW - timedelta(hours=h)) for h in range(2)]
    peer = [gcp("huggingface.co", NOW - timedelta(days=d), PEER) for d in range(1, 6)]
    result = found([*history, *started, *peer])
    (inventory,) = result["dns-ai-provider-queried"]
    assert inventory.cloud == "gcp" and inventory.resource == "default" and inventory.location == "my-project"
    assert set(inventory.tags) >= {"gcp", "dns", "cloud-logs"} and inventory.references == [dns_query_logs.DOCS["gcp"]]
    (new,) = result["dns-ai-provider-new"]
    assert new.severity.label == "medium" and new.resource == VM and new.cloud == "gcp"
    assert new.evidence.startswith(f"{VM} (10.128.0.7) asked 2 time(s) for api.openai.com in the last day")
    assert "dns-ai-model-hub-new" not in result                    # the hub was asked for every day: not new
    # a query that came from the internet to a public zone is not a workload of the network asking
    outside = [gcp("api.openai.com", NOW, "", source_type="internet", sourceIP="203.0.113.50")]
    assert found(outside) == {}


def test_azure_rows_give_the_same_findings_and_what_the_dns_security_policy_did():
    history = [azure("internal.example.com", NOW - timedelta(days=d, hours=h)) for d in range(1, 6) for h in (1, 9)]
    started = [azure("api.anthropic.com", NOW - timedelta(hours=1))]
    blocked = [azure("api.deepseek.com", NOW, "10.40.40.9", ResolverPolicyRuleAction="Block"),
               azure("api.deepseek.com", NOW, "10.40.40.9", ResolverPolicyRuleAction="Block"),
               azure("tracker.example.com", NOW, "10.40.40.8", ResolverPolicyRuleAction="Alert"),
               azure("internal.example.com", NOW, "10.40.40.7", ResolverPolicyRuleAction="Allow")]
    result = found([*history, *started, *blocked])
    (new,) = [f for f in result["dns-ai-provider-new"] if f.resource == "10.40.40.4"]
    assert new.severity.label == "medium" and new.cloud == "azure" and new.location == "my-vnet"
    assert new.references[0] == dns_query_logs.DOCS["azure"] and "azure" in new.tags
    by_source = {f.resource: f for f in result["dns-firewall-blocked"]}
    assert set(by_source) == {"10.40.40.9", "10.40.40.8"}           # an allowed query is not a match to report
    assert by_source["10.40.40.9"].severity.label == "medium" and by_source["10.40.40.8"].severity.label == "low"
    assert by_source["10.40.40.9"].title == "The DNS security policy matched 2 query(ies) of a workload (10.40.40.9)"
    assert by_source["10.40.40.9"].evidence == "10.40.40.9: 2 BLOCK; names: api.deepseek.com; model providers among them: DeepSeek"
    (inventory,) = result["dns-ai-provider-queried"]
    assert inventory.resource == "my-vnet" and inventory.location == "00000000-0000-0000-0000-000000000000"
