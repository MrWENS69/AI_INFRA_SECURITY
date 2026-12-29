"""aisec recon litellm: the answers recorded on three LiteLLM 1.115.1 gateways (set wrong on purpose, set as LiteLLM
advises, and without a database) and on a 1.79.3, read with the key of an account that only reads; the rules, and what is kept."""
import copy
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.intel import versions
from aisec.collectors.litellm import posture
from aisec.ingest import detect_format, litellm_posture

SERVER = "https://llm.example.com"
KEY = "sk-" + "aB3xY7qLm9Z" * 3
RECORDED = json.loads((FIXTURES / "litellm" / "answers-1.115.json").read_text(encoding="utf-8")) \
    | json.loads((FIXTURES / "litellm" / "answers-1.79.json").read_text(encoding="utf-8"))
KEYS = next(p for p in RECORDED["wrong"]["account"] if p.startswith("/key/list"))
SETTINGS = next(p for p in RECORDED["wrong"]["account"] if p.startswith("/config/list"))
ROUTES, MODELS = "/config/pass_through_endpoint", "/model/info"
CONFIG = """
model_list:
  - model_name: movable
    litellm_params: {model: openai/gpt, api_base: "http://models:8000/v1", api_key: os.environ/PROVIDER_KEY, configurable_clientside_auth_params: [api_base]}
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
  database_url: os.environ/DATABASE_URL
"""


def fake(gateway, who, changes=None):
    answers = RECORDED[gateway][who] | (changes or {})
    return lambda url: tuple(answers.get(url.removeprefix(SERVER), (404, None, None)))


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("LITELLM_PROXY_API_KEY", KEY)


@pytest.fixture
def config(tmp_path):
    def write(text=CONFIG):
        path = tmp_path / "config.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)
    return write


def read(gateway="wrong", changes=None, outside=None, file=None):
    return posture.collect(SERVER, config=file, fetch=fake(gateway, "account", changes), stranger=fake(gateway, "stranger", outside))


def of(inv):
    return {f.rule_id.removeprefix("litellm-"): f.severity.label for f in litellm_posture.parse(inv)}


def said(inv, rule):
    [text] = [f.description for f in litellm_posture.parse(inv) if f.rule_id == f"litellm-{rule}"]
    return text


def changed(gateway, path, change):
    """The recorded answer of ``path``, changed by a function."""
    answer = copy.deepcopy(RECORDED[gateway]["account"][path])
    change(answer[1])
    return {path: answer}


LAB = {"metrics-open": "medium", "docs-open": "low", "route-open": "high", "caller-sets-something": "medium", "new-account-admin": "high",
       "shared-login": "medium", "admin-key-without-end": "medium", "key-without-end": "low", "key-without-budget": "low",
       "provider-not-checked": "high", "tools-for-every-key": "low", "prompts-kept": "low", "posture-unreadable": "info"}


def test_the_gateway_set_wrong():
    inv = read()
    assert detect_format(inv) == "litellm-posture" and inv["instance"] == {"software": "litellm", "version": "1.115.1"}
    assert of(inv) == LAB
    [route] = [f for f in litellm_posture.parse(inv) if f.rule_id == "litellm-route-open"]
    assert route.location == "llm.example.com/routes/open-provider" and "with your key for it" in route.description     # not /closed-provider
    assert "the addresses they call from" in said(inv, "metrics-open") and "boss" in said(inv, "admin-key-without-end")
    ordinary = said(inv, "key-without-end")
    assert "team-key" in ordinary and "reader" in ordinary and "boss" not in ordinary and "ends" not in ordinary.split(": whoever")[0].split(", ")
    assert "plain-http (http://models.example.com/v1)" in said(inv, "provider-not-checked")
    assert "certificate: unchecked" in said(inv, "provider-not-checked") and "models:8000" not in said(inv, "provider-not-checked")
    assert said(inv, "tools-for-every-key").startswith("notes: ") and "allow_client_side_credentials" in said(inv, "posture-unreadable")


def test_the_gateway_set_as_litellm_advises(config):
    assert of(read("right", file=config(CONFIG.replace(", configurable_clientside_auth_params: [api_base]", "")))) == {}
    assert of(read("right")) == {"posture-unreadable": "info"}


def test_no_database(config):
    inv = read("no_database")
    assert inv["database"] is False and of(inv) == {"docs-open": "low", "one-key": "medium", "posture-unreadable": "info"}
    assert "routes to a provider, general settings" in said(inv, "posture-unreadable")
    text = CONFIG + '  pass_through_endpoints: [{path: /plain, target: "http://models:8000/v1", auth: false}, {path: /asked, target: "http://models:8000/v1"}]\n'
    inv = read("no_database", file=config(text))
    assert of(inv)["route-open"] == "medium" and "It adds no key of yours" in said(inv, "route-open") and "posture-unreadable" not in of(inv)
    assert [r["asks_for_a_key"] for r in inv["routes"]] == [False, True]        # measured: a key is asked for when nothing is said


def older(version):
    """What an older gateway answers, as measured on 1.80.0: its version to anybody, and no page of details."""
    ready = copy.deepcopy(RECORDED["wrong"]["stranger"]["/health/readiness"])
    ready[1] |= {"litellm_version": version, "db": "connected"}
    return ({"/health/readiness/details": (404, None, None)}, {"/health/readiness": ready, "/openapi.json": (404, None, None)})


@pytest.mark.parametrize("version, open_to_all", [("1.80.0", True), ("1.83.14", True), ("1.84.0", False), ("1.115.1", False)])
def test_a_route_of_which_nothing_is_said(config, version, open_to_all):
    """Open to a stranger before 1.84.0 (measured on 1.80.0: the request reaches the provider with the key of the owner)."""
    text = CONFIG + "  pass_through_endpoints: [{path: /plain, target: 'http://models:8000/v1', headers: {Authorization: 'bearer os.environ/PROVIDER_KEY'}}]\n"
    changes, outside = older(version)
    inv = read("right", changes, outside, config(text))
    assert inv["instance"]["version"] == version and (of(inv).get("route-open") == "high") is open_to_all
    if open_to_all or version == "1.84.0":
        assert of(inv)["shared-login"] == "medium"              # no setting refuses it before 1.102.0
    else:
        assert "a password shared by all: the gateway does not say it" in said(inv, "posture-unreadable")


def test_a_route_of_a_gateway_that_does_not_say_its_version(config):
    changes, outside = older("")
    text = CONFIG + "  pass_through_endpoints: [{path: /plain, target: 'http://models:8000/v1'}, {path: /open, target: 'http://models:8000/v1', auth: false}]\n"
    inv = read("right", changes, outside, config(text))
    assert [f.location.rpartition("/")[2] for f in litellm_posture.parse(inv) if f.rule_id == "litellm-route-open"] == ["open"]
    assert "whether the route /plain asks for a key" in said(inv, "posture-unreadable") and inv["instance"] == {}


def test_the_routes_an_older_gateway_does_not_show():
    for version, hidden in (("1.81.10", True), ("1.81.11", False)):
        assert ("the routes to a provider that are written there" in said(read("right", *older(version)), "posture-unreadable")) is hidden


def test_no_master_key():
    """Measured on a gateway without one: the models, and the making of a key, for whoever asks."""
    models = RECORDED["wrong"]["account"]["/v1/models"]
    inv = read(outside={"/v1/models": models})
    assert of(inv)["no-key"] == "critical" and "movable" in said(inv, "no-key")
    assert "one-key" not in of(read("no_database", outside={"/v1/models": models}))


def test_without_a_key(monkeypatch):
    monkeypatch.delenv("LITELLM_PROXY_API_KEY")
    inv = read()
    assert of(inv) == {"metrics-open": "medium", "docs-open": "low", "posture-unreadable": "info"} and not inv["account"]
    assert inv["instance"]["version"] == "1.115.1" and "no key in LITELLM_PROXY_API_KEY" in said(inv, "posture-unreadable")


def test_a_key_that_may_not_read_the_settings():
    refused = {p: (401, None, None) for p in RECORDED["wrong"]["account"] if p not in ("/v1/models", MODELS)}
    inv = read(changes=refused)
    assert "/key/list: HTTP 401" in inv["unreadable"] and "/get/internal_user_settings: HTTP 401" in inv["unreadable"]
    assert "caller-sets-something" in of(inv) and "new-account-admin" not in of(inv)


@pytest.mark.parametrize("params, found", [
    ("[api_base]", "caller-sets-address"), ("[base_url]", "caller-sets-address"), ("[api_key]", None), ("[model_id]", None),
    ("[{api_base: '^https://models[.]example[.]com/v1$'}]", None)])
def test_what_a_caller_may_replace(config, params, found):
    """The gateway answers with asterisks: the file says it."""
    inv = read("right", file=config(CONFIG.replace("[api_base]", params)))
    assert set(of(inv)) == ({found} if found else set())


def test_a_caller_of_any_model_may_replace_the_address(config):
    inv = read(file=config(CONFIG + "  allow_client_side_credentials: true\n"))
    assert "for every model" in said(inv, "caller-sets-address") and "caller-sets-something" not in of(inv)
    assert "posture-unreadable" not in of(inv)


def test_any_key_when_the_database_is_down(config):
    assert of(read("right", file=config(CONFIG.replace(", configurable_clientside_auth_params: [api_base]", "")
                                        + "  allow_requests_on_db_unavailable: true\n"))) == {"open-without-database": "medium"}


def test_keys_written_in_the_configuration(config, tmp_path):
    text = CONFIG.replace("os.environ/PROVIDER_KEY", KEY).replace("os.environ/LITELLM_MASTER_KEY", "sk-1234").replace(
        "os.environ/DATABASE_URL", "postgresql://llm:" + "not-a-real-one" + "@db/llm").replace("[api_base]", "[api_key]")
    text += "  pass_through_endpoints: [{path: /rerank, target: 'https://models.example.com', headers: {Authorization: 'bearer " + KEY + "'}}]\n"
    inv = read("right", file=config(text))
    assert of(inv) == {"key-written": "high"}
    assert inv["written"] == ["model_list.movable.litellm_params.api_key", "general_settings.master_key", "general_settings.database_url",
                              "general_settings.pass_through_endpoints./rerank.headers.Authorization"]
    assert KEY not in json.dumps(inv) and "not-a-real-one" not in json.dumps(inv) and "sk-1234" not in json.dumps(inv)


@pytest.mark.parametrize("name, value, holds", [
    ("api_key", "none", False), ("api_key", "fake-key", False), ("api_key", "os.environ/AZURE_KEY", False), ("api_key", "0f3c" * 8, True),
    ("LANGFUSE_SECRET_KEY", "a1b2" * 5, True), ("X-Api-Key", "0f3c" * 8, True), ("master_key", "sk-1234", True), ("auth_type", "bearer_token_2_of_the_team", False),
    ("custom_auth", "custom_auth_v2.user_custom_auth", False), ("aws_region_name", "us-east-1-and-us-west-2", False), ("api_key", 5, False)])
def test_what_holds_a_key(name, value, holds):
    assert posture.is_written(name, value) is holds


def test_a_key_written_in_a_route_the_gateway_shows():
    def write(body):
        body["endpoints"][0]["headers"] = {"Authorization": f"Bearer {KEY}", "X-Team": "web"}
    inv = read("right", changed("right", ROUTES, write))
    assert "/closed-provider (Authorization)" in said(inv, "key-written") and KEY not in json.dumps(inv)


def test_budgets_and_ends():
    """The budget of a key is its own, or the one of its team; when it has no team, the one of its user."""
    def bounded(body):
        for k in body["keys"]:
            k["expires"], k["max_budget"] = "2027-01-01T00:00:00Z", None
        body["keys"] = [k | {"user": {"max_budget": 5.0}} for k in body["keys"]]
    assert "team-key: neither" in said(read(changes=changed("wrong", KEYS, bounded)), "key-without-budget")
    teams = next(p for p in RECORDED["wrong"]["account"] if p.startswith("/team/list"))
    paid = changed("wrong", KEYS, bounded) | {teams: (200, [{"team_id": "web", "max_budget": 0}], None)}
    assert not {"key-without-budget", "key-without-end", "admin-key-without-end"} & set(of(read(changes=paid)))
    blocked = changed("wrong", KEYS, lambda body: [k.update(blocked=True) for k in body["keys"]])
    assert not {"key-without-budget", "key-without-end", "admin-key-without-end"} & set(of(read(changes=blocked)))


def test_every_page_of_the_keys():
    one = RECORDED["wrong"]["account"][KEYS][1]
    pages = {KEYS: (200, one | {"total_pages": 2}, None), KEYS.replace("&page=1", "&page=2"): (200, {"keys": [{"key_alias": "last"}], "total_pages": 2}, None)}
    assert "last" in said(read(changes=pages), "key-without-end")
    endless = {KEYS.replace("&page=1", f"&page={n}"): (200, {"keys": [{"key_alias": f"k{n}"}], "total_pages": 99}, None) for n in range(1, 100)}
    inv = read(changes=endless)
    assert len(inv["keys"]) == 10 and "/key/list: only the first 10 were read" in inv["unreadable"]


def test_who_a_new_account_is():
    path = "/get/internal_user_settings"
    for role, label in (("proxy_admin", "high"), ("proxy_admin_viewer", "medium"), ("internal_user", None), (None, None)):
        inv = read("right", {path: (200, {"values": {"user_role": role}}, None)})
        assert of(inv).get("new-account-admin") == label


def test_prompts_kept_for_a_time():
    def limited(body):
        body += [{"field_name": "maximum_spend_logs_retention_period", "field_value": "30d"}]
    assert "prompts-kept" not in of(read(changes=changed("wrong", SETTINGS, limited)))


@pytest.mark.parametrize("address, crosses", [
    ("http://models.example.com/v1", True), ("http://203.0.113.9:8000", True), ("https://models.example.com/v1", False), ("http://ollama:11434", False),
    ("http://10.0.0.4:8000", False), ("http://vllm.models.svc:8000", False), ("http://vllm.models.svc.cluster.local", False), ("http://[::1]:8000", False), ("", False)])
def test_what_leaves_the_network(address, crosses):
    assert litellm_posture.crosses_a_network(address) is crosses


def test_known_vulnerabilities_of_its_version():
    [service], unknown = versions.components([read("right")])
    assert service.purl == "pkg:pypi/litellm@1.115.1" and unknown == []


def test_what_is_refused(config, monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="did not answer as a LiteLLM gateway"):
        posture.collect(SERVER, fetch=lambda url: (404, None, None), stranger=lambda url: (404, None, None))
    with pytest.raises(ValueError, match="did not accept the key of LITELLM_PROXY_API_KEY"):
        read(changes={"/v1/models": (401, None, None)})
    with pytest.raises(ValueError, match="must be https"):
        posture.collect("http://llm.example.com")
    with pytest.raises(ValueError, match="takes the NAME"):
        posture.collect(SERVER, token_env=KEY)
    with pytest.raises(ValueError, match="is not the configuration file"):
        read(file=config("a: 1\n"))
    with pytest.raises(ValueError, match="could not be read"):
        read(file=str(tmp_path / "absent.yaml"))


def test_the_command(monkeypatch, tmp_path, capsys, config):
    monkeypatch.setattr(posture, "http_fetch", lambda token, *a, **k: fake("wrong", "account" if token else "stranger"))
    out = tmp_path / "litellm.json"
    assert main(["recon", "litellm", "--api", SERVER, "--config", config(), "--out", str(out)]) == 0
    shown = capsys.readouterr().out
    assert "7 key(s) read" in shown and "[high] llm.example.com: Who calls a model can have the provider's key sent to an address of their choice" in shown
    assert main(["run", "-i", str(out), "--kb", str(tmp_path / "kb.db"), "--out", str(tmp_path / "out")]) == 0
    assert main(["recon", "litellm", "--api", "http://llm.example.com"]) == 2


# the older versions (#727): what they do by themselves, and what they refuse to the account that only reads

TOOLS = CONFIG + """mcp_servers:
  payroll: {url: "https://payroll.example.com/mcp", transport: http}
  wiki: {url: "https://wiki.example.com/mcp", transport: http}
"""


def version(number):
    """The older gateway, as if it were of another version."""
    ready = copy.deepcopy(RECORDED["old"]["stranger"]["/health/readiness"])
    docs = copy.deepcopy(RECORDED["old"]["stranger"]["/openapi.json"])
    ready[1]["litellm_version"] = docs[1]["info"]["version"] = number
    return {"/health/readiness": ready, "/openapi.json": docs}


def advice(inv, rule):
    [text] = [f.remediation for f in litellm_posture.parse(inv) if f.rule_id == f"litellm-{rule}"]
    return text


def test_before_1_80_every_key_calls_every_tool(config):
    inv = read("old", file=config(TOOLS))
    assert of(inv)["tools-open"] == "medium" and "payroll, wiki" in said(inv, "tools-open")
    assert "tools-open" not in of(read("old", file=config()))                      # no MCP server, nothing to open
    assert "tools-open" not in of(read("old", outside=version("1.80.0"), file=config(TOOLS)))


def test_the_tools_that_an_older_gateway_does_not_show_are_named_as_not_read():
    missing = said(read("old"), "posture-unreadable")
    assert "before 1.80.0, every key calls them all" in missing and "/v1/mcp/server: HTTP 403" in missing
    assert "calls them all" not in said(read("old", outside=version("1.80.0")), "posture-unreadable")


def test_the_tools_written_in_the_file_are_read(config):
    inv = read("right", file=config(TOOLS.replace("payroll.example.com/mcp\", transport: http", "payroll.example.com/mcp\", allow_all_keys: true")))
    assert [t["name"] for t in inv["tools"]][:2] == ["payroll", "wiki"] and "payroll" in said(inv, "tools-for-every-key")


def test_a_password_shared_by_all_that_no_setting_refuses():
    inv = read("old")
    assert of(inv)["shared-login"] == "medium" and "1.102.0" in advice(inv, "shared-login")
    assert "password shared by all" not in said(inv, "posture-unreadable")
    assert "shared-login" in of(read("old", outside=version("1.101.6")))
    later = read("old", outside=version("1.102.0"))                                 # may refuse it, and did not say whether it does
    assert "shared-login" not in of(later) and "password shared by all" in said(later, "posture-unreadable")
    assert "1.102.0" not in advice(read("wrong"), "shared-login")


def test_a_key_that_comes_without_its_user_still_has_a_role():
    inv = read("old")
    assert {k["name"]: k["role"] for k in inv["keys"]} == {
        "admin-script": "proxy_admin", "reader": "proxy_admin_viewer", "for-one-model": "internal_user"}
    assert of(inv)["admin-key-without-end"] == "medium" and "admin-script" in said(inv, "admin-key-without-end")


def test_the_budget_of_a_user_counts_there_too():
    users = copy.deepcopy(RECORDED["old"]["account"]["/user/list?page_size=100&page=1"])
    for user in users[1]["users"]:
        user["max_budget"] = 10.0
    inv = read("old", {"/user/list?page_size=100&page=1": users})
    assert "key-without-budget" in of(read("old")) and "key-without-budget" not in of(inv)


def test_the_users_are_not_asked_for_when_the_keys_come_with_them():
    asked = []
    answers = fake("wrong", "account")
    posture.collect(SERVER, fetch=lambda url: asked.append(url) or answers(url), stranger=fake("wrong", "stranger"))
    assert not [url for url in asked if "/user/list" in url]


def test_the_advice_does_not_promise_that_the_role_reads_all_before_1_84():
    old, new = advice(read("old"), "posture-unreadable"), advice(read("wrong"), "posture-unreadable")
    assert "Before 1.84.0" in old and "reads everything" not in old
    assert "reads everything" in new and "1.84.0" not in new


def test_a_gateway_that_does_not_say_its_version_is_not_taken_for_an_old_one(config):
    inv = read("old", outside=version(""), file=config(TOOLS))
    assert inv["instance"] == {} and not {"tools-open", "shared-login"} & set(of(inv))
