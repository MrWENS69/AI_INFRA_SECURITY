"""aisec recon open-webui: the answers recorded on three Open WebUI servers (set wrong on purpose, set as the hardening
guide advises, and an older version), read without a key and with the key of an administrator; the rules, the settings
that are only in the environment (--env), and what is kept."""
import copy
import json

import pytest
from conftest import FIXTURES

from aisec.collectors.intel import versions
from aisec.collectors.open_webui import posture
from aisec.ingest import detect_format, open_webui_posture

SERVER = "https://chat.example.com"
KEY = "sk-" + "aB3xY7qLm9Z" * 3
RECORDED = json.loads((FIXTURES / "open_webui" / "answers.json").read_text(encoding="utf-8"))
FOREIGN = "https://probe.example.net"


def fake(server, where, changes=None):
    answers = {k: v for k, v in RECORDED[server][where].items()}
    answers.update(changes or {})
    return lambda url: tuple((answers.get(url.removeprefix(SERVER)) or (404, None))[:2]) + (None,)


def cors_of(server, changes=None):
    data = RECORDED[server]["cors"] | (changes or {})
    return lambda: {"acao": data["acao"], "acac": data["acac"], "origin": FOREIGN}


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("OPEN_WEBUI_API_KEY", KEY)


def read(server="wrong", account=None, stranger=None, cors=None, env=None):
    return posture.collect(SERVER, env_file=env, fetch=fake(server, "account", account),
                           stranger=fake(server, "stranger", stranger), cors=cors or cors_of(server))


def of(inv):
    return {f.rule_id.removeprefix("open-webui-"): f.severity.label for f in open_webui_posture.parse(inv)}


def said(inv, rule):
    [text] = [f.description for f in open_webui_posture.parse(inv) if f.rule_id == f"open-webui-{rule}"]
    return text


def changed(server, where, path, change):
    answer = copy.deepcopy(RECORDED[server][where][path])
    change(answer[1])
    return {path: answer}


@pytest.fixture
def env(tmp_path):
    def write(text):
        p = tmp_path / "server.env"
        p.write_text(text, encoding="utf-8")
        return str(p)
    return write


LAB = {"cors-open": "low", "signup-open": "medium", "users-run-code": "high", "users-make-keys": "low",
       "code-jupyter": "high", "ldap-no-tls": "high", "provider-not-checked": "high", "posture-unreadable": "info"}
GOOD = "WEBUI_SECRET_KEY=not-kept\nAUDIT_LOG_LEVEL=METADATA\nWEBUI_SESSION_COOKIE_SECURE=true\n"


def as_version(server, number):
    return changed(server, "stranger", "/api/config", lambda c: c.update(version=number))


def test_the_server_set_wrong():
    inv = read()
    assert detect_format(inv) == "open-webui-posture"
    assert inv["instance"] == {"software": "open-webui", "version": "0.14.3"} and inv["account"] is True
    assert of(inv) == LAB


def test_the_server_set_as_the_guide_advises_gives_nothing():
    # only the coverage note, because no copy of the environment was given
    inv = read("right")
    assert [f.rule_id for f in open_webui_posture.parse(inv)] == ["open-webui-posture-unreadable"]


def test_the_server_set_as_the_guide_advises_with_its_environment(env):
    good = env(GOOD)
    assert open_webui_posture.parse(read("right", env=good)) == []


def test_the_older_version():
    inv = read("old")
    assert inv["instance"] == {"software": "open-webui", "version": "0.6.30"}
    # before 0.9.0 the passthrough cannot be turned off: seen on the lab, where an ordinary account used the provider's key
    assert of(inv) == {"cors-credentials": "medium", "users-run-code": "high", "openai-passthrough": "high",
                       "posture-unreadable": "info"}
    assert "always passes" in said(inv, "openai-passthrough")
    assert any("SSO" in u for u in inv["unreadable"])


# ---------------------------------------------------------------- what a stranger is told
def test_auth_off_is_critical():
    inv = read("wrong", stranger=changed("wrong", "stranger", "/api/config",
                                          lambda c: c["features"].update(auth=False)))
    assert of(inv)["no-auth"] == "critical" and "no-auth" in of(inv)
    assert "first-visitor-admin" not in of(inv)              # not both at once


def test_first_visitor_admin_is_critical():
    inv = read("wrong", stranger=changed("wrong", "stranger", "/api/config", lambda c: c.update(onboarding=True)))
    assert of(inv)["first-visitor-admin"] == "critical"


def test_a_trusted_header_signs_in():
    inv = read("wrong", stranger=changed("wrong", "stranger", "/api/config",
                                         lambda c: c["features"].update(auth_trusted_header=True)))
    assert of(inv)["trusted-header"] == "high"
    assert "written by hand" in said(inv, "trusted-header")


def test_cors_star_without_credentials_is_low():
    assert of(read("wrong"))["cors-open"] == "low"


def test_cors_reflected_with_credentials_is_medium():
    assert of(read("old"))["cors-credentials"] == "medium"
    text = said(read("old"), "cors-credentials")
    assert "another port of this host" in text and "foreign site does too when" in text


def test_cors_with_a_cookie_that_goes_everywhere_is_high(env):
    inv = read("old", env=env("WEBUI_SESSION_COOKIE_SAME_SITE=none\n"))
    assert of(inv)["cors-credentials"] == "high" and "a page on any site" in said(inv, "cors-credentials")


def test_cors_that_could_not_be_asked_is_said():
    inv = read("wrong", cors=lambda: {"error": "ReadTimeout"})
    assert "cors-open" not in of(inv)
    assert "what a page of another address may read (ReadTimeout)" in inv["unreadable"]


def test_cors_refused_for_a_foreign_origin_is_no_finding():
    inv = read("wrong", cors=cors_of("wrong", {"acao": None}))
    assert "cors-open" not in of(inv) and "cors-credentials" not in of(inv)


# ---------------------------------------------------------------- accounts
def test_default_role_admin_is_high():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config",
                                        lambda c: c.update(DEFAULT_USER_ROLE="admin")))
    assert of(inv)["new-account-admin"] == "high" and "signup-open" not in of(inv)


def test_default_role_pending_is_no_signup_finding():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config",
                                        lambda c: c.update(DEFAULT_USER_ROLE="pending")))
    assert "signup-open" not in of(inv) and "new-account-admin" not in of(inv)


def test_signup_closed_is_no_finding():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config",
                                        lambda c: c.update(ENABLE_SIGNUP=False)))
    assert "signup-open" not in of(inv)


# ---------------------------------------------------------------- ordinary users
def test_workspace_tools_is_code_on_the_server():
    assert of(read("wrong"))["users-run-code"] == "high"
    assert "runs with the rights of the Open WebUI process" in said(read("wrong"), "users-run-code")


def test_no_tools_permission_is_no_finding():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/users/default/permissions",
                                        lambda c: c["workspace"].update(tools=False, tools_import=False)))
    # the lab also gives the permission to a group: less serious, the members were chosen
    assert "users-run-code" not in of(inv) and of(inv)["group-runs-code"] == "medium"
    assert "builders (0 member(s))" in said(inv, "group-runs-code")


def test_tools_switched_off_are_no_finding(env):
    assert "ENABLE_PLUGINS is false" in said(read("wrong"), "users-run-code")          # not known without --env
    for line in ("ENABLE_PLUGINS=false", "ENABLE_TOOLS=false", "ENABLE_TOOLS=1"):
        assert not {"users-run-code", "group-runs-code"} & set(of(read("wrong", env=env(line + "\n"))))
    assert "which was not read" not in said(read("wrong", env=env("ENABLE_SIGNUP=false\n")), "users-run-code")
    # a session, unlike an API key, is told by the server itself
    seen = changed("wrong", "account", "/api/config", lambda c: c["features"].update(enable_plugins=True, enable_tools=False))
    assert "users-run-code" not in of(read("wrong", account=seen))
    # 0.6.30 has no such switch: the variable does nothing
    assert "users-run-code" in of(read("old", env=env("ENABLE_PLUGINS=false\n")))


# ---------------------------------------------------------------- code execution
def test_jupyter_without_a_token_is_high():
    assert of(read("wrong"))["code-jupyter"] == "high"


def test_jupyter_with_a_token_is_medium():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/configs/code_execution",
                                        lambda c: c.update(CODE_EXECUTION_JUPYTER_AUTH="token", CODE_EXECUTION_JUPYTER_AUTH_TOKEN="a-token")))
    assert of(inv)["code-jupyter"] == "medium"


def test_a_jupyter_token_that_is_set_but_not_sent_protects_nothing():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/configs/code_execution",
                                        lambda c: c.update(CODE_EXECUTION_JUPYTER_AUTH="", CODE_EXECUTION_JUPYTER_AUTH_TOKEN="a-token")))
    assert of(inv)["code-jupyter"] == "high"


def test_jupyter_for_the_code_interpreter_only():
    inv = read("right", account=changed("right", "account", "/api/v1/configs/code_execution", lambda c: c.update(
        ENABLE_CODE_INTERPRETER=True, CODE_INTERPRETER_ENGINE="jupyter",
        CODE_INTERPRETER_JUPYTER_URL="http://me:hunter2@jupyter:8888/lab?token=abcdef")))
    assert of(inv)["code-jupyter"] == "high" and "code interpreter sends it to http://jupyter:8888/lab" in said(inv, "code-jupyter")
    assert "hunter2" not in json.dumps(inv) and "abcdef" not in json.dumps(inv)


def test_pyodide_is_no_finding():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/configs/code_execution",
                                        lambda c: c.update(CODE_EXECUTION_ENGINE="pyodide")))
    assert "code-jupyter" not in of(inv)


# ---------------------------------------------------------------- LDAP and SSO
def test_ldap_without_tls_is_high():
    assert of(read("wrong"))["ldap-no-tls"] == "high"


def test_ldap_tls_without_cert_check_is_medium():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config/ldap/server",
                                        lambda c: c.update(use_tls=True, validate_cert=False)))
    assert of(inv)["ldap-no-cert-check"] == "medium" and "ldap-no-tls" not in of(inv)


def test_ldap_on_the_same_machine_is_no_finding():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config/ldap/server",
                                        lambda c: c.update(host="localhost")))
    assert "ldap-no-tls" not in of(inv)


def test_oauth_merge_by_email_is_medium():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config/oauth",
                                        lambda c: c.update(ENABLE_OAUTH=True, OAUTH_MERGE_ACCOUNTS_BY_EMAIL=True)))
    assert of(inv)["oauth-merge"] == "medium"


# ---------------------------------------------------------------- providers, Ollama, tool servers
def test_every_address_the_server_calls_is_read():
    text = said(read("wrong"), "provider-not-checked")
    assert "http://ollama.example.com:11434 (Ollama)" in text and "http://tools.example.com/mcp (tool server)" in text
    assert "http://models:8000" not in text                                            # inside, no dot


def test_what_is_turned_off_is_not_called():
    off = (changed("wrong", "account", "/ollama/config", lambda c: c.update(ENABLE_OLLAMA_API=False))
           | changed("wrong", "account", "/api/v1/configs/tool_servers",
                     lambda c: c["TOOL_SERVER_CONNECTIONS"][0]["config"].update(enable=False)))
    assert "provider-not-checked" not in of(read("wrong", account=off))


# ---------------------------------------------------------------- settings only in the environment
def test_env_adds_passthrough_and_ssrf(env):
    e = env("ENABLE_OPENAI_API_PASSTHROUGH=True\nENABLE_LOCAL_WEB_FETCH=true\nBYPASS_MODEL_ACCESS_CONTROL=true\n"
            "AUDIT_LOG_LEVEL=\nAIOHTTP_CLIENT_SESSION_SSL=false\n")
    o = of(read("right", env=e))
    assert o["openai-passthrough"] == "high" and o["local-web-fetch"] == "high"
    assert o["bypass-model-access"] == "medium" and o["audit-off"] == "low"
    assert o["provider-not-checked"] == "high"


def test_a_switch_is_on_for_true_only(env):
    # as the server reads it, seen on the lab: "1" leaves the passthrough off, and turns the check of REQUESTS_VERIFY off
    inv = read("right", env=env(GOOD + "ENABLE_OPENAI_API_PASSTHROUGH=1\nENABLE_LOCAL_WEB_FETCH=yes\nREQUESTS_VERIFY=1\n"))
    assert of(inv) == {"provider-not-checked": "medium"} and "REQUESTS_VERIFY" in said(inv, "provider-not-checked")


@pytest.mark.parametrize("server, line, unchecked", [
    ("right", "AIOHTTP_CLIENT_SESSION_SSL=/etc/ssl/own-ca.pem", False),                # a file of authorities, since 0.10.0
    ("old", "AIOHTTP_CLIENT_SESSION_SSL=/etc/ssl/own-ca.pem", True),                   # before, it turned the check off
    ("right", "AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL=False", True),
    ("right", "AIOHTTP_CLIENT_SESSION_SSL=0", False),
    ("old", "REQUESTS_VERIFY=false", False)])                                          # does not exist there
def test_the_certificate_variables_as_each_version_reads_them(env, server, line, unchecked):
    assert ("provider-not-checked" in of(read(server, env=env(line + "\n")))) is unchecked


def test_the_name_of_local_web_fetch_changed(env):
    both = env("ENABLE_LOCAL_WEB_FETCH=false\nENABLE_RAG_LOCAL_WEB_FETCH=true\n")
    assert "local-web-fetch" not in of(read("right", env=both)) and "local-web-fetch" in of(read("old", env=both))
    assert "local-web-fetch" in of(read("right", env=env("ENABLE_RAG_LOCAL_WEB_FETCH=true\n")))
    assert "local-web-fetch" not in of(read("old", env=env("ENABLE_LOCAL_WEB_FETCH=true\n")))


def test_the_metadata_service_is_refused_since_0_6_37(env):
    e = env("ENABLE_RAG_LOCAL_WEB_FETCH=true\n")
    assert "stay refused" in said(read("right", env=e), "local-web-fetch")
    assert "does not refuse the addresses of cloud metadata" in said(read("old", env=e), "local-web-fetch")
    assert "stay refused" in said(read("old", stranger=as_version("old", "0.6.37"), env=e), "local-web-fetch")


def test_a_variable_that_is_not_there_is_at_its_default(env):
    o = of(read("right", env=env("WEBUI_SECRET_KEY=not-kept\n")))
    assert o == {"audit-off": "low", "cookie-not-secure": "low"}                       # served over https://
    assert "cookie-not-secure" not in of(read("right", env=env("WEBUI_AUTH_COOKIE_SECURE=true\n")))


def test_env_with_everything_off_adds_nothing(env):
    o = of(read("wrong", env=env(GOOD + "ENABLE_OPENAI_API_PASSTHROUGH=false\nBYPASS_MODEL_ACCESS_CONTROL=false\n")))
    assert set(LAB) - set(o) == {"posture-unreadable"} and not set(o) - set(LAB)


def test_the_role_of_the_environment_only_when_nothing_is_saved_over_it(monkeypatch, env):
    monkeypatch.delenv("OPEN_WEBUI_API_KEY")

    def without_key(text):
        return posture.collect(SERVER, env_file=env(text), stranger=fake("wrong", "stranger"), cors=cors_of("wrong"))
    inv = without_key("DEFAULT_USER_ROLE=pending\n")                                   # a page of the server may say another
    assert "was not read" in said(inv, "signup-open")
    assert "signup-open" not in of(without_key("DEFAULT_USER_ROLE=pending\nENABLE_PERSISTENT_CONFIG=false\n"))
    assert of(without_key("DEFAULT_USER_ROLE=admin\nENABLE_PERSISTENT_CONFIG=false\n"))["new-account-admin"] == "high"


def test_env_that_is_not_an_open_webui_environment(env):
    with pytest.raises(ValueError, match="not the environment"):
        read("wrong", env=env("PATH=/usr/bin\nHOME=/root\n"))


# ---------------------------------------------------------------- without a key
def test_without_a_key_only_the_stranger(monkeypatch):
    monkeypatch.delenv("OPEN_WEBUI_API_KEY", raising=False)
    inv = posture.collect(SERVER, fetch=None, stranger=fake("wrong", "stranger"), cors=cors_of("wrong"))
    assert inv["account"] is False
    o = of(inv)
    assert "cors-open" in o and "users-run-code" not in o            # the settings need the key
    assert any("no key" in u for u in inv["unreadable"])


# ---------------------------------------------------------------- coverage, what is kept, wiring
def test_a_part_that_cannot_be_read_is_listed():
    inv = read("wrong", account={"/api/v1/auths/admin/config/ldap": (500, None)})
    assert any("HTTP 500" in u for u in inv["unreadable"])


def test_a_key_that_is_refused_everywhere_is_not_a_clean_server():
    refused = {path: (403, None) for path in RECORDED["wrong"]["account"]}
    inv = read("wrong", account=refused)
    assert set(of(inv)) == {"cors-open", "signup-open", "posture-unreadable"}
    for path in ("/api/v1/users/default/permissions", "/openai/config", "/ollama/config", "/api/v1/configs/tool_servers",
                 "/api/v1/configs/code_execution", "/api/v1/auths/admin/config/ldap", "/api/v1/auths/admin/config/oauth"):
        assert f"{path}: HTTP 403" in inv["unreadable"]


def test_a_key_the_server_does_not_know():
    with pytest.raises(ValueError, match="did not accept the key"):
        read("wrong", account={"/api/v1/auths/": (401, None)})


def test_no_key_and_no_email_is_kept():
    blob = json.dumps(read("wrong", env=None))
    assert "@" not in blob and "sk-" not in blob.replace(KEY, "")


def test_a_server_that_is_not_open_webui():
    with pytest.raises(ValueError, match="did not answer as an Open WebUI server"):
        read("wrong", stranger={"/api/config": (200, {"what": "else"})})


def test_the_version_is_looked_up_for_known_vulnerabilities():
    [service], unknown = versions.components([read("wrong")])
    assert service.purl == "pkg:pypi/open-webui@0.14.3" and unknown == []


def test_crosses_a_network():
    assert open_webui_posture.crosses_a_network("http://api.other.com")          # a public name
    assert not open_webui_posture.crosses_a_network("http://10.0.0.5:8000")      # a private address, inside
    assert not open_webui_posture.crosses_a_network("http://models:8000")        # a service, no dot
    assert not open_webui_posture.crosses_a_network("http://cache.internal")
    assert not open_webui_posture.crosses_a_network("https://api.openai.com")    # https is checked
