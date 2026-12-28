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
       "code-jupyter": "high", "ldap-no-tls": "high", "posture-unreadable": "info"}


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
    good = env("ENABLE_OPENAI_API_PASSTHROUGH=false\nENABLE_LOCAL_WEB_FETCH=false\nBYPASS_MODEL_ACCESS_CONTROL=false\n"
               "AUDIT_LOG_LEVEL=METADATA\nWEBUI_SESSION_COOKIE_SECURE=true\nWEBUI_URL=https://chat.example.com\n"
               "AIOHTTP_CLIENT_SESSION_SSL=true\n")
    assert open_webui_posture.parse(read("right", env=good)) == []


def test_the_older_version():
    inv = read("old")
    assert inv["instance"] == {"software": "open-webui", "version": "0.6.30"}
    assert of(inv) == {"cors-credentials": "medium", "users-run-code": "high", "posture-unreadable": "info"}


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
    assert "another site" in said(read("old"), "cors-credentials")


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
    assert "users-run-code" not in of(inv)


# ---------------------------------------------------------------- code execution
def test_jupyter_without_a_token_is_high():
    assert of(read("wrong"))["code-jupyter"] == "high"


def test_jupyter_with_a_token_is_medium():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/configs/code_execution",
                                        lambda c: c.update(CODE_EXECUTION_JUPYTER_AUTH_TOKEN="a-token")))
    assert of(inv)["code-jupyter"] == "medium"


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


def test_oauth_merge_by_email_is_medium():
    inv = read("wrong", account=changed("wrong", "account", "/api/v1/auths/admin/config/oauth",
                                        lambda c: c.update(ENABLE_OAUTH=True, OAUTH_MERGE_ACCOUNTS_BY_EMAIL=True)))
    assert of(inv)["oauth-merge"] == "medium"


# ---------------------------------------------------------------- settings only in the environment
def test_env_adds_passthrough_and_ssrf(env):
    e = env("ENABLE_OPENAI_API_PASSTHROUGH=true\nENABLE_LOCAL_WEB_FETCH=true\nBYPASS_MODEL_ACCESS_CONTROL=true\n"
            "AUDIT_LOG_LEVEL=\nAIOHTTP_CLIENT_SESSION_SSL=false\n")
    o = of(read("wrong", env=e))
    assert o["openai-passthrough"] == "high" and o["local-web-fetch"] == "high"
    assert o["bypass-model-access"] == "medium" and o["audit-off"] == "low"
    assert o["provider-not-checked"] == "high"


def test_env_alias_for_local_web_fetch(env):
    e = env("ENABLE_RAG_LOCAL_WEB_FETCH=true\n")
    assert of(read("wrong", env=e))["local-web-fetch"] == "high"


def test_env_with_everything_off_adds_nothing(env):
    e = env("ENABLE_OPENAI_API_PASSTHROUGH=false\nENABLE_LOCAL_WEB_FETCH=false\nBYPASS_MODEL_ACCESS_CONTROL=false\n"
            "AUDIT_LOG_LEVEL=METADATA\nAIOHTTP_CLIENT_SESSION_SSL=true\n")
    o = of(read("wrong", env=e))
    assert not {"openai-passthrough", "local-web-fetch", "bypass-model-access", "audit-off"} & set(o)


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
