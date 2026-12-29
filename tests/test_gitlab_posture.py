"""aisec recon gitlab: the collector (API-shaped fakes) and its findings (recorded on a real GitLab CE 19.7).

The recorded group holds three projects: one set wrong on purpose, one set right, one left as GitLab creates it. What
the findings say was checked there by acting as a Developer and as a Maintainer (push, force push, tags).
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

import pytest
import requests
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.gitlab import posture
from aisec.core import forge
from aisec.core.models import Severity
from aisec.ingest import detect_format, gitlab_posture

HIDDEN = "tok" + "en-value-" + "x" * 12   # built at run time
RECORDED = json.loads((FIXTURES / "gitlab" / "posture-lab.json").read_text())


def of(path, inv=RECORDED):
    """The findings about one project or group, as (rule, where in it)."""
    found = gitlab_posture.parse(inv)
    where = f"{inv['server']}/{path}"
    return {(f.rule_id, f.location.removeprefix(where).strip()) for f in found
            if f.location == where or f.location.startswith(where + " ")}


def test_a_project_set_wrong_on_purpose():
    assert detect_format(RECORDED) == "gitlab-posture"
    assert of("lab/set-wrong") == {
        ("gl-branch-force-push", "branch main"), ("gl-branch-direct-push", "branch main"),
        ("gl-merge-without-pipeline", "branch main"), ("gl-job-token-open", ""), ("gl-job-token-push", ""),
        ("gl-pipeline-variables-open", ""), ("gl-public-pipelines", ""), ("gl-fork-pipelines", ""),
        ("gl-variable-unmasked", "variable DEPLOY_TOKEN"), ("gl-variable-unprotected", "variable DEPLOY_TOKEN"),
        ("gl-variable-unprotected", "variable AWS_SECRET_ACCESS_KEY"), ("gl-variable-unprotected", "variable KUBECONFIG"),
        ("gl-runner-any-branch", "runner 1"), ("gl-webhook-http", "webhook 1"), ("gl-webhook-no-secret", "webhook 1"),
        ("gl-webhook-no-secret", "webhook 2"), ("gl-deploy-key-write", "deploy key 1"),
        ("gl-deploy-token-no-expiry", "deploy token 1"), ("gl-access-token-admin", "access token 3")}
    by = {f.rule_id: f for f in gitlab_posture.parse(RECORDED) if "set-wrong" in f.location}
    assert by["gl-branch-direct-push"].severity == Severity.MEDIUM and "Developers can push" in by["gl-branch-direct-push"].title
    assert "2 rules match it (*, main): the most permissive one applies" in by["gl-branch-force-push"].description
    assert by["gl-variable-unmasked"].severity == Severity.HIGH        # its job logs are public


def test_a_project_set_right_has_nothing_to_report():
    assert of("lab/set-right") == set()


def test_a_project_as_gitlab_creates_it():
    assert of("lab/as-created") == {("gl-branch-direct-push", "branch main"), ("gl-merge-without-pipeline", "branch main"),
                                    ("gl-pipeline-variables-open", "")}
    push = next(f for f in gitlab_posture.parse(RECORDED) if f.rule_id == "gl-branch-direct-push" and "as-created" in f.location)
    assert push.severity == Severity.LOW and push.title.startswith("Maintainers can push")


def test_a_group():
    assert of("lab") == {("gl-group-no-2fa", ""), ("gl-variable-unprotected", "variable REGISTRY_PASSWORD"),
                         ("gl-variable-unmasked", "variable REGISTRY_PASSWORD"), ("gl-access-token-admin", "access token 4")}
    weak = {"server": "gitlab.com", "groups": [{"path": "g", "default_branch_protection": {
        "allow_force_push": True, "allowed_to_push": [{"access_level": 30}]}}]}
    f, = gitlab_posture.parse(weak)
    assert f.rule_id == "gl-group-default-branch" and "Developers may push" in f.description and "force push" in f.description
    assert f.resource == "gitlab group g"                              # gitlab.com is not repeated, another server is named


@pytest.mark.parametrize("pattern,branch,expected", [
    ("main", "main", True), ("*", "main", True), ("release/*", "release/1/x", True), ("*-stable", "17-0-stable", True),
    ("ma?n", "main", False), ("main", "main2", False), ("m[a]in", "main", False), ("rel.*", "relx1", False), ("", "main", False)])
def test_wildcards_are_those_of_gitlab(pattern, branch, expected):
    assert gitlab_posture.matches(pattern, branch) is expected


def branch(rules, **settings):
    return {f.rule_id for f in gitlab_posture.parse({"server": "gitlab.com", "projects": [{
        "path": "a/b", "settings": {"default_branch": "main", **settings}, "protected_branches": rules}]})}


def test_who_may_push_to_the_default_branch():
    no_one = {"name": "main", "push_access_levels": [{"access_level": 0}]}
    assert branch([]) == {"gl-branch-unprotected"}
    assert branch([{"name": "release/*", "push_access_levels": []}]) == {"gl-branch-unprotected"}
    assert branch(None) == set() and branch([], empty_repo=True) == set() and branch([], default_branch=None) == set()
    assert branch([no_one | {"allow_force_push": True}]) == set()      # no one may push, so no one may force it
    bot = {"name": "main", "push_access_levels": [{"access_level": 40, "user_id": 7}]}
    assert branch([bot]) == set()                                      # one named account, not every Maintainer
    assert branch([bot | {"allow_force_push": True}]) == {"gl-branch-force-push"}
    assert branch([no_one, {"name": "m*", "push_access_levels": [{"access_level": 30}]}]) == {"gl-branch-direct-push"}
    ci = {"only_allow_merge_if_pipeline_succeeds": False}
    assert branch([no_one], **ci) == {"gl-merge-without-pipeline"} and branch([no_one], **ci, builds_access_level="disabled") == set()


@pytest.mark.parametrize("variable,expected", [
    ({"key": "DB_PASSWORD"}, True), ({"key": "deploy_ssh_key"}, True), ({"key": "KUBE_CONFIG"}, True), ({"key": "X", "masked": True}, True),
    ({"key": "X", "hidden": True}, True), ({"key": "LOG_LEVEL"}, False), ({"key": "TOKENIZER_MODEL"}, False),
    ({"key": "AWS_ACCESS_KEY_ID"}, False), ({"key": "TOKEN_URL"}, False), ({"key": "COSIGN_PUBLIC_KEY"}, False)])
def test_which_variables_hold_a_secret(variable, expected):
    assert gitlab_posture.secret(variable) is expected


def test_credentials_nobody_uses_or_that_never_expire():
    project = {"path": "a/b", "settings": {"archived": True, "default_branch": "main"}, "protected_branches": [],
               "deploy_keys": [{"id": 1, "title": "old", "created_at": "2026-01-01T00:00:00Z", "last_used_at": None},
                               {"id": 2, "title": "new", "created_at": "2026-05-30T00:00:00Z", "last_used_at": None}],
               "deploy_tokens": [{"id": 1, "name": "r", "scopes": ["read_registry"], "expires_at": None},
                                 {"id": 2, "name": "gone", "scopes": ["write_registry"], "revoked": True},
                                 {"id": 3, "name": "ends", "scopes": ["write_registry"], "expires_at": "2027-01-01"}],
               "access_tokens": [{"id": 1, "name": "own", "scopes": ["api"], "access_level": 50, "active": True, "expires_at": None,
                                  "created_at": "2026-05-30T00:00:00Z"},
                                 {"id": 2, "name": "gone", "scopes": ["api"], "access_level": 50, "active": False}],
               "triggers": [{"id": 1, "description": "t", "created_at": "2025-01-01T00:00:00Z", "last_used": "2026-01-01T00:00:00Z"}],
               "mirrors": [{"id": 1, "enabled": True, "url": "http://mirror.example.com/x.git"},
                           {"id": 2, "enabled": False, "url": "http://mirror.example.com/y.git"}]}
    found = gitlab_posture.parse({"server": "gitlab.com", "collected_at": "2026-06-01T00:00:00+00:00", "projects": [project]})
    # archived: nothing is pushed there any more, so its branch is not reported; its credentials still work
    assert {(f.rule_id, f.location.removeprefix("a/b ")): f.severity.label for f in found} == {
        ("gl-deploy-key-stale", "deploy key 1"): "low", ("gl-deploy-token-no-expiry", "deploy token 1"): "low",
        ("gl-access-token-no-expiry", "access token 1"): "medium", ("gl-access-token-admin", "access token 1"): "medium",
        ("gl-trigger-stale", "trigger 1"): "low", ("gl-mirror-http", "mirror 1"): "high"}
    assert next(f for f in found if f.rule_id == "gl-trigger-stale").title == "Pipeline trigger token 't' was last used 151 days ago"


# ---- the collector ----------------------------------------------------------------------------------------------------
def fake(answers, asked=None):
    def fetch(url):
        path = unquote(url.split("/api/v4", 1)[1])
        if asked is not None:
            asked.append(path)
        page = 1
        if "page=" in path.split("per_page=100&")[-1] and "per_page=100" in path:
            path, page = path.rsplit("per_page=100&page=", 1)
            path = path[:-1]
        body = answers.get(path)
        if body is None:
            return 404, {"message": "404 Not Found"}, None
        if isinstance(body, int):
            return body, {"message": "refused"}, None
        if isinstance(body, tuple):                    # one answer per page
            return 200, body[int(page) - 1], str(int(page) + 1) if int(page) < len(body) else None
        return 200, body, None
    return fetch


PROJECT = {
    "/projects/a/b": {"path_with_namespace": "a/b", "visibility": "private", "default_branch": "main", "runners_token": HIDDEN,
                      "import_url": f"https://u:{HIDDEN}@example.com/x"},
    "/projects/a/b/protected_branches": [{"name": "main", "push_access_levels": [{"access_level": 40, "access_level_description": "x"}]}],
    "/projects/a/b/protected_tags": [], "/projects/a/b/repository/tags?per_page=1": [{"name": "v1", "message": HIDDEN}],
    "/projects/a/b/job_token_scope": {"inbound_enabled": True},
    "/projects/a/b/variables": ([{"key": "A_TOKEN", "value": HIDDEN, "protected": False, "masked": True}],
                                [{"key": "B_TOKEN", "value": HIDDEN, "protected": True, "masked": True, "description": HIDDEN}]),
    "/projects/a/b/runners": [{"id": 5, "runner_type": "group_type", "token": HIDDEN}, {"id": 6, "runner_type": "instance_type"}],
    "/runners/5": {"id": 5, "access_level": "not_protected", "token": HIDDEN, "projects": []},
    "/projects/a/b/hooks": [{"id": 1, "url": f"https://u:{HIDDEN}@hooks.example.com:8443/in?token={HIDDEN}", "token": HIDDEN,
                             "custom_headers": [{"key": "X", "value": HIDDEN}], "token_present": True}],
    "/projects/a/b/deploy_keys": [{"id": 1, "title": "k", "key": "ssh-ed25519 " + HIDDEN, "can_push": False}],
    "/projects/a/b/deploy_tokens": [], "/projects/a/b/access_tokens": 401,
    "/projects/a/b/triggers": [{"id": 1, "token": HIDDEN, "description": "t"}],
    "/projects/a/b/remote_mirrors": [{"id": 1, "enabled": True, "url": f"https://u:{HIDDEN}@mirror.example.com/x.git"}],
}


def test_no_secret_is_kept_and_what_is_refused_is_said():
    asked = []
    inv = posture.collect(["a/b"], fetch=fake(PROJECT, asked))
    assert HIDDEN not in json.dumps(inv)
    project, = inv["projects"]
    assert [v["key"] for v in project["variables"]] == ["A_TOKEN", "B_TOKEN"]          # both pages
    assert project["hooks"][0]["url"] == "https://hooks.example.com:8443/in"
    assert project["runners"][0]["access_level"] == "not_protected" and "/runners/6" not in asked   # not the server's own
    assert project["access_tokens"] is None and inv["unreadable"] == ["/projects/a%2Fb/access_tokens: HTTP 401"]
    found = {f.rule_id: f for f in gitlab_posture.parse(inv)}
    assert set(found) == {"gl-branch-direct-push", "gl-tag-unprotected", "gl-variable-unprotected", "gl-runner-any-branch",
                          "gl-posture-unreadable"}
    assert found["gl-runner-any-branch"].resource == "gitlab runner 5"


def test_a_server_older_than_19_does_not_say_which_webhooks_have_a_token():
    """Seen on 15.11: the field is not there, and nothing was said of a webhook without one (#708)."""
    hook = {k: v for k, v in PROJECT["/projects/a/b/hooks"][0].items() if k != "token_present"}
    inv = posture.collect(["a/b"], fetch=fake(PROJECT | {"/projects/a/b/hooks": [hook]}))
    assert len([u for u in inv["unreadable"] if "does not say which webhooks have a secret token" in u]) == 1
    assert "gl-webhook-no-secret" not in {f.rule_id for f in gitlab_posture.parse(inv)}
    none = posture.collect(["a/b"], fetch=fake(PROJECT | {"/projects/a/b/hooks": []}))
    assert not [u for u in none["unreadable"] if "webhooks" in u]


@pytest.mark.parametrize("settings,advice", [
    ({"restrict_user_defined_variables": False}, "restrict_user_defined_variables to true"),                             # before 17.1
    ({"restrict_user_defined_variables": True}, None),
    ({"restrict_user_defined_variables": False, "ci_pipeline_variables_minimum_override_role": "maintainer"}, "restrict_user_defined"),
    ({"restrict_user_defined_variables": False, "ci_pipeline_variables_minimum_override_role": "developer"}, "raise the minimum role"),
    ({"ci_pipeline_variables_minimum_override_role": "maintainer"}, None),
])
def test_who_sets_the_variables_of_a_pipeline_on_each_version(settings, advice):
    inv = posture.collect(["a/b"], fetch=fake(PROJECT | {"/projects/a/b": PROJECT["/projects/a/b"] | settings}))
    found = [f.remediation for f in gitlab_posture.parse(inv) if f.rule_id == "gl-pipeline-variables-open"]
    assert [advice in text for text in found] == ([True] if advice else [])


STRONG, WEAK = ({"allow_force_push": not role, "allowed_to_push": [{"access_level": role or 30}]} for role in (40, 0))
EVERYTHING = "Developers may push to it and its history can be rewritten"


@pytest.mark.parametrize("version,number,details,weak", [
    ("15.11.13", 0, None, EVERYTHING), ("15.11.13", 1, None, "Developers may push to it."), ("15.11.13", 2, None, None),
    ("15.11.13", 3, None, None), (None, None, None, None), (None, 0, None, EVERYTHING),
    # both are given from 16.3 on, and may say the contrary: a new project gets the number until 17.0, the details after
    ("16.11.10", 0, STRONG, EVERYTHING), ("16.11.10", 2, WEAK, None),
    ("17.0.0-ee", 0, STRONG, None), ("17.11.7", 2, WEAK, EVERYTHING), (None, 0, STRONG, None),
])
def test_the_default_branch_of_a_group_on_each_version(version, number, details, weak):
    """Checked on the default branch of a new project, on real servers: 16.11 follows the number, 17.11 the details (#708)."""
    answer = {"full_path": "g", "default_branch_protection": number, "default_branch_protection_defaults": details}
    inv = posture.collect([], ["g"], fetch=fake({"/groups/g?with_projects=false": {k: v for k, v in answer.items() if v is not None},
                                                 "/metadata": {"version": version} if version else 403}))
    found = [f.description for f in gitlab_posture.parse(inv) if f.rule_id == "gl-group-default-branch"]
    assert [weak in text for text in found] == ([True] if weak else [])


def test_a_group_brings_the_groups_under_it_and_their_projects(monkeypatch):
    under = "?include_subgroups=true&with_shared=false&archived=false&simple=true"
    answers = PROJECT | {
        "/groups/a?with_projects=false": {"full_path": "a", "runners_token": HIDDEN, "require_two_factor_authentication": True},
        "/groups/a/s?with_projects=false": {"full_path": "a/s"},
        "/groups/a/descendant_groups": [{"full_path": "a/s"}],
        f"/groups/a/projects{under}": [{"path_with_namespace": "a/b"}, {"path_with_namespace": "../x"}],
        "/groups/a/runners": [{"id": 5, "runner_type": "group_type"}], "/groups/a/variables": [], "/groups/a/deploy_tokens": [],
        "/groups/a/access_tokens": []}
    asked = []
    inv = posture.collect(["a/b"], ["a"], fetch=fake(answers, asked))
    assert [g["path"] for g in inv["groups"]] == ["a", "a/s"] and [p["path"] for p in inv["projects"]] == ["a/b"]
    assert asked.count("/runners/5") == 1 and asked.count("/projects/a/b") == 1 and HIDDEN not in json.dumps(inv)
    assert not any("/groups/a/hooks" in u for u in inv["unreadable"])                  # a paid feature: 404 is no refusal
    assert [f.rule_id for f in gitlab_posture.parse(inv)].count("gl-runner-any-branch") == 1
    monkeypatch.setattr(posture, "MAX_PROJECTS", 1)
    answers[f"/groups/a/projects{under}"] = [{"path_with_namespace": "a/b"}, {"path_with_namespace": "a/c"}]
    assert any("2 projects, only the first 1 were read" in u for u in posture.collect([], ["a"], fetch=fake(answers))["unreadable"])


@pytest.mark.parametrize("url,expected", [
    ("https://gitlab.com", "https://gitlab.com/api/v4"), ("https://g.example.com/git/", "https://g.example.com/git/api/v4"),
    ("https://g.example.com:8443/api/v4/", "https://g.example.com:8443/api/v4"), ("http://127.0.0.1:8929", "http://127.0.0.1:8929/api/v4"),
    ("http://localhost", "http://localhost/api/v4"), ("http://g.example.com", None), ("http://127.0.0.1.example.com", None),
    ("https://u:p@g.example.com", None), ("https://g.example.com/?private_token=x", None), ("g.example.com", None), ("", None)])
def test_the_token_is_sent_over_https_only(url, expected):
    if expected:
        assert posture.api_url(url) == expected
    else:
        with pytest.raises(ValueError):
            posture.api_url(url)


def test_the_token_does_not_follow_a_redirect_to_another_host():
    fetch = posture.http_fetch(HIDDEN)
    session = next(c.cell_contents for c in fetch.__closure__ if isinstance(c.cell_contents, requests.Session))
    request = session.prepare_request(requests.Request("GET", "https://gitlab.example.com/api/v4/projects/1"))
    assert HIDDEN in request.headers["Authorization"]
    answer = requests.Response()
    answer.request, answer.url = request, request.url
    moved = request.copy()
    moved.url = "https://other.example.com/"
    session.rebuild_auth(moved, answer)
    assert HIDDEN not in str(moved.headers)


def test_a_server_that_asks_to_wait_is_asked_again(caplog):
    """gitlab.com limits the requests of a minute (429): a part of a large group would be missing. Seen on 28 December
    2026 without a token: it answered 429 and `Retry-After: 3600` once, and the command waited without a word."""
    seen, waits, refuse = [], [], [""]

    class Busy(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            status = 429 if refuse[0] else {1: 429, 2: 503}.get(len(seen), 200)
            self.send_response(status)
            if status == 429:
                self.send_header("Retry-After", refuse[0] or "7")
            self.send_header("X-Next-Page", "2")
            self.end_headers()
            self.wfile.write(b"[]" if status == 200 else b"wait")

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Busy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        fetch, url = posture.http_fetch(HIDDEN, sleep=waits.append), f"http://127.0.0.1:{server.server_port}/api/v4/x"
        assert fetch(url) == (200, [], "2")
        assert seen == ["Bearer " + HIDDEN] * 3 and waits == [7, 2]
        assert caplog.messages == ["127.0.0.1 answers HTTP 429 and asks to come back in 7 s: waiting"]
        refuse[0] = "3600"                     # an hour is not waited for, nor a minute that would be for nothing
        caplog.clear()
        assert fetch(url)[0] == fetch(url)[0] == 429 and waits[2:] == [] and len(seen) == 5
        assert caplog.messages == ["127.0.0.1 answers HTTP 429 and asks to come back in 3600 s: not waited for"]
        refuse[0] = "100"                      # and what it asks for is waited for as asked, as long as it is worth it
        assert fetch(url)[0] == 429 and waits[2:] == [100, 100] and sum(waits[2:]) <= forge.PATIENCE
    finally:
        server.shutdown()
        server.server_close()


def test_nothing_read_is_an_error_not_a_clean_result(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake({}))
    out = tmp_path / "g.json"
    for argv in (["--project", "a/b"], [], ["--project", "../x"], ["--project", "a/b\n"], ["--project", "a/b", "--token-env", "gl-pat"]):
        assert main(["recon", "gitlab", *argv, "--out", str(out)]) == 2
        assert len(capsys.readouterr().err.strip().splitlines()) == 1 and not out.exists()

    with pytest.raises(ValueError, match="no certificate file"):
        posture.collect(["a/b"], ca_cert=str(tmp_path / "ca.pem"), fetch=fake(PROJECT))

    def down(*a):
        def fetch(url):
            raise requests.ConnectionError("no route")
        return fetch
    monkeypatch.setattr(posture, "http_fetch", down)
    assert main(["recon", "gitlab", "--project", "a/b", "--out", str(out)]) == 2
    assert capsys.readouterr().err.strip() == "gitlab.com could not be read: ConnectionError"


def test_cli_and_collector(tmp_path, capsys, monkeypatch):
    from aisec.collectors.base import Context
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake(PROJECT))
    out = tmp_path / "g.json"
    assert main(["recon", "gitlab", "--project", "a/b", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "gitlab.com: 1 project(s) and 0 group(s) read, 5 finding(s)" in text and "[medium] a/b variable A_TOKEN" in text
    assert detect_format(json.loads(out.read_text())) == "gitlab-posture"
    path = posture.scheduled({"projects": ["a/b"]}, Context(out=tmp_path / "s.json", name="gitlab-posture", kb=None))
    assert json.loads(path.read_text())["projects"][0]["path"] == "a/b"
