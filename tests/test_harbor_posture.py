"""aisec recon harbor: the inventory recorded on a Harbor 2.15.5 set up for this (projects set wrong on purpose, set right, as
the server creates them, a cache, and one a stranger made from the sign-up page), the rules, and what the collector keeps."""
import copy
import json
from urllib.parse import unquote

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.harbor import posture
from aisec.ingest import detect_format, harbor_posture

HIDDEN = "s3cr3t-value"
SERVER = "https://harbor.example.com"
LAB = json.loads((FIXTURES / "harbor" / "posture-lab.json").read_text(encoding="utf-8"))


def of(inv, project=""):
    where = "harbor.example.com" + (f"/{project}" if project else "")
    return {(f.rule_id.removeprefix("harbor-"), f.location.removeprefix(where).strip()): f.severity.label
            for f in harbor_posture.parse(inv) if f.location.split()[0] == where}


def test_the_lab():
    assert detect_format(LAB) == "harbor-posture"
    assert of(LAB) == {("self-registration", ""): "high", ("registry-http", "registry clear"): "high",
                       ("robot-all-projects", "robot account robot$all"): "high", ("robot-no-expiry", "robot account robot$all"): "medium"}
    assert of(LAB, "set-right") == {} and of(LAB, "library") == {} and of(LAB, "cache") == {}
    assert of(LAB, "as-created") == {("scan-off", ""): "medium", ("tag-mutable", ""): "low", ("unsigned-allowed", ""): "low"}
    assert of(LAB, "set-wrong") == {
        ("project-public", ""): "medium", ("scan-off", ""): "medium", ("tag-mutable", ""): "low", ("unsigned-allowed", ""): "low",
        ("webhook-http", "webhook clear"): "high", ("webhook-unverified", "webhook no-verify"): "medium",
        ("robot-no-expiry", "robot account robot$set-wrong+ci"): "medium"}
    # what refuses a vulnerable image also refuses one that was never scanned
    assert of(LAB, "gate") == {("project-public", ""): "medium", ("tag-mutable", ""): "low", ("unsigned-allowed", ""): "low"}


def project(server=None, **changes):
    inv = {"format": "aisec-harbor-posture", "server": "harbor.example.com", "collected_at": "2026-12-27T12:00:00+00:00",
           "scan_schedule": "None", "projects": [
               {"name": "p", "settings": {"public": "false", "auto_scan": "true", "prevent_vul": "true", "enable_content_trust": "true"},
                "repositories": 2, "proxy_cache": False, "immutable_tags": [{"disabled": False}], "webhooks": [], "robots": []}]}
    inv = copy.deepcopy(inv) | (server or {})
    settings = changes.pop("settings", {})
    inv["projects"][0] |= changes
    inv["projects"][0]["settings"] |= settings
    return {f.rule_id.removeprefix("harbor-"): f.severity.label for f in harbor_posture.parse(inv)}


def test_what_happens_to_the_images():
    assert project() == {}
    assert project(immutable_tags=[]) == {"tag-mutable": "low"} == project(immutable_tags=[{"disabled": True}])
    assert project(immutable_tags=None) == {}                                           # refused to this account: not known
    open_ = {"auto_scan": "false", "prevent_vul": "false"}
    assert project(settings=open_) == {"scan-off": "medium"}
    assert project({"scan_schedule": "Daily"}, settings=open_) == {"vulnerable-allowed": "low"}      # scanned all the same
    assert project({"scan_schedule": None}, settings=open_) == {}                       # a schedule may exist: not known
    assert project({"scan_schedule": None}, settings={"prevent_vul": "false"}) == {"vulnerable-allowed": "low"}
    assert project(settings={"enable_content_trust": "false"}) == {"unsigned-allowed": "low"}
    assert project(settings={"enable_content_trust": "false", "enable_content_trust_cosign": "true"}) == {}
    bare = {"settings": {k: None for k in ("auto_scan", "prevent_vul", "enable_content_trust")} | {"public": "true"}, "immutable_tags": []}
    assert set(project(**copy.deepcopy(bare))) == {"project-public", "tag-mutable", "scan-off", "unsigned-allowed"}
    assert set(project(**copy.deepcopy(bare), proxy_cache=True)) == {"project-public", "scan-off"}     # nobody pushes to a cache
    assert project(**copy.deepcopy(bare), repositories=0) == {}


def robot(access, namespace="p", kind="project", **changes):
    return project(robots=[{"id": 1, "name": "r", "disable": False, "duration": 30, "expires_at": 1900000000, "permissions": [
        {"kind": kind, "namespace": namespace, "access": access}]} | changes])


def test_robot_accounts():
    push, pull = ["repository:pull", "repository:push"], ["repository:pull", "repository:list"]
    assert robot(push) == {} and robot(pull, "*") == {} and robot(["robot:list"], "/", "system") == {}
    assert robot(push, "*") == {"robot-all-projects": "high"}
    assert robot(push, duration=-1, expires_at=-1) == {"robot-no-expiry": "medium"}
    assert robot(pull, duration=-1, expires_at=-1) == {"robot-no-expiry": "low"}
    assert robot(push, "*", disable=True) == {} == robot(push, "*", expires_at=1000000000)              # no longer works


def test_accounts_and_other_registries():
    def signup(**settings):
        return project({"settings": {"auth_mode": "db_auth", "self_registration": True} | settings})
    assert signup(project_creation_restriction="everyone") == {"self-registration": "high"}
    assert signup(project_creation_restriction="adminonly") == {"self-registration": "medium"} == signup()
    assert signup(self_registration=False) == {} == signup(auth_mode="oidc_auth")       # the page is the database's only

    def registry(**r):
        return project({"registries": [{"name": "r", "url": "https://r.example.com", "insecure": False, "has_credential": True} | r]})
    assert registry() == {} and registry(insecure=True) == {"registry-unverified": "medium"}
    assert registry(url="http://r.example.com", insecure=True) == {"registry-http": "high"}
    assert registry(url="http://r.example.com", has_credential=False) == {"registry-http": "medium"}
    hook = {"id": 1, "name": "h", "targets": [{"url": "http://h.example.com", "skip_cert_verify": True}]}
    assert project(webhooks=[hook | {"enabled": False}]) == {} and project(webhooks=[hook | {"enabled": True}]) == {"webhook-http": "high"}


# ---- the collector ----------------------------------------------------------------------------------------------------
def fake(answers, asked=None):
    def fetch(url):
        path = unquote(url.split("/api/v2.0", 1)[1])
        if asked is not None:
            asked.append(path)
        path, _, page = path.replace("&page_size=", "?page_size=").partition("?page_size=100&page=")
        body = answers.get(path, 404)
        if isinstance(body, int):
            return body, {"errors": [{"message": "refused"}]}, None
        if isinstance(body, tuple):
            return 200, body[int(page) - 1], str(sum(map(len, body)))
        return 200, body, str(len(body)) if isinstance(body, list) else None
    return fetch


ROBOT = {"id": 4, "name": "robot$p+ci", "level": "project", "disable": False, "duration": -1, "expires_at": -1, "secret": HIDDEN,
         "permissions": [{"kind": "project", "namespace": "p", "access": [
             {"resource": "repository", "action": "push"}, {"resource": "tag", "action": "delete", "effect": "deny"}]}]}
ANSWERS = {
    "/systeminfo": {"harbor_version": "v2.15.5-8c17ef6e", "auth_mode": "db_auth", "self_registration": False, "registry_url": HIDDEN,
                    "project_creation_restriction": "adminonly"},
    "/projects": ([{"project_id": n, "name": f"empty-{n}", "metadata": {"public": "true"}, "repo_count": 0} for n in range(100, 200)],
                  [{"project_id": 7, "name": "p", "owner_name": HIDDEN, "metadata": {"public": "true", "retention_id": "1"}, "repo_count": 1},
                   {"project_id": 8, "name": "../x"}]),
    "/projects/7/immutabletagrules": 403,
    "/projects/7/webhook/policies": [{"id": 1, "name": "h", "enabled": True, "targets": [
        {"type": "http", "address": f"http://u:{HIDDEN}@hooks.example.com/in?token={HIDDEN}", "auth_header": "Bearer " + HIDDEN}]}],
    "/robots?q=Level=project,ProjectID=7": [ROBOT], "/robots": [],
    "/registries": [{"id": 1, "name": "hub", "type": "docker-hub", "url": f"https://u:{HIDDEN}@hub.example.com",
                     "credential": {"access_key": HIDDEN, "access_secret": "*****"}}],
    "/system/scanAll/schedule": None,
}


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setenv("HARBOR_USERNAME", "robot$audit")
    monkeypatch.setenv("HARBOR_PASSWORD", "x")


def test_no_secret_is_kept_and_what_is_refused_is_said():
    asked = []
    inv = posture.collect(["p"], SERVER, fetch=fake(ANSWERS, asked))
    assert HIDDEN not in json.dumps(inv) and inv["instance"] == {"software": "harbor", "version": "2.15.5"}
    read, = inv["projects"]                                                             # on the second page
    assert read["webhooks"][0]["targets"] == [{"url": "http://hooks.example.com/in", "skip_cert_verify": False}]
    assert read["robots"][0]["permissions"][0]["access"] == ["repository:push"] and read["settings"] == {"public": "true"}
    assert inv["registries"] == [{"name": "hub", "type": "docker-hub", "url": "https://hub.example.com", "insecure": False,
                                  "has_credential": True}]
    assert inv["scan_schedule"] == "None" and inv["unreadable"] == ["/projects/p/immutabletagrules: HTTP 403"]
    assert set(of(inv, "p")) == {("project-public", ""), ("scan-off", ""), ("unsigned-allowed", ""), ("webhook-http", "webhook h"),
                                 ("robot-no-expiry", "robot account robot$p+ci")}
    daily = ANSWERS | {"/system/scanAll/schedule": {"schedule": {"type": "Daily", "cron": "0 0 0 * * *"}}}
    assert posture.collect(["p"], SERVER, fetch=fake(daily))["scan_schedule"] == "Daily"
    refused = posture.collect(["p", "nothere"], SERVER, fetch=fake(ANSWERS | {"/system/scanAll/schedule": 403, "/robots?q=Level=project,ProjectID=7": 403}))
    assert refused["scan_schedule"] is None and "/system/scanAll/schedule: HTTP 403" in refused["unreadable"]
    assert "/projects/p/robots: HTTP 403" in refused["unreadable"] and "project nothere: not on the server" in str(refused["unreadable"])


def test_a_server_that_has_no_scanner():
    """It answers 412, and a project that asks for a scan on push is not scanned either (#708)."""
    asks = {"project_id": 7, "name": "p", "metadata": {"public": "false", "auto_scan": "true"}, "repo_count": 1}
    inv = posture.collect(["p"], SERVER, fetch=fake(ANSWERS | {"/system/scanAll/schedule": 412, "/projects": [asks]}))
    assert inv["scan_schedule"] == "No scanner" and inv["unreadable"] == ["/projects/p/immutabletagrules: HTTP 403"]
    [found] = [f for f in harbor_posture.parse(inv) if f.rule_id in ("harbor-scan-off", "harbor-vulnerable-allowed")]
    assert found.rule_id == "harbor-scan-off" and "no scanner" in found.description and "--with-trivy" in found.remediation


def test_every_project_and_the_limit(monkeypatch):
    assert len(posture.collect([], SERVER, fetch=fake(ANSWERS))["projects"]) == 101
    monkeypatch.setattr(posture, "MAX_PROJECTS", 3)
    inv = posture.collect([], SERVER, fetch=fake(ANSWERS))
    assert len(inv["projects"]) == 3 and "101 projects, only the first 3 were read" in inv["unreadable"]


@pytest.mark.parametrize("version", [{}, {"harbor_version": "v2.8.6-c090df90"}])
def test_a_wrong_password_is_not_read_as_nobody(tmp_path, capsys, monkeypatch, version):
    """Harbor answers 200, with the public projects; the older ones say their version to anybody (seen on 2.4.3 and 2.8.6, #708)."""
    nobody = ANSWERS | {"/systeminfo": {"auth_mode": "db_auth", "self_registration": False} | version}
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake(nobody))
    argv = ["recon", "harbor", "--api", SERVER, "--project", "p", "--out", str(tmp_path / "h.json")]
    assert main(argv) == 2 and "did not accept the account of HARBOR_USERNAME and HARBOR_PASSWORD" in capsys.readouterr().err
    monkeypatch.delenv("HARBOR_PASSWORD")
    assert main(argv) == 2 and "set both HARBOR_USERNAME and HARBOR_PASSWORD" in capsys.readouterr().err
    monkeypatch.delenv("HARBOR_USERNAME")
    assert main(argv) == 0                                                              # asked as nobody: read as nobody


def test_the_account_is_sent_as_given(monkeypatch):
    from aisec.core import net
    sent = []

    class Session(net.Session):
        def send(self, request, **kw):
            sent.append(request.headers.get("Authorization"))
            raise ConnectionError
    monkeypatch.setattr(net, "Session", Session)
    for user, password in (("robot$audit", "x"), (None, None)):
        with pytest.raises(ConnectionError):
            posture.http_fetch(user, password)(SERVER + "/api/v2.0/systeminfo")
    assert sent == ["Basic cm9ib3QkYXVkaXQ6eA==", None]


def test_nothing_read_is_an_error_not_a_clean_result(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake(ANSWERS | {"/projects": []}))
    out = tmp_path / "h.json"
    for argv in ([], ["--project", "p"], ["--project", "../x"], ["--project", "a/b"], ["--user-env", "robot$audit"], ["--password-env", "a b"],
                 ["--ca-cert", str(tmp_path / "none.pem")]):
        assert main(["recon", "harbor", "--api", SERVER, *argv, "--out", str(out)]) == 2, argv
        err = capsys.readouterr().err
        assert len(err.strip().splitlines()) == 1 and not out.exists() and "a b" not in err
    assert main(["recon", "harbor", "--api", "http://harbor.example.com", "--out", str(out)]) == 2      # not in clear
    assert "https" in capsys.readouterr().err


def test_cli_and_collector(tmp_path, capsys, monkeypatch):
    from aisec.collectors.base import Context
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake(ANSWERS))
    out = tmp_path / "h.json"
    assert main(["recon", "harbor", "--api", SERVER, "--project", "p", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "harbor.example.com: 1 project(s) read, 6 finding(s)" in text
    assert "[medium] harbor.example.com/p: Anybody can pull the images of project p" in text
    path = posture.scheduled({"projects": "p", "api": SERVER}, Context(out=tmp_path / "s.json", name="harbor-posture", kb=None))
    assert json.loads(path.read_text())["projects"][0]["name"] == "p"
