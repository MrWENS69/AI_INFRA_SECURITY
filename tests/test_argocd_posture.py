"""aisec recon argocd: the answers recorded on an Argo CD 3.6.7 set wrong on purpose for this, read as an account that only
reads; the same server set right; the rules, and what the collector keeps."""
import copy
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.argocd import posture
from aisec.collectors.intel import versions
from aisec.core.inventory import secrets_written
from aisec.ingest import argocd_posture, detect_format

SERVER = "https://argocd.example.com"
KEY = "aB3" + "xY7qLm9Z" * 4
RECORDED = json.loads((FIXTURES / "argocd" / "answers-3.6.json").read_text(encoding="utf-8").replace("@KEY@", KEY))
CAN = "/api/v1/account/can-i/"
APPLICATIONS = next(p for p in RECORDED["account"] if p.startswith("/api/v1/applications"))
SEEN = next(p for p in RECORDED["stranger"] if p.startswith("/api/v1/applications"))
NO_ACCOUNT = {p: (401, None, None) for p in RECORDED["stranger"] if p != "/api/version"}


def fake(where, changes=None):
    answers = RECORDED[where] | (changes or {})
    return lambda url: tuple(answers.get(url.removeprefix(SERVER), (404, None, None)))


def items(path, change):
    """The recorded answer of ``path`` with its items changed by a function, one by one."""
    answer = copy.deepcopy(RECORDED["account"][path])
    for item in answer[1]["items"]:
        change(item)
    return {path: answer}


def may(where, *rights):
    return {p: (200, {"value": "yes"}, None) for p in RECORDED[where]
            if p.startswith(CAN) and any(p.removeprefix(CAN).startswith(r) for r in rights)}


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setenv("ARGOCD_AUTH_TOKEN", "x")


def read(changes=None, outside=None, applications=()):
    return posture.collect(list(applications), SERVER, fetch=fake("account", changes), stranger=fake("stranger", outside))


def of(inv):
    return {(f.rule_id.removeprefix("argocd-"), f.location.removeprefix("argocd.example.com").lstrip("/")): f.severity.label
            for f in argocd_posture.parse(inv)}


def said(inv, rule):
    [text] = [f.description for f in argocd_posture.parse(inv) if f.rule_id == f"argocd-{rule}"]
    return text


LAB = {("anonymous-read", ""): "medium", ("token-without-end", ""): "medium", ("admin-enabled", ""): "low", ("web-terminal", ""): "low",
       ("project-open", "projects/default"): "medium", ("project-reaches-argocd", "projects/platform"): "medium",
       ("cluster-not-checked", "clusters/prod"): "high", ("source-not-checked", ""): "high", ("application-key", "applications/web"): "high"}


def test_the_lab():
    inv = read()
    assert detect_format(inv) == "argocd-posture" and inv["instance"] == {"software": "argo-cd", "version": "3.6.7"}
    assert inv["unreadable"] == [] and of(inv) == LAB
    assert "sees shop, web" in said(inv, "anonymous-read") and "logs of their pods" in said(inv, "anonymous-read")
    assert "account audit, account deployer, role deploy of the project team-a" in said(inv, "token-without-end")
    assert "Used by web." in said(inv, "project-open") and "In api.token." in said(inv, "application-key")
    assert "http://charts.example.com/stable" in said(inv, "source-not-checked")


def test_a_key_is_said_to_be_there_and_is_not_kept():
    inv = read()
    assert KEY in json.dumps(RECORDED) and KEY not in json.dumps(inv)
    assert KEY not in json.dumps([f.to_dict() for f in argocd_posture.parse(inv)])


def right():
    """What was changed on the lab so that nothing was found."""
    def project(p):
        spec, name = p["spec"], p["metadata"]["name"]
        for role in spec.get("roles") or []:
            role["jwtTokens"] = [t for t in role["jwtTokens"] if t.get("exp")]
        if name == "default":
            spec.update(sourceRepos=[], destinations=[])
        if name == "platform":
            spec["destinations"].append({"server": "https://kubernetes.default.svc", "namespace": "!argocd"})

    def account(a):
        a["enabled"] = a["name"] != "admin"
        a["tokens"] = [t for t in a.get("tokens") or [] if t.get("expiresAt")]

    return (items("/api/v1/projects", project) | items("/api/v1/account", account)
            | items(APPLICATIONS, lambda a: a["spec"]["source"].pop("helm", None))
            | items("/api/v1/clusters", lambda c: c["config"].update(tlsClientConfig={"insecure": False}))
            | items("/api/v1/repositories", lambda r: r.update(repo=r["repo"].replace("http:", "https:"), insecure=False))
            | {"/api/v1/settings": (200, {"url": SERVER}, None)})


def test_a_server_set_right():
    assert of(read(right(), NO_ACCOUNT)) == {}


def test_what_a_stranger_may_change():
    inv = read(right(), may("stranger", "applications/create", "applications/sync", "clusters/create"))
    assert of(inv) == {("anonymous-change", ""): "critical", ("anonymous-read", ""): "medium"}
    assert "applications/create (project default, platform, team-a)" in said(inv, "anonymous-change")
    assert "clusters/create" in said(inv, "anonymous-change") and "chooses what runs" in said(inv, "anonymous-change")
    less = read(right(), may("stranger", "applications/sync/team-a"))        # it starts again what is there, no more
    assert of(less)[("anonymous-change", "")] == "high" and "chooses" not in said(less, "anonymous-change")


def test_an_account_that_should_only_read():
    wide = right() | may("account", "applications/update/team-a")
    assert of(read(wide, NO_ACCOUNT)) == {("default-rights", ""): "medium"}
    assert "applications/update (project team-a)" in said(read(wide, NO_ACCOUNT), "default-rights")
    # said once: when a stranger has these rights, everybody has them
    assert "default-rights" not in {k[0] for k in of(read(wide, may("stranger", "applications/update/team-a")))}


@pytest.mark.parametrize("destination, found", [
    ({"server": "https://kubernetes.default.svc", "namespace": "argocd"}, True), ({"server": "*", "namespace": "*"}, True),
    ({"name": "in-cluster", "namespace": "argocd"}, True), ({"server": "https://kubernetes.default.svc", "namespace": "web"}, False),
    ({"server": "https://prod.example.com:6443", "namespace": "*"}, False)])
def test_a_project_that_reaches_argo_cd(destination, found):
    def change(p):
        if p["metadata"]["name"] == "team-a":
            p["spec"]["destinations"] = [destination]
    inv = read(right() | items("/api/v1/projects", lambda p: (change(p), p["spec"].pop("roles", None))), NO_ACCOUNT)
    assert (("project-reaches-argocd", "projects/team-a") in of(inv)) is found


def test_a_namespace_that_is_refused_does_not_close_an_open_project():
    def change(p):
        if p["metadata"]["name"] == "default":
            p["spec"]["destinations"].append({"server": "*", "namespace": "!argocd"})
    inv = read(items("/api/v1/projects", change), NO_ACCOUNT)
    assert "any namespace but !argocd" in said(inv, "project-open")


def test_what_the_account_may_not_read_is_said():
    refused = (403, None, None)
    inv = read({"/api/v1/clusters": refused, CAN + "projects/get/*": (200, {"value": "no"}, None)})
    assert inv["clusters"] == [] and any("clusters" in part for part in inv["unreadable"])
    assert "projects: this account does not see all of them" in inv["unreadable"]
    assert of(inv)[("posture-unreadable", "")] == "info"
    only = read(applications=["web", "nothing"])
    assert [a["name"] for a in only["applications"]] == ["web"]
    assert only["unreadable"] == ["application nothing: not shown to this account"]


def test_more_projects_than_are_asked_for(monkeypatch):
    monkeypatch.setattr(posture, "MAX_PROJECTS", 2)
    assert read()["unreadable"] == ["what may be changed in 1 of the 3 projects"]


@pytest.mark.parametrize("name, text, found", [
    ("api.token", KEY, ["api.token"]), ("adminPassword", KEY, ["adminPassword"]), ("image.tag", "1.2.3", []),
    ("values", f"replicas: 2\nredis:\n  adminPassword: {KEY}\n", ["adminPassword"]), ("values", f'"apiKey": "{KEY}"', ["apiKey"]),
    ("values", "existingSecret: web-credentials\ntokenName: Abcdefgh1234567890abc\n", []), ("token", "$argocd-secret:token", []),
    ("values", "url: https://deploy:hunter2x@git.example.com/x.git", ["url"])])
def test_where_a_key_is_written(name, text, found):
    assert secrets_written(name, text) == found


def test_every_place_of_an_application():
    source = {"repoURL": "https://git.example.com/a.git", "helm": {"valuesObject": {"db": {"password": KEY}}, "values": "a: 1"},
              "plugin": {"env": [{"name": "SONAR_TOKEN", "value": KEY}]}, "kustomize": {"images": ["web=web:1"]}}
    assert posture.keys_in([source, {"helm": {"values": f"token: {KEY}"}}]) == ["password", "SONAR_TOKEN", "token"]


def test_the_command(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda token, ca: fake("account") if token else fake(
        "stranger", {"/api/v1/settings": RECORDED["account"]["/api/v1/settings"]}))
    out = tmp_path / "argocd.json"
    assert main(["recon", "argocd", "--api", SERVER, "--out", str(out)]) == 0
    assert "2 application(s) and 3 project(s) read, 9 finding(s)" in capsys.readouterr().out and out.is_file()
    monkeypatch.delenv("ARGOCD_AUTH_TOKEN")             # what a stranger sees is worth reading, and is said to be partial
    assert main(["recon", "argocd", "--api", SERVER, "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "Anybody can read the applications" in printed and "could not be read" in printed
    assert main(["recon", "argocd", "--api", SERVER, "--application", "../x?y", "--out", str(out)]) == 2


def test_a_server_that_is_not_argo_cd_or_refuses():
    with pytest.raises(ValueError, match="did not answer as an Argo CD server"):
        read(outside={"/api/version": (200, "<html>Sign in</html>", None)})
    with pytest.raises(ValueError, match="did not accept the token of ARGOCD_AUTH_TOKEN"):
        read({CAN + "applications/get/*/*": (401, None, None)})


def test_its_version_is_looked_up():
    asked = []

    class Osv:
        def querybatch(self, purls):
            asked.extend(purls)
            return {}
    versions.correlate([read()], Osv())
    assert asked == ["pkg:golang/github.com/argoproj/argo-cd/v3@v3.6.7"]


def test_a_question_an_older_server_does_not_know_is_not_a_no():
    """Argo CD 2.8 has no answer on the accounts; its role:readonly sees them all (#724)."""
    unknown = (400, {"error": "[clusters projects applications applicationsets repositories certificates logs exec] does not contain accounts"}, None)
    about = {p: unknown for where in ("account", "stranger") for p in RECORDED[where] if p.startswith(CAN + "accounts/")}
    inv = read(about, about)
    assert "accounts: the server does not say whether this account sees all of them" in inv["unreadable"]
    assert inv["unreadable"].count("who may do accounts/update: the server does not answer") == 1       # for the two who ask, once
    assert not [u for u in read()["unreadable"] if "does not answer" in u or "does not say" in u]


def test_the_logs_of_applications_that_a_stranger_does_not_see():
    """Before 3.0 the server says yes to everybody for the logs, and gives them to those who see the application (measured on
    2.8 and 2.14, where strangers were let in with no right)."""
    nothing = {p: (200, {"value": "no"}, None) for p in RECORDED["stranger"] if p.startswith(CAN)} | {SEEN: (200, {"items": None}, None)}
    logs = {f"{CAN}logs/get/{project}/aisec": (200, {"value": "yes"}, None) for project in ("default", "platform")}
    sees = {f"{CAN}applications/get/default/aisec": (200, {"value": "yes"}, None)}
    assert "anonymous-read" not in {rule for rule, _ in of(read(outside=nothing | logs))}
    assert "logs of their pods" in said(read(outside=nothing | logs | sees), "anonymous-read")          # none is there yet
