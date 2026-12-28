"""aisec recon nexus: the answers recorded on a Nexus Repository 3.76.1 set wrong on purpose for this, read as an account that only
reads; the rules; and what the collector keeps."""
import copy
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.intel import versions
from aisec.collectors.nexus import posture
from aisec.ingest import detect_format, nexus_posture

SERVER = "https://nexus.example.com"
ANSWERS = json.loads((FIXTURES / "nexus" / "answers-3.76.json").read_text(encoding="utf-8"))
REPOSITORIES = [r["name"] for r in ANSWERS["/repositorySettings"][1]]


def fake(changes=None, asked=None):
    answers = ANSWERS | (changes or {})

    def fetch(url):
        path = url.split("/service/rest/v1", 1)[1]
        if asked is not None:
            asked.append(path)
        return tuple(answers.get(path, (404, None, None)))
    return fetch


def read(changes=None, repositories=()):
    return posture.collect(list(repositories), SERVER, fetch=fake(changes))


def of(inv, repository=""):
    where = "nexus.example.com" + (f"/{repository}" if repository else "")
    return {(f.rule_id.removeprefix("nexus-"), f.location.removeprefix(where).strip()): f.severity.label
            for f in nexus_posture.parse(inv) if f.location.split()[0] == where}


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setenv("NEXUS_USERNAME", "audit")
    monkeypatch.setenv("NEXUS_PASSWORD", "x")


def test_the_lab():
    inv = read()
    assert detect_format(inv) == "nexus-posture" and inv["instance"] == {"software": "nexus", "version": "3.76.1", "edition": "OSS"}
    assert inv["unreadable"] == [] and len(inv["repositories"]) == 11
    assert of(inv) == {("anonymous-write", ""): "critical", ("anonymous-read", ""): "medium", ("header-sign-in", ""): "medium",
                       ("account-all-repositories", "account ci-all"): "medium"}      # through a role that holds another one
    assert of(inv, "npm-a") == {("redeploy-allowed", ""): "low"}
    assert of(inv, "npm-all") == of(inv, "npm-nested") == {("dependency-confusion", ""): "medium"}      # a group in a group
    assert of(inv, "npm-partner") == {("proxy-http", ""): "high"}
    # a routing rule on the public index; a version written once; snapshots, which are meant to be replaced; an empty repository
    for name in ("npm-guarded", "npm-public", "npm-public-guarded", "pypi-once", "maven-snapshots", "maven-releases", "maven-central"):
        assert of(inv, name) == {}, name
    said = {f.rule_id: f.description for f in nexus_posture.parse(inv)}
    assert "add, replace or delete packages in npm-a." in said["nexus-anonymous-write"]
    assert "what is in npm-a, pypi-once:" in said["nexus-anonymous-read"]             # not the two empty Maven repositories
    assert "could not be read" in said["nexus-header-sign-in"]                          # 3.76 has no API for the capabilities


def test_only_named_fields_are_kept():
    text = json.dumps(read())
    for hidden in ("Hidden", "hidden@example.com", "firstName", "emailAddress", '"username"', "authentication", "blobStoreName"):
        assert hidden in json.dumps(ANSWERS) and hidden not in text, hidden
    settings = copy.deepcopy(ANSWERS["/repositorySettings"])
    proxy = next(r for r in settings[1] if r["name"] == "npm-partner")
    proxy["proxy"]["remoteUrl"] = "http://u:s3cr3t-value@npm.example.com/x?token=s3cr3t-value"
    kept = read({"/repositorySettings": settings})
    assert "s3cr3t" not in json.dumps(kept)
    assert next(r["remote"] for r in kept["repositories"] if r["name"] == "npm-partner") == "http://npm.example.com/x"


def server(**changes):
    inv = {"format": "aisec-nexus-posture", "server": "nexus.example.com", "anonymous": {"enabled": False, "user": "anonymous"},
           "realms": ["NexusAuthenticatingRealm"], "header_sign_in": False, "users": [], "repositories": [], "unreadable": [],
           "roles": {"r": {"privileges": ["p"], "roles": []}, "loop": {"privileges": [], "roles": ["r", "loop"]}}, "privileges": {}}
    return {f.rule_id.removeprefix("nexus-"): f.severity.label for f in nexus_posture.parse(inv | changes)}


HOSTED = {"name": "own", "format": "pypi", "type": "hosted", "write_policy": "ALLOW_ONCE", "empty": False}
WORLD = {"name": "world", "format": "pypi", "type": "proxy", "remote": "https://pypi.org", "routing_rule": None}
GROUP = {"name": "all", "format": "pypi", "type": "group", "members": ["own", "world"]}


def test_a_header_that_signs_in():
    on = {"realms": ["NexusAuthenticatingRealm", "rutauth-realm"]}
    assert server(**on, header_sign_in=True) == {"header-sign-in": "high"} and server(**on, header_sign_in=None) == {"header-sign-in": "medium"}
    assert server(**on) == {} == server(header_sign_in=None)            # the realm alone signs nobody in (seen on 3.99)
    capability = {"type": "rutauth", "active": True, "properties": {"httpHeader": "X-Remote-User"}}
    for answer, known in (((200, [capability], None), True), ((200, [capability | {"active": False}], None), False),
                          ((200, [{"type": "audit", "active": True}], None), False), ((403, None, None), None)):
        inv = read({"/capabilities": answer})
        assert inv["header_sign_in"] is known and bool(inv["unreadable"]) == (answer[0] == 403)
    asked = []
    posture.collect([], SERVER, fetch=fake({"/security/realms/active": (200, ["NexusAuthenticatingRealm"], None)}, asked))
    assert "/capabilities" not in asked


@pytest.mark.parametrize("privilege, nobody, account", [
    ({"type": "wildcard", "pattern": "nexus:*"}, {"anonymous-write", "anonymous-read"}, set()),              # an administrator
    ({"type": "wildcard", "pattern": "nexus:repository-view:*:*:*"}, {"anonymous-write", "anonymous-read"}, {"account-all-repositories"}),
    ({"type": "wildcard", "pattern": "nexus:repository-view:pypi:own:browse,read"}, {"anonymous-read"}, set()),
    ({"type": "wildcard", "pattern": "nexus:settings:*"}, set(), set()),
    ({"type": "repository-view", "format": "*", "repository": "*", "actions": ["ADD"]}, {"anonymous-write"}, {"account-all-repositories"}),
    ({"type": "repository-view", "format": "pypi", "repository": "*", "actions": ["ALL"]}, {"anonymous-write", "anonymous-read"}, set()),
    ({"type": "repository-view", "format": "pypi", "repository": "*-pypi", "actions": ["READ"]}, {"anonymous-read"}, set()),
    ({"type": "repository-view", "format": "npm", "repository": "*", "actions": ["ALL"]}, set(), set()),
    ({"type": "repository-view", "format": "pypi", "repository": "other", "actions": ["ALL"]}, set(), set()),
    ({"type": "repository-content-selector", "format": "*", "repository": "*", "actions": ["EDIT"]}, {"anonymous-write"}, set()),
    ({"type": "repository-admin", "format": "*", "repository": "*", "actions": ["READ"]}, set(), set()),
])
def test_what_an_account_can_do(privilege, nobody, account):
    anonymous, ci = ({"id": n, "status": "active", "roles": ["loop"]} for n in ("anonymous", "ci"))
    has = {"privileges": {"p": privilege}, "repositories": [HOSTED]}
    assert set(server(**has, users=[anonymous], anonymous={"enabled": True, "user": "anonymous"})) == nobody
    assert server(**has, users=[anonymous]) == {}                                       # anonymous access is off
    assert set(server(**has, users=[ci])) == account
    assert server(**has, users=[ci | {"status": "disabled"}]) == {} == server(**has | {"privileges": None}, users=[ci])


def test_the_first_password():
    boss = {"id": "admin", "status": "changepassword", "roles": ["r"]}
    assert server(privileges={"p": {"type": "wildcard", "pattern": "nexus:*"}}, users=[boss]) == {"first-password": "low"}
    assert server(privileges={"p": {"type": "wildcard", "pattern": "nexus:*"}}, users=[boss | {"status": "active"}]) == {}


def test_the_packages():
    assert server(repositories=[HOSTED, WORLD, GROUP]) == {"dependency-confusion": "medium"}
    assert server(repositories=[HOSTED, WORLD, GROUP | {"members": ["world", "own", "all", "gone"]}]) == {"dependency-confusion": "medium"}
    for changed in ([HOSTED | {"empty": True}, WORLD, GROUP], [HOSTED, WORLD | {"routing_rule": "no-internal"}, GROUP],
                    [HOSTED, WORLD | {"remote": "https://pypi.example.com"}, GROUP], [HOSTED, WORLD],
                    [HOSTED, WORLD, GROUP | {"format": "maven2"}]):                     # not measured on Maven: not said
        assert server(repositories=changed) == {}
    assert server(repositories=[HOSTED | {"write_policy": "ALLOW"}]) == {"redeploy-allowed": "low"}
    assert server(repositories=[HOSTED | {"write_policy": "ALLOW", "empty": True}]) == {}
    assert server(repositories=[HOSTED | {"write_policy": "ALLOW", "empty": None}]) == {"redeploy-allowed": "low"}
    assert server(repositories=[HOSTED | {"write_policy": "DENY"}]) == {}
    assert server(repositories=[WORLD | {"remote": "http://pypi.example.com"}]) == {"proxy-http": "medium"}


def test_what_the_account_does_not_see_is_said():
    refused = (403, None, "Nexus/3.99.2-01 (COMMUNITY)")
    one = [200, [r for r in ANSWERS["/repositorySettings"][1] if r["name"] == "npm-a"], "Nexus/3.99.2-01 (COMMUNITY)"]
    inv = read({"/repositorySettings": one, "/security/users": refused, "/security/privileges": refused,
                "/components?repository=npm-a": refused})
    assert inv["users"] is None and inv["roles"] is None and len(inv["repositories"]) == 1 and inv["repositories"][0]["empty"] is None
    assert {"/security/users: HTTP 403", "/security/privileges: HTTP 403", "/components?repository=npm-a: HTTP 403",
            "repository npm-all: its settings are not shown to this account"} <= set(inv["unreadable"])
    assert ("posture-unreadable", "") in of(inv) and read(repositories=["npm-a", "gone"])["unreadable"] == [
        "repository gone: its settings are not shown to this account"]


def test_every_repository_and_the_limit(monkeypatch):
    monkeypatch.setattr(posture, "MAX_REPOSITORIES", 3)
    inv = read()
    assert len(inv["repositories"]) == 3 and inv["unreadable"] == ["11 repositories, only the first 3 were read"]


def test_nothing_read_is_not_a_pass(tmp_path, capsys, monkeypatch):
    argv = ["recon", "nexus", "--api", SERVER, "--out", str(tmp_path / "n.json")]
    for answer, said in (((401, None, None), "did not accept the account of NEXUS_USERNAME and NEXUS_PASSWORD"),
                         ((404, None, None), "did not answer as a Nexus Repository 3 server does (HTTP 404)"),
                         ((200, {"items": []}, None), "did not answer as a Nexus Repository 3 server does (HTTP 200)"),
                         ((200, [], None), "no repository could be read on nexus.example.com")):
        monkeypatch.setattr(posture, "http_fetch", lambda *a, answer=answer: fake({"/repositorySettings": answer}))
        assert main(argv) == 2 and said in capsys.readouterr().err and not (tmp_path / "n.json").exists()
    assert main([*argv, "--repo", "../x"]) == 2 and "not the name of a Nexus repository" in capsys.readouterr().err
    monkeypatch.delenv("NEXUS_PASSWORD")
    assert main(argv) == 2 and "set NEXUS_USERNAME and NEXUS_PASSWORD" in capsys.readouterr().err


def test_the_command(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake())
    out = tmp_path / "n.json"
    assert main(["recon", "nexus", "--api", SERVER, "--out", str(out)]) == 0
    said = capsys.readouterr().out
    assert "11 repositories read, 8 finding(s)" in said and "[critical] nexus.example.com: Anybody can change packages" in said
    assert json.loads(out.read_text(encoding="utf-8"))["repositories"][0]["name"] == REPOSITORIES[0]


def test_its_version_is_looked_up_in_the_nvd():
    """OSV knows a few old advisories of Nexus only; the NVD files them under one name."""
    in_cluster = {"format": "aisec-inventory", "cloud": "kubernetes", "pods": [
        {"namespace": "tools", "name": "nexus", "images": ["docker.io/sonatype/nexus3:3.76.1"]}]}
    asked = []

    class Nvd:
        def cves(self, vendor, product, version, update="*"):
            asked.append((vendor, product, version))
            return [{"id": "CVE-2026-3199", "descriptions": [{"lang": "en", "value": "Task management"}], "configurations": [{"nodes": [
                {"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                               "versionStartIncluding": "3.22.1", "versionEndExcluding": "3.91.0"}]}]}]}]
    document = versions.correlate([read()], None, nvd=Nvd())
    finding, = document["findings"] if isinstance(document, dict) else document
    title = finding["title"] if isinstance(finding, dict) else finding.title
    assert asked == [("sonatype", "nexus_repository_manager", "3.76.1")] and "Nexus Repository" in title and "3.76.1" in title
    _, unknown = versions.components([in_cluster])
    assert [(u["name"], u["version"]) for u in unknown] == [("sonatype/nexus3", "3.76.1")]
