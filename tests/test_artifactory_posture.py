"""aisec recon artifactory: the answers recorded on an Artifactory 7.161.26 and on a 7.77.5 (the free edition) set wrong on
purpose for this; what the paid edition alone answers, in the shape JFrog publishes for it; the rules; and what is kept."""
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.artifactory import posture
from aisec.collectors.intel import versions
from aisec.ingest import artifactory_posture, detect_format

SERVER = "https://artifactory.example.com"
RECORDED = json.loads((FIXTURES / "artifactory" / "answers-7.161.json").read_text(encoding="utf-8"))
REFUSED = (401, {"errors": [{"status": 401, "message": "Authentication is required"}]}, None)
LIST, SETTINGS, TOKENS = "/artifactory/api/repositories", "/artifactory/api/repositories/configurations", "/access/api/v1/tokens"
PERMISSIONS = "/access/api/v2/permissions"

# The paid edition: the fields of JFrog's published definitions (getAllRepositoryConfigurations, getPermissions, getPermissionDetails).
PAID = {
    "LOCAL": [{"key": "own-npm", "packageType": "npm", "rclass": "local", "priorityResolution": False, "description": "Hidden"},
              {"key": "own-first", "packageType": "npm", "rclass": "local", "priorityResolution": True},
              {"key": "own-empty", "packageType": "pypi", "rclass": "local", "priorityResolution": False}],
    "REMOTE": [{"key": "npm-world", "packageType": "npm", "rclass": "remote", "url": "https://registry.npmjs.org", "username": "",
                "includesPattern": "**/*", "excludesPattern": "", "allowAnyHostAuth": False},
               {"key": "npm-filtered", "packageType": "npm", "rclass": "remote", "url": "https://registry.npmjs.org", "username": "",
                "includesPattern": "**/*", "excludesPattern": "@acme/**", "allowAnyHostAuth": False},
               {"key": "partner", "packageType": "generic", "rclass": "remote", "url": "http://files.example.com/x?token=s3cr3t-value",
                "username": "reader-s3cr3t", "password": "s3cr3t-value", "allowAnyHostAuth": True}],
    "VIRTUAL": [{"key": "npm-all", "packageType": "npm", "rclass": "virtual", "repositories": ["own-npm", "npm-world"]},
                {"key": "npm-nested", "packageType": "npm", "rclass": "virtual", "repositories": ["npm-all", "npm-nested", "gone"]},
                {"key": "npm-first", "packageType": "npm", "rclass": "virtual", "repositories": ["own-first", "npm-world"]},
                {"key": "npm-safe", "packageType": "npm", "rclass": "virtual", "repositories": ["own-npm", "npm-filtered"]}]}
ALLOWED = {
    "Anything": {"targets": {"ANY": {}}, "actions": {"users": {"anonymous": ["READ"]}, "groups": {"readers": ["READ"]}}},
    "publish": {"targets": {"ANY LOCAL": {}}, "actions": {"users": {"ci": ["READ", "WRITE"]}, "groups": {"builders": ["DELETE"]}}},
    "drop box/1": {"targets": {"own-npm": {}}, "actions": {"users": {"anonymous": ["WRITE"], "one-writer": ["WRITE"]}, "groups": {}}}}


def paid():
    rows = [{"key": r["key"], "type": kind, "packageType": r["packageType"], "url": f"{SERVER}/artifactory/{r['key']}"}
            for kind, found in PAID.items() for r in found]
    answers = {LIST: (200, rows, None), SETTINGS: (200, PAID, None),
               PERMISSIONS: (200, {"permissions": [{"name": n, "uri": "x"} for n in ALLOWED]}, None),
               f"{PERMISSIONS}/drop%20box%2F1": (200, {"name": "drop box/1", "resources": {"artifact": ALLOWED["drop box/1"]}}, None)}
    for name in ("Anything", "publish"):
        answers[f"{PERMISSIONS}/{name}"] = (200, {"name": name, "resources": {"artifact": ALLOWED[name]}}, None)
    for r in PAID["LOCAL"]:
        answers[f"/artifactory/api/storage/{r['key']}"] = (200, {"children": [] if r["key"] == "own-empty" else [{"uri": "/x"}]}, None)
    return answers


def fake(answers):
    return lambda url: tuple(answers.get(url.removeprefix(SERVER), (404, None, None)))


def read(changes=None, repositories=(), without=None):
    return posture.collect(list(repositories), SERVER, fetch=fake(RECORDED["with"] | (changes or {})),
                           outside=fake(RECORDED["without"] if without is None else without))


def of(inv, repository=""):
    where = "artifactory.example.com" + (f"/{repository}" if repository else "")
    return {(f.rule_id.removeprefix("artifactory-"), f.location.removeprefix(where).strip()): f.severity.label
            for f in artifactory_posture.parse(inv) if f.location.split()[0] == where}


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setenv("ARTIFACTORY_TOKEN", "x")


def test_the_lab():
    inv = read()
    assert detect_format(inv) == "artifactory-posture"
    assert inv["instance"] == {"software": "artifactory", "version": "7.161.26", "edition": "Artifactory OSS"}
    assert inv["unreadable"] == ["/access/api/v2/permissions: HTTP 403",
                                 "/artifactory/api/repositories/configurations: HTTP 400 (the free edition does not give it)"]
    assert inv["anonymous"] == {"enabled": True, "reads": []}           # on, and nothing is given to it
    found = of(inv)
    assert found.pop(("anonymous-enabled", "")) == "low" and found.pop(("posture-unreadable", "")) == "info"
    assert found.pop(("token-no-expiry", "")) == "low"
    ((rule, where), severity), = found.items()
    assert (rule, severity) == ("admin-token-no-expiry", "high") and where.startswith("token ")
    assert of(inv, "partner-clear") == of(inv, "stranger") == {("remote-http", ""): "medium"}
    assert of(inv, "central") == of(inv, "libs-all") == of(inv, "libs-internal") == {}


def test_the_older_lab():
    """Before 7.84.3 the user anonymous could read every repository as soon as anonymous access was on."""
    old = json.loads((FIXTURES / "artifactory" / "answers-7.77.json").read_text(encoding="utf-8"))
    inv = posture.collect([], SERVER, fetch=fake(old["with"]), outside=fake(old["without"]))
    assert inv["instance"]["version"] == "7.77.5" and len(inv["anonymous"]["reads"]) == len(inv["repositories"]) == 6
    found = {rule: severity for (rule, _), severity in of(inv).items()}
    assert found == {"anonymous-read": "medium", "admin-token-no-expiry": "high", "token-no-expiry": "low", "posture-unreadable": "info"}
    said = next(f.description for f in artifactory_posture.parse(inv) if f.rule_id == "artifactory-anonymous-read")
    assert "what is in libs-internal:" in said                          # not the two empty ones, nor what comes from outside


def test_the_paid_edition():
    inv = read(paid(), without={LIST: (200, [{"key": "own-npm"}, {"key": "own-empty"}, {"key": "npm-world"}], None)})
    assert inv["unreadable"] == [] and len(inv["repositories"]) == 10
    found = of(inv)
    assert found[("anonymous-write", "")] == "critical" and found[("anonymous-read", "")] == "medium" and ("anonymous-enabled", "") not in found
    assert found[("account-all-repositories", "user ci")] == found[("account-all-repositories", "group builders")] == "medium"
    assert not {w for _, w in found if "one-writer" in w or "readers" in w}    # one repository; reads only
    assert of(inv, "npm-all") == of(inv, "npm-nested") == {("dependency-confusion", ""): "medium"}      # a virtual one in another
    assert of(inv, "partner") == {("remote-http", ""): "high", ("credential-any-host", ""): "medium"}
    for name in ("npm-first", "npm-safe", "npm-world", "own-npm", "own-first"):     # priority on ours; an exclude pattern
        assert of(inv, name) == {}, name
    said = {f.rule_id: f.description for f in artifactory_posture.parse(inv)}
    assert "packages in own-npm (permission drop box/1)." in said["artifactory-anonymous-write"]
    assert "what is in own-npm:" in said["artifactory-anonymous-read"]              # neither the empty one nor the public one


def test_only_named_fields_are_kept():
    text = json.dumps(read(paid()))
    assert "s3cr3t" not in text and "Hidden" not in text and '"username"' not in text and "http://files.example.com/x" in text
    recorded = json.dumps(read())
    for hidden in ("issuer", "refreshable", "modifiedBy"):
        assert hidden in json.dumps(RECORDED) and hidden not in recorded, hidden


def server(**changes):
    inv = {"format": "aisec-artifactory-posture", "server": "artifactory.example.com", "anonymous": {"enabled": False, "reads": []},
           "tokens": [], "permissions": [], "repositories": [], "unreadable": []}
    return {f.rule_id.removeprefix("artifactory-"): f.severity.label for f in artifactory_posture.parse(inv | changes)}


def test_who_is_let_in():
    own = {"name": "own", "type": "local", "format": "npm", "empty": False}
    write = [{"name": "p", "targets": ["own"], "users": {"anonymous": ["READ", "WRITE"]}, "groups": {}}]
    opened = {"enabled": True, "reads": ["own"]}
    assert server(anonymous=opened, repositories=[own]) == {"anonymous-read": "medium"}
    assert server(anonymous=opened, repositories=[own | {"empty": None}]) == {"anonymous-read": "medium"}       # not known: not a pass
    assert server(anonymous=opened, repositories=[own | {"empty": True}]) == {"anonymous-enabled": "low"}
    assert server(anonymous=opened, repositories=[own | {"type": "remote"}]) == {"anonymous-enabled": "low"}
    assert server(anonymous=opened, repositories=[own], permissions=write) == {"anonymous-read": "medium", "anonymous-write": "critical"}
    assert server(repositories=[own], permissions=write) == {}                       # anonymous access is off: the permission sleeps
    assert server(repositories=[own], permissions=None, tokens=None) == {}


@pytest.mark.parametrize("token, expected", [
    ({"scope": "applied-permissions/admin"}, {"admin-token-no-expiry": "high"}),
    ({"scope": "applied-permissions/admin", "expiry": 1798500000}, {}),
    ({"scope": "applied-permissions/groups:readers"}, {"token-no-expiry": "low"}),
    ({"scope": "applied-permissions/groups:applied-permissions/admin-readers"}, {"token-no-expiry": "low"}),
])
def test_tokens(token, expected):
    assert server(tokens=[{"token_id": "1", "user": "ci"} | token]) == expected


def test_what_is_not_read_is_said(monkeypatch):
    refused = (403, None, None)
    inv = read({TOKENS: refused, "/artifactory/api/storage/libs-internal": refused}, without={LIST: (500, None, None)})
    assert inv["tokens"] is None and inv["anonymous"] == {"enabled": None, "reads": []}
    assert {"/access/api/v1/tokens: HTTP 403", "/artifactory/api/storage/libs-internal: HTTP 403",
            "/artifactory/api/repositories without a token: HTTP 500"} <= set(inv["unreadable"])
    assert read(without={LIST: REFUSED})["anonymous"] == {"enabled": False, "reads": []}
    one = read(repositories=["central", "gone"])
    assert [r["name"] for r in one["repositories"]] == ["central"] and "repository gone: not shown to this token" in one["unreadable"]
    monkeypatch.setattr(posture, "MAX_REPOSITORIES", 2)
    monkeypatch.setattr(posture, "MAX_PERMISSIONS", 1)
    inv = read(paid())
    assert len(inv["repositories"]) == 2 and len(inv["permissions"]) == 1
    assert inv["unreadable"] == ["10 repositories, only the first 2 were read", "/access/api/v2/permissions: only the first 1 were read"]


def test_nothing_read_is_not_a_pass(tmp_path, capsys, monkeypatch):
    argv = ["recon", "artifactory", "--api", SERVER, "--out", str(tmp_path / "a.json")]
    for answer, said in ((REFUSED, "did not accept the token of ARTIFACTORY_TOKEN"),
                         ((404, None, None), "did not answer as an Artifactory server does (HTTP 404)"),
                         ((200, {}, None), "did not answer as an Artifactory server does (HTTP 200)"),
                         ((200, [], None), "no repository could be read on artifactory.example.com (this token is shown none)")):
        monkeypatch.setattr(posture, "http_fetch", lambda *a, answer=answer: fake({LIST: answer}))
        assert main(argv) == 2 and said in capsys.readouterr().err and not (tmp_path / "a.json").exists()
    assert main([*argv, "--repo", "../x"]) == 2 and "not the name of an Artifactory repository" in capsys.readouterr().err
    monkeypatch.delenv("ARTIFACTORY_TOKEN")
    assert main(argv) == 2 and "set ARTIFACTORY_TOKEN" in capsys.readouterr().err


def test_the_command(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda token, *a: fake(RECORDED["with" if token else "without"]))
    out = tmp_path / "a.json"
    for address in (SERVER, SERVER + "/artifactory/"):
        assert main(["recon", "artifactory", "--api", address, "--out", str(out)]) == 0
        said = capsys.readouterr().out
        assert f"{len(RECORDED['with'][LIST][1])} repositories read, 6 finding(s)" in said and "[high]" in said
    assert json.loads(out.read_text(encoding="utf-8"))["server"] == "artifactory.example.com"


def test_its_version_is_looked_up_in_the_nvd():
    asked = []

    class Nvd:
        def cves(self, vendor, product, version, update="*"):
            asked.append((vendor, product, version))
            return []
    versions.correlate([read()], None, nvd=Nvd())
    assert asked == [("jfrog", "artifactory", "7.161.26")]
