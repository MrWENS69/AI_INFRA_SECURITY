"""aisec recon bitbucket: answers in the shape of Atlassian's published definition of the API (2.0), for a repository set
wrong on purpose and one set right, the rules, and what the collector keeps of an answer. No account was at hand: the
command was not run on a real workspace."""
import json
from urllib.parse import unquote, urlsplit

import pytest

from aisec.cli import main
from aisec.collectors.bitbucket import posture
from aisec.ingest import bitbucket_posture as rules
from aisec.ingest import detect_format

HIDDEN = "s3cr3t-value"
WRONG, RIGHT, SHARED = "/repositories/example/wrong", "/repositories/example/right", "/workspaces/example"
MODEL = {"development": {"name": "develop", "use_mainbranch": False}, "production": {"name": "main", "use_mainbranch": True},
         "branch_types": [{"kind": "release", "prefix": "release/"}]}


def rule(kind, pattern="main", **more):
    return {"id": 1, "kind": kind, "branch_match_kind": "glob", "pattern": pattern, "users": [], "groups": [], "value": None} | more


HELD = [rule("push"), rule("force"), rule("delete"), rule("require_approvals_to_merge", value=1),
        rule("reset_pullrequest_approvals_on_change"), rule("require_passing_builds_to_merge", value=1), rule("enforce_merge_checks")]


def answers():
    return {
        "/repositories/example": [
            {"full_name": "example/wrong", "is_private": True, "fork_policy": "allow_forks", "mainbranch": {"name": "main"}},
            {"full_name": "example/right", "is_private": True, "fork_policy": "no_public_forks", "mainbranch": {"name": "main"}}],
        RIGHT: {"full_name": "example/right", "is_private": True, "fork_policy": "no_public_forks", "mainbranch": {"name": "main"}},
        f"{SHARED}/hooks": [], f"{SHARED}/pipelines-config/variables": [{"key": "NPM_TOKEN", "value": HIDDEN, "secured": False}],
        f"{WRONG}/branch-restrictions": [rule("push", "release/*")], f"{WRONG}/effective-branching-model": MODEL,
        f"{WRONG}/pipelines_config": {"enabled": True},
        f"{WRONG}/pipelines_config/variables": [{"key": "DB_PASSWORD", "value": HIDDEN, "secured": False},
                                                {"key": "API_TOKEN", "secured": True}, {"key": "REGION", "value": "eu", "secured": False}],
        f"{WRONG}/environments": [{"uuid": "{e1}", "name": "Production"}],
        f"{WRONG}/deployments_config/environments/{{e1}}/variables": [{"key": "AWS_SECRET_ACCESS_KEY", "value": HIDDEN, "secured": False}],
        f"{WRONG}/hooks": [{"uuid": "h1", "active": True, "url": f"http://ci.example.com/{HIDDEN}", "secret_set": False},
                           {"uuid": "h2", "active": True, "url": f"https://ci.example.com/{HIDDEN}", "secret_set": False},
                           {"uuid": "h3", "active": False, "url": "http://ci.example.com/", "secret_set": False}],
        f"{RIGHT}/branch-restrictions": HELD, f"{RIGHT}/effective-branching-model": MODEL, f"{RIGHT}/pipelines_config": {"enabled": True},
        f"{RIGHT}/pipelines_config/variables": [{"key": "API_TOKEN", "secured": True}], f"{RIGHT}/environments": [],
        f"{RIGHT}/hooks": [{"uuid": "h9", "active": True, "url": "https://ci.example.com/", "secret_set": True}]}


def server(found):
    def fetch(url):
        assert url.startswith(posture.API + "/")
        path = unquote(urlsplit(url[len(posture.API):]).path)
        if path not in found:
            return 404, {"type": "error"}, None
        body = found[path]
        return (body, {"type": "error"}, None) if isinstance(body, int) else \
            (200, {"values": body, "pagelen": 50} if isinstance(body, list) else body, None)
    return fetch


def collect(found=None, repositories=()):
    return posture.collect("example", list(repositories), fetch=server(found or answers()))


def of(inv, name):
    base = f"bitbucket.org/example{name}"
    return {(f.rule_id.removeprefix("bitbucket-"), f.location.removeprefix(base).strip()): f.severity.label
            for f in rules.parse(inv) if f.resource.endswith(" " + base)}


def test_a_repository_set_wrong_and_one_set_right():
    inv = collect()
    assert detect_format(inv) == "bitbucket-posture" and inv["unreadable"] == []
    assert of(inv, "/right") == {} and of(inv, "") == {("variable-secret", "variable NPM_TOKEN"): "medium"}
    assert of(inv, "/wrong") == {
        ("branch-unprotected", "branch main"): "medium", ("public-forks", "forking"): "low",
        ("variable-secret", "variable DB_PASSWORD"): "medium",
        ("variable-secret", "environment Production variable AWS_SECRET_ACCESS_KEY"): "medium",
        ("webhook-http", "webhook h1"): "high", ("webhook-no-secret", "webhook h2"): "low"}
    assert HIDDEN not in json.dumps(inv)


@pytest.mark.parametrize("restriction,branch,held", [
    (rule("push"), "main", True), (rule("push"), "Main", False), (rule("push"), "main2", False), (rule("push", "*"), "release/1", True),
    (rule("push", "foo*"), "foobar", True), (rule("push", "foo*"), "barfoo", False), (rule("push", "rel.*"), "relx1", False), (rule("push", ""), "main", False),
    ({"branch_match_kind": "branching_model", "branch_type": "production"}, "main", True),
    ({"branch_match_kind": "branching_model", "branch_type": "development"}, "main", False),
    ({"branch_match_kind": "branching_model", "branch_type": "development"}, "develop", True),
    ({"branch_match_kind": "branching_model", "branch_type": "release"}, "release/1", True),
    ({"branch_match_kind": "branching_model", "branch_type": "hotfix"}, "main", False)])
def test_which_branch_a_restriction_is_for(restriction, branch, held):
    model = {"types": MODEL["branch_types"], "development": MODEL["development"],
             "production": MODEL["production"] if branch == "main" else {"name": "main", "use_mainbranch": False}}
    assert rules.covers(restriction, branch, model) is held


def branch(*restrictions, pipelines=True):
    found = answers() | {f"{RIGHT}/branch-restrictions": list(restrictions), f"{RIGHT}/pipelines_config": {"enabled": pipelines}}
    return {name: severity for (name, _), severity in of(collect(found), "/right").items()}


def test_what_the_restrictions_hold_back():
    def without(*kinds):
        return branch(*[r for r in HELD if r["kind"] not in kinds])
    assert without() == {} and without("push") == {"branch-unprotected": "medium"} == branch()
    assert without("force") == {"branch-force-push": "low"}
    assert without("enforce_merge_checks") == {"merge-checks-advisory": "medium"}
    assert without("reset_pullrequest_approvals_on_change") == {"approval-kept": "low"}
    assert without("require_passing_builds_to_merge") == {"merge-no-checks": "medium"}
    assert without("require_approvals_to_merge") == {"merge-no-approval": "low"}
    assert branch(rule("push"), rule("force"), rule("restrict_merges"), pipelines=False) == {}


def test_a_branching_model_that_was_not_read_claims_nothing():
    found = answers() | {f"{RIGHT}/branch-restrictions": [r | {"branch_match_kind": "branching_model", "branch_type": "production", "pattern": ""} for r in HELD]}
    assert of(collect(found), "/right") == {}
    found[f"{RIGHT}/effective-branching-model"] = 403
    inv = collect(found)
    assert of(inv, "/right") == {} and inv["unreadable"] == [f"{RIGHT}/effective-branching-model: HTTP 403"]


def test_what_is_refused_is_said_and_not_reported_as_wrong():
    refused = [f"{RIGHT}{p}" for p in ("/branch-restrictions", "/pipelines_config", "/pipelines_config/variables", "/environments", "/hooks")]
    inv = collect(answers() | dict.fromkeys(refused + [f"{SHARED}/hooks", f"{SHARED}/pipelines-config/variables"], 403), ["right"])
    findings = rules.parse(inv)
    assert [f.rule_id for f in findings] == ["bitbucket-posture-unreadable"] and findings[0].severity.label == "info"
    assert all(any(line.startswith(p + ": HTTP 403") for line in inv["unreadable"]) for p in refused)


def test_pipelines_never_turned_on_is_not_a_refusal():
    found = {k: v for k, v in answers().items() if not k.startswith(f"{RIGHT}/pipelines_config") and k != f"{RIGHT}/environments"}
    inv = collect(found, ["right"])
    assert inv["unreadable"] == [] and inv["repositories"][0]["pipelines"] is None


@pytest.mark.parametrize("following,names,said", [
    (posture.API + "/repositories/example?pagelen=50&page=2", ["a", "b"], []),
    ("https://api.bitbucket.org.example.com/2.0/repositories/example?page=2", ["a"], ["/repositories/example: only the first 1 were read"])])
def test_the_next_page_is_read_from_the_api_and_from_nowhere_else(following, names, said):
    asked = []

    def fetch(url):
        asked.append(url)
        return 200, {"values": [{"full_name": "a"}], "next": following} if len(asked) == 1 else {"values": [{"full_name": "b"}]}, None
    reader = posture.BitbucketPosture(fetch, posture.API)
    assert [i["full_name"] for i in reader.listed("/repositories/example")] == names and reader.unreadable == said
    assert all(u.startswith("https://api.bitbucket.org/2.0/") for u in asked)


def test_nothing_read_is_not_a_pass(monkeypatch, tmp_path, capsys):
    with pytest.raises(ValueError, match="no repository of example could be read.*HTTP 404.*BITBUCKET_TOKEN"):
        collect({"/none": []})
    with pytest.raises(ValueError, match="the list is empty"):
        collect({"/repositories/example": []})
    for name in ("../x", "a/b", "a?b", ""):
        with pytest.raises(ValueError, match="not the name"):
            collect(repositories=[name])
    monkeypatch.setattr(posture, "http_fetch", lambda *a, **k: server(answers()))
    out = tmp_path / "bb.json"
    assert main(["recon", "bitbucket", "--workspace", "example", "--repo", "right", "--out", str(out)]) == 0
    assert "bitbucket.org: 1 repository(ies) read, 1 finding(s)" in capsys.readouterr().out
    assert main(["recon", "bitbucket", "--workspace", "example", "--repo", "none", "--out", str(out)]) == 2
    assert main(["run", "-i", str(out), "--kb", str(tmp_path / "kb.db"), "--out", str(tmp_path / "run")]) == 0
