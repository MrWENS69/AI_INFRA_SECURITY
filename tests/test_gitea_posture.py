"""aisec recon gitea: the inventories recorded on a Gitea 28.5.0 and a Forgejo 17.0.5 set up for this (an organization
with a repository set wrong on purpose, one set right, one as the server creates it), the rules, and what the collector
keeps of an answer."""
import json
from urllib.parse import unquote

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.gitea import posture
from aisec.ingest import detect_format, gitea_posture
from aisec.ingest.gitea_posture import applied, matches

HIDDEN = "s3cr3t-value"
LAB = {name: json.loads((FIXTURES / "gitea" / f"posture-{name}-lab.json").read_text(encoding="utf-8")) for name in ("gitea", "forgejo")}


def of(inv, path=""):
    return {(f.rule_id, f.location.removeprefix(f"git.example.com/{path}").strip()): f.severity.label for f in gitea_posture.parse(inv)
            if f.location.split()[0] == f"git.example.com/{path}"}


@pytest.mark.parametrize("server", LAB)
def test_the_three_repositories_of_the_lab(server):
    inv = LAB[server]
    assert detect_format(inv) == "gitea-posture"
    assert of(inv, "lab/set-right") == {}
    assert of(inv, "lab/as-created") == {("gitea-branch-unprotected", "branch main"): "high", ("gitea-tag-unprotected", "tags"): "low"}
    assert of(inv, "lab") == {("gitea-variable-secret", "variable REGISTRY_PASSWORD"): "medium"}
    wrong = {("gitea-branch-direct-push", "branch main"): "medium", ("gitea-merge-no-checks", "branch main"): "medium",
             ("gitea-tag-unprotected", "tags"): "low", ("gitea-deploy-key-write", "deploy key 1"): "high",
             ("gitea-webhook-http", "webhook 1"): "high", ("gitea-variable-secret", "variable DEPLOY_TOKEN"): "medium"}
    if server == "gitea":        # a Forgejo rule never allows a force push, and this one refused the mirror
        mirror = inv["repositories"][[r["path"] for r in inv["repositories"]].index("lab/set-wrong")]["mirrors"][0]["name"]
        wrong |= {("gitea-branch-force-push", "branch main"): "high", ("gitea-mirror-http", f"mirror {mirror}"): "high"}
    assert of(inv, "lab/set-wrong") == wrong
    assert {f.cloud for f in gitea_posture.parse(inv)} == {server}


@pytest.mark.parametrize("pattern,branch,expected", [
    ("main", "main", True), ("MAIN", "main", True), ("Mai*", "main", False), ("*", "main", True), ("*", "release/1", False),
    ("**", "release/1", True), ("release/*", "release/1/hot", False), ("release/**", "release/1/hot", True), ("**/hot", "release/1/hot", True),
    ("rel-?", "rel-a", True), ("rel-?", "rel-/", False), ("rel-[ab]", "rel-b", True), ("rel-[!ab]", "rel-b", False), ("rel-[a-c]", "rel-c", True),
    ("{dev,main}", "main", True), ("{dev,main}*", "develop", True), ("a.b", "a-b", False), ("a?b", "a.b", True),
    ("\\*", "*", True), ("\\*", "main", False), ("[a", "[a", True), ("{a", "a", False)])
def test_the_globs_of_the_servers(pattern, branch, expected):
    assert matches(pattern, branch) is expected


def rule(name, **settings):
    return {"rule_name": name, "enable_push": False, "enable_push_whitelist": False, "enable_merge_whitelist": False,
            "required_approvals": 1, "enable_status_check": True, "created_at": "2026-01-02T00:00:00Z",
            "block_admin_merge_override": True} | settings


def test_which_rule_applies():
    """Each server was asked which rule covers which branch, for 44 sets of rules: the same as here, 1056 times."""
    every, own = rule("*", created_at="2026-01-01T00:00:00Z"), rule("main")
    assert applied([every, own], "main") is own                                                          # Forgejo: no glob first
    assert applied([every, rule("m*")], "main") is every                                                 # then the oldest
    first, second = every | {"priority": 1}, own | {"priority": 2}
    assert applied([second, first], "main") is first and applied([first], "a/b") is None                # Gitea: the order of the page


def branch(rules, software="gitea", settings=None):
    inv = {"format": "aisec-gitea-posture", "server": "git.example.com", "instance": {"software": software}, "repositories": [
        {"path": "a/b", "settings": {"default_branch": "main", "has_actions": True} | (settings or {}), "protected_branches": rules}]}
    return {f.rule_id.removeprefix("gitea-"): f for f in gitea_posture.parse(inv)}


def test_what_a_rule_holds_back():
    assert set(branch([])) == {"branch-unprotected"} and branch(None) == {} and branch([rule("main")]) == {}
    # nobody pushes to an empty repository's branch yet, and nobody to an archived one
    assert branch([], settings={"empty": True}) == {} and branch([], settings={"archived": True}) == {}
    assert set(branch([rule("main", enable_push=True)])) == {"branch-direct-push"}
    assert branch([rule("main", enable_push=True, enable_push_whitelist=True)]) == {}
    assert set(branch([rule("main", enable_push=True, enable_force_push=True)])) == {"branch-direct-push", "branch-force-push"}
    assert branch([rule("main", enable_force_push=True)]) == {}                    # checked: refused when push is disabled
    assert set(branch([rule("main", required_approvals=0)])) == {"merge-no-approval"}
    assert branch([rule("main", required_approvals=0, enable_merge_whitelist=True)]) == {}
    assert set(branch([rule("main", enable_status_check=False)])) == {"merge-no-checks"}
    assert branch([rule("main", enable_status_check=False)], settings={"has_actions": False}) == {}       # no workflow to wait for
    ignored = branch([rule("*", priority=1, enable_push=True), rule("main", priority=2)])
    assert set(ignored) == {"branch-rule-ignored", "branch-direct-push"} and "above '*'" in ignored["branch-rule-ignored"].remediation


@pytest.mark.parametrize("software,field,advice", [("gitea", "block_admin_merge_override", "block administrators"),
                                                   ("forgejo", "apply_to_admins", "apply the rule to repository administrators")])
def test_an_administrator_who_can_merge_against_the_rule(software, field, advice):
    def of(value, **settings):                          # each server has one of the two settings
        given = rule("main", **settings)
        del given["block_admin_merge_override"]
        return branch([given | {field: value}], software)
    found = of(False)
    assert set(found) == {"branch-admin-bypass"} and advice in found["branch-admin-bypass"].remediation
    assert "Update" not in found["branch-admin-bypass"].remediation and of(True) == {}
    assert "branch-admin-bypass" not in of(False, required_approvals=0, enable_status_check=False)


def test_an_older_server_never_holds_an_administrator_back():
    """Measured on Gitea 1.16 to 1.22: the pull request without its approval was merged by an administrator (#708)."""
    older = rule("main")
    del older["block_admin_merge_override"]
    found = branch([older])
    assert set(found) == {"branch-admin-bypass"} and "no setting for it. Update Gitea" in found["branch-admin-bypass"].remediation


# ---- the collector ----------------------------------------------------------------------------------------------------
def fake(answers, asked=None):
    """The header is the number of items there are in all, as both servers send it for some lists; None for the others."""
    def fetch(url):
        path = unquote(url.split("/api/v1", 1)[1])
        if asked is not None:
            asked.append(path)
        path, _, page = path.partition("?limit=50&page=")
        body = answers.get(path)
        if body is None or isinstance(body, int):
            return body or 404, {"message": "refused"}, None
        if isinstance(body, tuple):
            return 200, body[int(page) - 1], str(sum(map(len, body)))
        return 200, body, None
    return fetch


REPOSITORY = {
    "/version": {"version": "28.5.0"},
    "/repos/a/b": {"full_name": "a/b", "default_branch": "main", "clone_url": f"https://u:{HIDDEN}@git.example.com/a/b.git"},
    "/repos/a/b/branch_protections": [rule("main", push_whitelist_usernames=[HIDDEN])],
    "/repos/a/b/tag_protections": 403, "/repos/a/b/tags?limit=1": [{"name": "v1", "message": HIDDEN}],
    "/repos/a/b/hooks": [{"id": 1, "active": True, "authorization_header": "Bearer " + HIDDEN,
                          "config": {"url": f"http://u:{HIDDEN}@hooks.example.com:8080/in?token={HIDDEN}", "content_type": "json"}}],
    "/repos/a/b/keys": ([{"id": n, "title": f"k{n}", "read_only": True, "key": "ssh-ed25519 " + HIDDEN} for n in range(50)],
                        [{"id": 50, "title": "k50", "read_only": False}]),
    "/repos/a/b/actions/variables": [{"name": "A_TOKEN", "data": HIDDEN}],
    "/repos/a/b/push_mirrors": [{"remote_name": "m", "remote_address": f"https://u:{HIDDEN}@mirror.example.com/x.git", "last_error": HIDDEN}],
}
ORGANIZATION = REPOSITORY | {
    "/orgs/a": {"name": "a", "email": HIDDEN, "visibility": "public"}, "/orgs/a/hooks": [], "/orgs/a/actions/variables": [],
    "/orgs/a/repos": [{"full_name": "a/b"}, {"full_name": "../x"}]}
SERVER = "https://git.example.com"


def test_no_secret_is_kept_and_what_is_refused_is_said():
    asked = []
    inv = posture.collect(["a/b"], api=SERVER, fetch=fake(REPOSITORY, asked))
    assert HIDDEN not in json.dumps(inv)
    read, = inv["repositories"]
    assert read["hooks"] == [{"id": 1, "active": True, "url": "http://hooks.example.com:8080/in"}]
    assert read["variables"] == [{"name": "A_TOKEN"}] and read["mirrors"] == [{"name": "m", "url": "https://mirror.example.com/x.git"}]
    assert len(read["deploy_keys"]) == 51                                             # both pages
    assert [p for p in asked if "/hooks" in p] == ["/repos/a/b/hooks?limit=50&page=1"]   # a list that comes whole is asked for once
    assert read["protected_tags"] is None and inv["unreadable"] == ["/repos/a/b/tag_protections: HTTP 403"]
    assert {f.rule_id for f in gitea_posture.parse(inv)} == {"gitea-webhook-http", "gitea-variable-secret", "gitea-deploy-key-write",
                                                            "gitea-posture-unreadable"}


def test_a_rule_of_a_server_older_than_1_19():
    """It has the name of its branch and no other: the branch was said not to be protected (#708)."""
    older = rule("main", branch_name="main")
    del older["rule_name"], older["block_admin_merge_override"]
    inv = posture.collect(["a/b"], api=SERVER, fetch=fake(REPOSITORY | {
        "/version": {"version": "1.18.5"}, "/repos/a/b/branch_protections": [older]}))
    [read] = inv["repositories"]
    assert [r["rule_name"] for r in read["protected_branches"]] == ["main"] and "branch_name" not in read["protected_branches"][0]
    assert "gitea-branch-unprotected" not in {f.rule_id for f in gitea_posture.parse(inv)}
    both = REPOSITORY | {"/repos/a/b/branch_protections": [rule("release/*", branch_name="main")]}      # the two, from 1.19 on
    assert posture.collect(["a/b"], api=SERVER, fetch=fake(both))["repositories"][0]["protected_branches"][0]["rule_name"] == "release/*"


def test_an_organization_brings_its_repositories(monkeypatch):
    asked = []
    inv = posture.collect(["a/b"], ["a"], SERVER, fetch=fake(ORGANIZATION, asked))
    assert [o["path"] for o in inv["organizations"]] == ["a"] and [r["path"] for r in inv["repositories"]] == ["a/b"]
    assert asked.count("/repos/a/b") == 1 and HIDDEN not in json.dumps(inv)
    monkeypatch.setattr(posture, "MAX_REPOSITORIES", 1)
    two = ORGANIZATION | {"/orgs/a/repos": [{"full_name": "a/b"}, {"full_name": "a/c"}]}
    assert "a: 2 repositories, only the first 1 were read" in posture.collect([], ["a"], SERVER, fetch=fake(two))["unreadable"]


@pytest.mark.parametrize("version,software", [("28.5.0", "gitea"), ("17.0.5+gitea-1.22.0", "forgejo"), ("1.21.11+2", "forgejo"), ("1.22.0+dev-1-gabc", "gitea")])
def test_a_forgejo_says_which_gitea_it_follows(version, software):
    inv = posture.collect(["a/b"], api=SERVER, fetch=fake(REPOSITORY | {"/version": {"version": version}}))
    assert inv["instance"] == {"software": software, "version": version}


def test_nothing_read_is_an_error_not_a_clean_result(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake({"/version": {"version": "28.5.0"}}))
    out = tmp_path / "g.json"
    for argv in (["--repo", "a/b"], [], ["--repo", "../x"], ["--repo", "a/b/c"], ["--org", "a/b"], ["--org", ".."],
                 ["--repo", "a/b", "--token-env", "not-a-name"], ["--repo", "a/b", "--ca-cert", str(tmp_path / "none.pem")]):
        assert main(["recon", "gitea", "--api", SERVER, *argv, "--out", str(out)]) == 2, argv
        assert len(capsys.readouterr().err.strip().splitlines()) == 1 and not out.exists()
    assert main(["recon", "gitea", "--api", "http://git.example.com", "--repo", "a/b", "--out", str(out)]) == 2   # not in clear
    assert "https" in capsys.readouterr().err


def test_cli_and_collector(tmp_path, capsys, monkeypatch):
    from aisec.collectors.base import Context
    monkeypatch.setattr(posture, "http_fetch", lambda *a: fake(ORGANIZATION))
    out = tmp_path / "g.json"
    assert main(["recon", "gitea", "--api", SERVER, "--org", "a", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "git.example.com: 1 repo(s) and 1 organization(s) read, 4 finding(s)" in text
    assert "[high] git.example.com/a/b deploy key 50: Deploy key 'k50' can push" in text
    assert detect_format(json.loads(out.read_text())) == "gitea-posture"
    path = posture.scheduled({"repos": "a/b", "api": SERVER}, Context(out=tmp_path / "s.json", name="gitea-posture", kb=None))
    assert json.loads(path.read_text())["repositories"][0]["path"] == "a/b"
