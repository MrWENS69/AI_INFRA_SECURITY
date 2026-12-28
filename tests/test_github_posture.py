"""aisec recon github: posture collector and findings (recorded from this repository, plus API-shaped fakes)."""
import json

import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.collectors.github import posture
from aisec.ingest import detect_format, github_posture

TOKEN = "tok" + "en-value-" + "x" * 12   # built at run time
RECORDED = json.loads((FIXTURES / "github" / "posture-aisec-repo.json").read_text())


def rules(findings):
    return {f.rule_id for f in findings}


def test_recorded_repository():
    assert detect_format(RECORDED) == "github-posture"
    found = github_posture.parse(RECORDED)
    # the real ruleset: PRs and two CI checks required, no approval, admins may bypass; admin-only parts unreadable
    assert rules(found) == {"gh-branch-no-review", "gh-ruleset-bypass", "gh-posture-unreadable"}
    unread = next(f for f in found if f.rule_id == "gh-posture-unreadable")
    assert "/actions/permissions/workflow: HTTP 403" in unread.description


def fake_api(pages):
    def fetch(url):
        path = url.split("/repos/wens/app", 1)[1] if "/repos/wens/app" in url else url.removeprefix("https://api.github.com")
        status, body, nxt = pages.get(path, (404, {"message": "Not Found"}, None))
        return status, body, nxt
    return fetch


RISKY = {
    "": (200, {"visibility": "public", "default_branch": "main", "security_and_analysis": {
        "secret_scanning": {"status": "disabled"}, "secret_scanning_push_protection": {"status": "disabled"},
        "dependabot_security_updates": {"status": "enabled"}}}, None),
    "/rules/branches/main": (200, [], None),
    "/rulesets": (200, [], None),
    "/actions/permissions": (200, {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False}, None),
    "/actions/permissions/workflow": (200, {"default_workflow_permissions": "write",
                                            "can_approve_pull_request_reviews": True}, None),
    "/private-vulnerability-reporting": (200, {"enabled": False}, None),
    "/keys": (200, [{"id": 7, "key": "ssh-ed25519 AAAA" + "B" * 40, "title": "deploy", "read_only": False,
                     "created_at": "2020-01-01T00:00:00Z", "last_used": None, "verified": True}], None),
    "/hooks": (200, [{"id": 9, "active": True, "events": ["push"], "config": {
        "url": f"http://user:{TOKEN}@hooks.example.com/in?token={TOKEN}", "insecure_ssl": "1"}}], None),
    "/secret-scanning/alerts?state=open&per_page=100": (200, [{"number": 1, "secret_type": "github_personal_access_token",
                                                               "secret": TOKEN, "validity": "active"}], None),
    "/dependabot/alerts?state=open&per_page=100": (200, [{"number": 3, "security_advisory": {
        "severity": "critical", "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-0001"},
        "dependency": {"package": {"name": "requests"}, "manifest_path": "uv.lock"}}], None),
    "/code-scanning/alerts?state=open&per_page=100": (200, [], None),
    "/users/wens/packages?package_type=container&per_page=100": (200, [], None),
}


def test_risky_repository_and_no_secret_kept():
    doc = posture.collect(["wens/app"], fetch=fake_api(RISKY))[0]
    assert TOKEN not in json.dumps(doc) and "AAAA" not in json.dumps(doc)
    assert doc["hooks"][0]["url"] == "http://hooks.example.com/in"
    found = {f.rule_id: f for f in github_posture.parse(doc)}
    assert {"gh-branch-unprotected", "gh-actions-token-write", "gh-actions-can-approve", "gh-actions-all-allowed",
            "gh-actions-sha-pinning-off", "gh-deploy-key-write", "gh-deploy-key-stale", "gh-webhook-http",
            "gh-webhook-insecure-ssl", "gh-webhook-no-secret", "gh-secret-alert", "gh-no-private-vuln-reporting",
            "gh-secret-scanning-off", "gh-push-protection-off", "gh-dependabot-GHSA-aaaa-bbbb-cccc"} <= set(found)
    assert "gh-dependabot-updates-off" not in found and "gh-posture-unreadable" not in found
    assert found["gh-secret-alert"].severity.label == "critical" and found["gh-secret-alert"].validated
    assert found["gh-dependabot-GHSA-aaaa-bbbb-cccc"].cves == ["CVE-2026-0001"]


def test_pagination_and_partial_rules():
    pages = dict(RISKY)
    pages["/rules/branches/main"] = (200, [{"type": "pull_request", "parameters": {
        "required_approving_review_count": 1}}], None)
    pages["/keys"] = (200, [{"id": 1, "title": "a", "read_only": True, "created_at": "2099-01-01T00:00:00Z"}],
                      "https://api.github.com/repos/wens/app/keys?page=2")
    pages["/keys?page=2"] = (200, [{"id": 2, "title": "b", "read_only": False, "created_at": "2099-01-01T00:00:00Z"}],
                             None)
    doc = posture.collect(["wens/app"], fetch=fake_api(pages))[0]
    assert [k["id"] for k in doc["deploy_keys"]] == [1, 2]
    found = rules(github_posture.parse(doc))
    assert {"gh-branch-force-push", "gh-branch-deletion", "gh-branch-no-required-checks"} <= found
    assert "gh-branch-no-review" not in found and "gh-branch-unprotected" not in found


def _version(digest: str, *tags: str) -> dict:
    return {"id": 1, "name": f"sha256:{digest}", "metadata": {"package_type": "container", "container": {"tags": list(tags)}}}


# as GitHub's registry shows them: what is attached to an image is a version of its own, tagged with the image's digest
@pytest.mark.parametrize("versions, tags, attached", [
    ([_version("c", "sha256-b"), _version("b", "1.1", "latest"), _version("a", "1.0")], ["1.1", "latest"], True),
    ([_version("c", "sha256-b.sig"), _version("b", "1.1")], ["1.1"], True),
    ([_version("d"), _version("b", "1.1"), _version("c", "sha256-a"), _version("a", "1.0")], ["1.1"], False),   # only the older one
])
def test_newest_version_of_an_image(versions, tags, attached):
    got = posture.newest_version(versions)
    assert (got["digest"], got["tags"], got["attached"]) == ("sha256:b", tags, attached)
    assert posture.newest_version([_version("a")]) is None


def test_container_images():
    listed = "/orgs/wens/packages?package_type=container&per_page=100"
    pages = {**RISKY, "": (200, {**RISKY[""][1], "visibility": "private", "owner": {"login": "wens", "type": "Organization"}}, None),
             listed: (200, [{"name": "app/api", "visibility": "public", "repository": {"full_name": "Wens/App"}},
                            {"name": "worker", "visibility": "private", "repository": {"full_name": "wens/app"}},
                            {"name": "old-demo", "visibility": "public"},
                            {"name": "other", "visibility": "public", "repository": {"full_name": "wens/other"}}], None),
             "/orgs/wens/packages/container/app%2Fapi/versions?per_page=100": (200, [_version("b", "2")], None),
             "/orgs/wens/packages/container/worker/versions?per_page=100": (
                 200, [_version("c", "sha256-b"), _version("b", "2")], None)}
    doc = posture.collect(["wens/app"], fetch=fake_api(pages))[0]
    found = {(f.rule_id, f.location, f.severity.label) for f in github_posture.parse(doc) if f.rule_id.startswith("ghcr")}
    assert found == {("ghcr-public-from-private", "ghcr.io/wens/app/api", "high"), ("ghcr-unsigned", "ghcr.io/wens/app/api", "low"),
                     ("ghcr-public-no-repository", "ghcr.io/wens/old-demo", "low")}
    assert doc["unreadable"] == ["the versions of the image old-demo: HTTP 404"]
    # the repository is public: its public image is what one expects
    doc["repository"]["visibility"] = "public"
    assert "ghcr-public-from-private" not in rules(github_posture.parse(doc))


def test_container_images_that_cannot_be_listed():
    pages = {**RISKY, "/users/wens/packages?package_type=container&per_page=100": (403, {"message": "Forbidden"}, None)}
    doc = posture.collect(["wens/app"], fetch=fake_api(pages))[0]
    assert doc["images"] is None and doc["unreadable"] == ["the container images: HTTP 403"]
    unread = next(f for f in github_posture.parse(doc) if f.rule_id == "gh-posture-unreadable")
    assert "read:packages" in unread.remediation


@pytest.mark.parametrize("bad", ["wens", "wens/app/x", "../etc", "wens/app?x=1"])
def test_repository_names_checked(bad):
    with pytest.raises(ValueError):
        posture.GitHubPosture(bad, fake_api({}))
    with pytest.raises(ValueError):
        posture.GitHubPosture("wens/app", fake_api({}), api="http://github.example.com/api/v3")


def test_cli(tmp_path, monkeypatch):
    monkeypatch.setattr(posture, "http_fetch", lambda token: fake_api(RISKY))
    out = tmp_path / "gh.json"
    assert main(["recon", "github", "--repo", "wens/app", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["format"] == "aisec-github-posture"
    assert main(["recon", "github", "--repo", "not a repo", "--out", str(out)]) == 2


def test_nothing_read_is_an_error_not_a_clean_result(tmp_path, monkeypatch, capsys):
    """Measured on 28 December 2026 with a name that does not exist: an inventory full of nulls, one info finding, exit 0."""
    monkeypatch.setattr(posture, "http_fetch", lambda token: fake_api({}))
    out = tmp_path / "gh.json"
    assert main(["recon", "github", "--repo", "wens/mistyped", "--out", str(out)]) == 2
    said = capsys.readouterr().err
    assert said.startswith("nothing could be read: wens/mistyped: HTTP 404 (is GITHUB_TOKEN set") and not out.exists()
    # one of them that is read is enough: what is missing of the other is a finding
    monkeypatch.setattr(posture, "http_fetch", lambda token: fake_api(RISKY))
    assert main(["recon", "github", "--repo", "wens/app", "--repo", "wens/mistyped", "--out", str(out)]) == 0
    assert "of wens/mistyped could not be read" in capsys.readouterr().out
