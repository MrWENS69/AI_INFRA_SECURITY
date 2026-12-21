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
        path = url.split("/repos/wens/app", 1)[1]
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
