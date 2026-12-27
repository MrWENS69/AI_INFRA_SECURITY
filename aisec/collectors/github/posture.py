"""GitHub repository posture (``aisec recon github``, collector kind ``github-posture``).

Read-only REST calls with the token of ``GITHUB_TOKEN`` / ``GH_TOKEN`` (fine-grained: "Administration", "Secret
scanning alerts", "Dependabot alerts", "Code scanning alerts" and "Webhooks" read access; or no token for what a
public repository shows to anyone). Each part the token cannot read is listed under ``unreadable`` instead of failing,
so the report says what was not checked.

Nothing secret is kept: deploy keys lose their key, webhooks their secret and the query string of their URL, and
secret-scanning alerts are reduced to their type and location (the API returns the secret itself).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

import requests

from aisec.collectors.base import Context, as_list, register
from aisec.core.models import findings_document
from aisec.ingest import github_posture as posture_parser

FORMAT = posture_parser.FORMAT
API = "https://api.github.com"
REPO = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
MAX_PAGES = 10

# (status, json or None, next page URL or None)
Fetch = Callable[[str], tuple[int, object, str | None]]


def token_from_env() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None


def http_fetch(token: str | None, timeout: int = 20) -> Fetch:
    session = requests.Session()
    session.headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                            "User-Agent": "aisec-github-posture"})
    if token:
        session.headers["Authorization"] = f"Bearer {token}"

    def fetch(url: str) -> tuple[int, object, str | None]:
        r = session.get(url, timeout=timeout)
        try:
            body = r.json()
        except ValueError:
            body = None
        return r.status_code, body, r.links.get("next", {}).get("url")

    return fetch


def _clean_url(url: str) -> str:
    """Scheme, host and path only: user info and query strings can carry tokens."""
    parts = urlsplit(url or "")
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


class GitHubPosture:
    def __init__(self, repo: str, fetch: Fetch, api: str = API):
        if not REPO.match(repo):
            raise ValueError(f"not an owner/name repository: {repo!r}")
        if not api.startswith("https://"):
            raise ValueError(f"the API URL must be https:// (the token is sent to it): {api!r}")
        self.repo, self.fetch, self.api = repo, fetch, api.rstrip("/")
        self.unreadable: list[str] = []

    def _get(self, path: str, many: bool = False):
        url = f"{self.api}/repos/{self.repo}{path}"
        items: list = []
        for _ in range(MAX_PAGES if many else 1):
            status, body, nxt = self.fetch(url)
            if status != 200:
                self.unreadable.append(f"{path or '/'}: HTTP {status}")
                return None
            if not many:
                return body
            items += body if isinstance(body, list) else []
            if not nxt:
                break
            url = nxt
        return items

    def collect(self) -> dict:
        repo = self._get("") or {}
        branch = repo.get("default_branch") or "main"
        rulesets = []
        for rs in self._get("/rulesets", many=True) or []:
            detail = self._get(f"/rulesets/{int(rs['id'])}") or rs
            rulesets.append({k: detail.get(k) for k in ("id", "name", "target", "enforcement", "bypass_actors",
                                                       "current_user_can_bypass", "conditions")})
        keys = self._get("/keys", many=True)
        hooks = self._get("/hooks", many=True)
        secrets = self._get("/secret-scanning/alerts?state=open&per_page=100", many=True)
        dependabot = self._get("/dependabot/alerts?state=open&per_page=100", many=True)
        code = self._get("/code-scanning/alerts?state=open&per_page=100", many=True)
        return {
            "format": FORMAT,
            "repo": self.repo,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "repository": {k: repo.get(k) for k in (
                "visibility", "default_branch", "archived", "allow_forking", "delete_branch_on_merge",
                "web_commit_signoff_required", "security_and_analysis")},
            "branch_rules": self._get(f"/rules/branches/{branch}", many=True),
            "rulesets": rulesets,
            "actions_permissions": self._get("/actions/permissions"),
            "workflow_permissions": self._get("/actions/permissions/workflow"),
            "private_vulnerability_reporting": self._get("/private-vulnerability-reporting"),
            "deploy_keys": None if keys is None else [
                {k: d.get(k) for k in ("id", "title", "read_only", "created_at", "last_used", "verified")} for d in keys],
            "hooks": None if hooks is None else [{
                "id": h.get("id"), "active": h.get("active"), "events": h.get("events"),
                "url": _clean_url((h.get("config") or {}).get("url", "")),
                "insecure_ssl": str((h.get("config") or {}).get("insecure_ssl", "0")),
                "has_secret": bool((h.get("config") or {}).get("secret")),
            } for h in hooks],
            "secret_scanning_alerts": None if secrets is None else [
                {"number": a.get("number"), "secret_type": a.get("secret_type_display_name") or a.get("secret_type"),
                 "validity": a.get("validity"), "push_protection_bypassed": a.get("push_protection_bypassed")}
                for a in secrets],
            "dependabot_alerts": None if dependabot is None else [{
                "number": a.get("number"),
                "severity": (a.get("security_advisory") or {}).get("severity"),
                "ghsa": (a.get("security_advisory") or {}).get("ghsa_id"),
                "cve": (a.get("security_advisory") or {}).get("cve_id"),
                "package": ((a.get("dependency") or {}).get("package") or {}).get("name"),
                "manifest": (a.get("dependency") or {}).get("manifest_path"),
            } for a in dependabot],
            "code_scanning_alerts": None if code is None else [{
                "number": a.get("number"), "rule": (a.get("rule") or {}).get("id"),
                "severity": (a.get("rule") or {}).get("security_severity_level") or (a.get("rule") or {}).get("severity"),
                "path": ((a.get("most_recent_instance") or {}).get("location") or {}).get("path"),
            } for a in code],
            "unreadable": self.unreadable,
        }


def collect(repos: list[str], token: str | None = None, api: str = API, fetch: Fetch | None = None) -> list[dict]:
    fetch = fetch or http_fetch(token if token is not None else token_from_env())
    return [GitHubPosture(r, fetch, api).collect() for r in repos]


@register("github-posture", keys={"repos", "api"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``github-posture``: settings of each ``repos`` entry (owner/name), token from GITHUB_TOKEN / GH_TOKEN."""
    docs = collect(as_list(spec.get("repos")), api=spec.get("api") or API)
    findings = [f for d in docs for f in posture_parser.parse(d)]
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out
