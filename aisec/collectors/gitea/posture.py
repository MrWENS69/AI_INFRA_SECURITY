"""Gitea and Forgejo repository and organization posture (``aisec recon gitea``, collector kind ``gitea-posture``).

Read-only REST calls (GET) to your server, with the token of ``GITEA_TOKEN``: scopes ``read:repository`` and
``read:organization``, of an administrator of what is read. To anyone else the server refuses the protection rules, the
webhooks, the keys and the variables (HTTP 403); each part refused is listed under ``unreadable``.

Nothing secret is kept, and that needs care here: to a token that only reads, the API returns the VALUE of the Actions
variables, the whole address of a webhook with the token it may hold, and its Authorization header. Only the fields
named in this module are copied from an answer.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch, clean_url, pick
from aisec.core.inventory import write_inventory
from aisec.ingest import gitea_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "GITEA_TOKEN"
NAME = r"(?!\.{1,2}(?:/|\Z))[A-Za-z0-9_.-]+"       # a repository may be called .profile, never . or ..
REPOSITORY = re.compile(rf"\A{NAME}/{NAME}\Z")
ORGANIZATION = re.compile(rf"\A{NAME}\Z")
MAX_REPOSITORIES = 200      # read from the organizations given, all together

SETTINGS = ("private", "internal", "default_branch", "empty", "archived", "has_actions", "has_pull_requests")
RULE = ("rule_name", "priority", "created_at", "enable_push", "enable_push_whitelist", "enable_force_push",
        "enable_force_push_allowlist", "enable_merge_whitelist", "required_approvals", "enable_status_check",
        "apply_to_admins", "block_admin_merge_override", "unprotected_file_patterns")
DEPLOY_KEY = ("id", "title", "read_only", "created_at")


def api_url(url: str) -> str:
    return forge.api_url(url, "/api/v1", "Gitea or Forgejo")


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-gitea-posture", "X-Total-Count", ca_cert, timeout, sleep)


class GiteaPosture(forge.CountedReader):
    page_size = "limit=50"      # the most a server gives by default (MAX_RESPONSE_ITEMS)

    def _hooks(self, path: str) -> list[dict] | None:
        hooks = self.get(path, many=True)
        return None if hooks is None else [
            pick(h, ("id", "active")) | {"url": clean_url((h.get("config") or {}).get("url", ""))} for h in hooks]

    def _rules(self, path: str) -> list[dict] | None:
        rules = self.rows(path, (*RULE, "branch_name"))
        for rule in rules or []:
            before = rule.pop("branch_name", None)
            if not rule.get("rule_name"):       # the only name a rule had before Gitea 1.19
                rule["rule_name"] = before
        return rules

    def repository(self, path: str) -> dict | None:
        base = f"/repos/{quote(path)}"
        repository = self.get(base)
        if repository is None:
            return None
        mirrors = self.get(f"{base}/push_mirrors", many=True)
        return {
            "path": repository.get("full_name") or path,
            "settings": pick(repository, SETTINGS),
            "protected_branches": self._rules(f"{base}/branch_protections"),
            "protected_tags": self.rows(f"{base}/tag_protections", ("name_pattern",)),
            "has_tags": self.has_any(f"{base}/tags?limit=1"),
            "hooks": self._hooks(f"{base}/hooks"),
            "deploy_keys": self.rows(f"{base}/keys", DEPLOY_KEY),
            "variables": self.rows(f"{base}/actions/variables", ("name",)),
            "mirrors": None if mirrors is None else [
                {"name": m.get("remote_name"), "url": clean_url(m.get("remote_address", ""))} for m in mirrors],
        }

    def organization(self, name: str) -> dict | None:
        base = f"/orgs/{quote(name)}"
        organization = self.get(base)
        if organization is None:
            return None
        return {
            "path": name,
            "settings": pick(organization, ("visibility",)),
            "hooks": self._hooks(f"{base}/hooks"),
            "variables": self.rows(f"{base}/actions/variables", ("name",)),
        }

    def _of(self, organization: str) -> list[str]:
        found = self.get(f"/orgs/{quote(organization)}/repos", many=True) or []
        paths = [r["full_name"] for r in found if isinstance(r, dict) and REPOSITORY.match(str(r.get("full_name")))]
        if len(paths) > MAX_REPOSITORIES:
            self.unreadable.append(f"{organization}: {len(paths)} repositories, only the first {MAX_REPOSITORIES} were read")
        return paths[:MAX_REPOSITORIES]

    def collect(self, repositories: list[str], organizations: list[str]) -> dict:
        for name, pattern, what in ([(r, REPOSITORY, "repository: owner/name") for r in repositories]
                                    + [(o, ORGANIZATION, "organization") for o in organizations]):
            if not pattern.match(name):
                raise ValueError(f"not the name of a Gitea {what} ({name!r})")
        if not repositories and not organizations:
            raise ValueError("name a repository or an organization to read")
        version = str((self.get("/version", quiet=(401, 403, 404)) or {}).get("version") or "")
        for organization in organizations:
            repositories = repositories + self._of(organization)
        return {
            "format": FORMAT,
            "server": urlsplit(self.api).netloc,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            # a Forgejo says which Gitea its API follows: 17.0.5+gitea-1.22.0; before 7.0 it had the number of that Gitea: 1.21.11+2
            "instance": {"software": "forgejo" if re.search(r"\+(gitea-|\d+$)", version) else "gitea", "version": version} if version else {},
            "organizations": [o for o in map(self.organization, dict.fromkeys(organizations)) if o],
            "repositories": [r for r in map(self.repository, dict.fromkeys(repositories)) if r],
            "unreadable": self.unreadable,
        }


def collect(repositories: list[str], organizations: list[str] | None = None, api: str = "", token_env: str = TOKEN_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    api = api_url(api)
    token, ca_cert = forge.token_from_env(token_env), forge.certificate(ca_cert)
    fetch = fetch or http_fetch(token, ca_cert)
    inv = forge.reading(urlsplit(api).netloc,
                        lambda: GiteaPosture(fetch, api).collect(list(repositories), list(organizations or [])))
    if not inv["repositories"] and not inv["organizations"]:
        raise ValueError(f"nothing could be read on {inv['server']}: " + "; ".join(inv["unreadable"][:5])
                         + f" (is {token_env} set, with the scopes read:repository and read:organization? The server "
                           "answers 404 for what the token may not see)")
    return inv


@register("gitea-posture", keys={"repos", "organizations", "api", "ca_cert", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``gitea-posture``: settings of each repository of ``repos`` and of every repository of ``organizations``,
    on the Gitea or Forgejo server of ``api``; token from GITEA_TOKEN, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(as_list(spec.get("repos")), as_list(spec.get("organizations")), spec.get("api") or "",
                                  spec.get("token_env") or TOKEN_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
