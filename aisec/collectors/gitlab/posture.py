"""GitLab project and group posture (``aisec recon gitlab``, collector kind ``gitlab-posture``).

Read-only REST calls (GET) to gitlab.com or to a GitLab server of your own, with the token of ``GITLAB_TOKEN``: a
personal, group or project access token with the ``read_api`` scope and the Maintainer role. With a lower role, or
without a token, each part GitLab refuses is listed under ``unreadable``, so the report says what was not checked.

Nothing secret is kept, and that needs care here: with a token that only reads, GitLab's API returns the VALUE of the
CI/CD variables, the trigger tokens and the registration token of the runners. Only the fields named in this module
are copied from an answer, and none of those is among them.
"""
from __future__ import annotations

import ipaddress
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit, urlunsplit

import requests

from aisec.collectors.base import Context, as_list, register
from aisec.core.inventory import write_inventory
from aisec.ingest import gitlab_posture as posture_parser

FORMAT = posture_parser.FORMAT
API = "https://gitlab.com/api/v4"
TOKEN_ENV = "GITLAB_TOKEN"
VARIABLE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
PATH = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*\Z")
PER_PAGE = 100
MAX_PAGES = 10
MAX_GROUPS = 100        # a group and the groups under it
MAX_PROJECTS = 200      # projects read from the groups given, all together
TRIES = 5               # for a request the server is too busy to answer
LONGEST_WAIT = 60       # seconds between two of them, whatever the server asks for

# (status, JSON or None, number of the next page or None)
Fetch = Callable[[str], tuple[int, Any, "str | None"]]

PROJECT = ("visibility", "default_branch", "empty_repo", "archived", "builds_access_level", "public_jobs",
           "shared_runners_enabled", "group_runners_enabled", "only_allow_merge_if_pipeline_succeeds",
           "ci_push_repository_for_job_token_allowed", "ci_pipeline_variables_minimum_override_role",
           "ci_allow_fork_pipelines_to_run_in_parent_project", "protect_merge_request_pipelines")
GROUP = ("visibility", "require_two_factor_authentication", "shared_runners_setting")
ACCESS = ("access_level", "user_id", "group_id", "deploy_key_id", "member_role_id")
VARIABLES = ("key", "variable_type", "protected", "masked", "hidden", "environment_scope")
RUNNER = ("id", "description", "runner_type", "paused", "status")
RUNNER_DETAIL = ("access_level", "run_untagged", "locked", "tag_list")
HOOK = ("id", "enable_ssl_verification", "token_present", "signing_token_present")
DEPLOY_KEY = ("id", "title", "can_push", "created_at", "expires_at", "last_used_at")
DEPLOY_TOKEN = ("id", "name", "scopes", "expires_at", "revoked", "expired")
ACCESS_TOKEN = ("id", "name", "scopes", "access_level", "active", "revoked", "created_at", "expires_at", "last_used_at")
TRIGGER = ("id", "description", "created_at", "last_used", "expires_at")
MIRROR = ("id", "enabled", "auth_method")


def api_url(url: str) -> str:
    """The address of the API from the address of the server, or of its API. The token is sent there: https only,
    except to this machine."""
    parts = urlsplit(url or "")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("the address of the GitLab server is written without a user, a password or a query string")
    if not parts.hostname:
        raise ValueError(f"not the address of a GitLab server: {url!r}")
    if parts.scheme != "https" and not (parts.scheme == "http" and _this_machine(parts.hostname)):
        raise ValueError(f"the address of the GitLab server must be https:// (the token is sent to it): {url!r}")
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path if path.endswith("/api/v4") else path + "/api/v4", "", ""))


def _this_machine(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def token_from_env(name: str = TOKEN_ENV) -> str | None:
    if not VARIABLE.match(str(name)):
        raise ValueError("token_env takes the NAME of an environment variable (such as GITLAB_TOKEN), not a token")
    return os.environ.get(name) or None


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    session = requests.Session()
    session.headers["User-Agent"] = "aisec-gitlab-posture"
    if ca_cert:
        session.verify = ca_cert
    if token:       # not PRIVATE-TOKEN: requests takes Authorization away when another host is redirected to, only it
        session.headers["Authorization"] = f"Bearer {token}"

    def fetch(url: str) -> tuple[int, Any, str | None]:
        # a group of 200 projects is some 3000 requests, which gitlab.com may ask to slow down: wait, then ask again
        for attempt in range(TRIES):
            r = session.get(url, timeout=timeout)
            if r.status_code not in (429, 502, 503, 504) or attempt == TRIES - 1:
                break
            asked = r.headers.get("Retry-After", "")
            sleep(min(int(asked) if asked.isascii() and asked.isdigit() else 2 ** attempt, LONGEST_WAIT))
        try:
            body = r.json()
        except ValueError:
            body = None
        return r.status_code, body, r.headers.get("X-Next-Page") or None

    return fetch


def _pick(item: Any, names: tuple[str, ...]) -> dict:
    return {k: item[k] for k in names if k in item} if isinstance(item, dict) else {}


def _clean_url(url: str) -> str:
    """Scheme, host and path only: user info and query strings can carry tokens."""
    parts = urlsplit(url or "")
    host = parts.hostname or ""
    try:
        host += f":{parts.port}" if parts.port else ""
    except ValueError:
        pass
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


class GitLabPosture:
    def __init__(self, fetch: Fetch, api: str = API):
        self.fetch, self.api = fetch, api
        self.unreadable: list[str] = []
        self.runners: dict[Any, dict] = {}

    def _get(self, path: str, many: bool = False, quiet: tuple[int, ...] = ()) -> Any:
        """The answer, or None when GitLab refuses it (said in ``unreadable``, but for the status in ``quiet``)."""
        items: list = []
        page: str | None = "1"
        for _ in range(MAX_PAGES if many else 1):
            url = self.api + path
            if many:
                url += f"{'&' if '?' in path else '?'}per_page={PER_PAGE}&page={page}"
            status, body, page = self.fetch(url)
            if status != 200 or not isinstance(body, list if many else dict):
                if status not in quiet:
                    self.unreadable.append(f"{path}: HTTP {status}" + (" (not what the API answers)" if status == 200 else ""))
                return None
            if not many:
                return body
            items += body
            if not page:
                return items
        self.unreadable.append(f"{path}: only the first {MAX_PAGES * PER_PAGE} were read")
        return items

    def _list(self, path: str, names: tuple[str, ...], quiet: tuple[int, ...] = ()) -> list[dict] | None:
        items = self._get(path, many=True, quiet=quiet)
        return None if items is None else [_pick(i, names) for i in items]

    def _has_tags(self, base: str) -> bool | None:
        """Whether the repository has one tag at least: one is asked for, not a thousand."""
        path = f"{base}/repository/tags?per_page=1"
        status, body, _ = self.fetch(self.api + path)
        if status == 200 and isinstance(body, list):
            return bool(body)
        self.unreadable.append(f"{path}: HTTP {status}")
        return None

    def _hooks(self, path: str, quiet: tuple[int, ...] = ()) -> list[dict] | None:
        hooks = self._get(path, many=True, quiet=quiet)
        return None if hooks is None else [_pick(h, HOOK) | {"url": _clean_url(h.get("url", ""))} for h in hooks]

    def _runners(self, path: str) -> list[dict] | None:
        """The runners of the project or of the group itself; those of the whole server are not theirs to set."""
        listed = self._get(path, many=True)
        if listed is None:
            return None
        out = []
        for item in listed:
            runner = _pick(item, RUNNER)
            if runner.get("runner_type") != "instance_type" and isinstance(runner.get("id"), int):
                if runner["id"] not in self.runners:
                    detail = self._get(f"/runners/{runner['id']}")
                    self.runners[runner["id"]] = _pick(detail, RUNNER_DETAIL) | (
                        {"projects": len(detail.get("projects") or [])} if detail else {})
                runner |= self.runners[runner["id"]]
            out.append(runner)
        return out

    def project(self, path: str) -> dict | None:
        base = f"/projects/{quote(path, safe='')}"
        project = self._get(base)
        if project is None:
            return None
        branches = self._get(f"{base}/protected_branches", many=True)
        tags = self._get(f"{base}/protected_tags", many=True)
        mirrors = self._get(f"{base}/remote_mirrors", many=True)
        scope = self._get(f"{base}/job_token_scope")
        return {
            "path": project.get("path_with_namespace") or path,
            "settings": _pick(project, PROJECT),
            "protected_branches": None if branches is None else [
                _pick(b, ("name", "allow_force_push", "inherited")) | {
                    k: [_pick(a, ACCESS) for a in b.get(k) or []] for k in ("push_access_levels", "merge_access_levels")}
                for b in branches],
            "protected_tags": None if tags is None else [
                {"name": t.get("name"), "create_access_levels": [_pick(a, ACCESS) for a in t.get("create_access_levels") or []]}
                for t in tags],
            "has_tags": self._has_tags(base),
            "job_token": None if scope is None else _pick(scope, ("inbound_enabled",)),
            "variables": self._list(f"{base}/variables", VARIABLES),
            "runners": self._runners(f"{base}/runners"),
            "hooks": self._hooks(f"{base}/hooks"),
            "deploy_keys": self._list(f"{base}/deploy_keys", DEPLOY_KEY),
            "deploy_tokens": self._list(f"{base}/deploy_tokens", DEPLOY_TOKEN),
            "access_tokens": self._list(f"{base}/access_tokens", ACCESS_TOKEN),
            "triggers": self._list(f"{base}/triggers", TRIGGER),
            "mirrors": None if mirrors is None else [
                _pick(m, MIRROR) | {"url": _clean_url(m.get("url", ""))} for m in mirrors],
        }

    def group(self, path: str) -> dict | None:
        base = f"/groups/{quote(path, safe='')}"
        group = self._get(f"{base}?with_projects=false")
        if group is None:
            return None
        defaults = group.get("default_branch_protection_defaults")
        return {
            "path": group.get("full_path") or path,
            "settings": _pick(group, GROUP),
            "default_branch_protection": None if not isinstance(defaults, dict) else {
                "allow_force_push": defaults.get("allow_force_push"),
                "allowed_to_push": [_pick(a, ACCESS) for a in defaults.get("allowed_to_push") or []]},
            "variables": self._list(f"{base}/variables", VARIABLES),
            "runners": self._runners(f"{base}/runners"),
            "hooks": self._hooks(f"{base}/hooks", quiet=(404,)),      # Premium and Ultimate: 404 in the free edition
            "deploy_tokens": self._list(f"{base}/deploy_tokens", DEPLOY_TOKEN),
            "access_tokens": self._list(f"{base}/access_tokens", ACCESS_TOKEN),
        }

    def _under(self, group: str, what: str, names: str, most: int) -> list[str]:
        """The paths of the groups, or of the projects, under a group."""
        query = "?include_subgroups=true&with_shared=false&archived=false&simple=true" if what == "projects" else ""
        found = self._get(f"/groups/{quote(group, safe='')}/{what}{query}", many=True) or []
        paths = [p for p in (i.get(names) for i in found if isinstance(i, dict)) if isinstance(p, str) and PATH.match(p)]
        if len(paths) > most:
            self.unreadable.append(f"{group}: {len(paths)} {what.replace('_', ' ')}, only the first {most} were read")
        return paths[:most]

    def collect(self, projects: list[str], groups: list[str]) -> dict:
        for path in projects + groups:
            if not PATH.match(path):
                raise ValueError(f"not the path of a GitLab project or group: {path!r}")
        if not projects and not groups:
            raise ValueError("name a project or a group to read")
        instance = self._get("/metadata", quiet=(401, 403, 404))
        all_groups: list[str] = []
        for group in groups:
            all_groups += [group, *self._under(group, "descendant_groups", "full_path", MAX_GROUPS - 1)]
            projects = projects + self._under(group, "projects", "path_with_namespace", MAX_PROJECTS)
        read_groups = [g for g in map(self.group, dict.fromkeys(all_groups)) if g]
        read_projects = [p for p in map(self.project, dict.fromkeys(projects)) if p]
        return {
            "format": FORMAT,
            "server": urlsplit(self.api).netloc,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": _pick(instance, ("version", "enterprise")),
            "projects": read_projects,
            "groups": read_groups,
            "unreadable": self.unreadable,
        }


def collect(projects: list[str], groups: list[str] | None = None, api: str = API, token_env: str = TOKEN_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a GitLab with nothing to report."""
    api = api_url(api)
    if ca_cert and not Path(ca_cert).is_file():
        raise ValueError(f"no certificate file at {ca_cert}")
    fetch = fetch or http_fetch(token_from_env(token_env), ca_cert)
    try:
        inv = GitLabPosture(fetch, api).collect(list(projects), list(groups or []))
    except (requests.RequestException, OSError) as exc:
        hint = " (its certificate is not trusted here: give its authority with ca_cert)" if isinstance(exc, requests.exceptions.SSLError) else ""
        raise ValueError(f"{urlsplit(api).netloc} could not be read: {type(exc).__name__}{hint}") from exc
    if not inv["projects"] and not inv["groups"]:
        raise ValueError(f"nothing could be read on {inv['server']}: " + "; ".join(inv["unreadable"][:5])
                         + f" (is {token_env} set, with the read_api scope? GitLab answers 404 for what the token may not see)")
    return inv


@register("gitlab-posture", keys={"projects", "groups", "api", "ca_cert", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``gitlab-posture``: settings of each project of ``projects`` and of every project of ``groups``, on gitlab.com
    or on the server of ``api``; token from GITLAB_TOKEN, or from the variable ``token_env`` names."""
    inv = collect(as_list(spec.get("projects")), as_list(spec.get("groups")), spec.get("api") or API,
                  spec.get("token_env") or TOKEN_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
