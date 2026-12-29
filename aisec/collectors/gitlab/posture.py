"""GitLab project and group posture (``aisec recon gitlab``, collector kind ``gitlab-posture``).

Read-only REST calls (GET) to gitlab.com or to a GitLab server of your own, with the token of ``GITLAB_TOKEN``: a
personal, group or project access token with the ``read_api`` scope and the Maintainer role. With a lower role, or
without a token, each part GitLab refuses is listed under ``unreadable``, so the report says what was not checked.

Nothing secret is kept, and that needs care here: with a token that only reads, GitLab's API returns the VALUE of the
CI/CD variables, the trigger tokens and the registration token of the runners. Only the fields named in this module
are copied from an answer, and none of those is among them.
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
from aisec.ingest import gitlab_posture as posture_parser

FORMAT = posture_parser.FORMAT
API = "https://gitlab.com/api/v4"
TOKEN_ENV = "GITLAB_TOKEN"
PATH = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*\Z")
MAX_GROUPS = 100        # a group and the groups under it
MAX_PROJECTS = 200      # projects read from the groups given, all together

PROJECT = ("visibility", "default_branch", "empty_repo", "archived", "builds_access_level", "public_jobs",
           "shared_runners_enabled", "group_runners_enabled", "only_allow_merge_if_pipeline_succeeds",
           "ci_push_repository_for_job_token_allowed", "ci_pipeline_variables_minimum_override_role",
           "restrict_user_defined_variables",
           "ci_allow_fork_pipelines_to_run_in_parent_project", "protect_merge_request_pipelines")
GROUP = ("visibility", "require_two_factor_authentication", "shared_runners_setting")
# Before GitLab 17.0 one number decides, also when the details are given beside it (seen on 16.11: they said the contrary).
# 0 is no protection, 1 lets Developers push; the others leave the push to Maintainers.
OLDER_DEFAULTS = {0: {"allow_force_push": True, "allowed_to_push": [{"access_level": 30}]},
                  1: {"allow_force_push": False, "allowed_to_push": [{"access_level": 30}]},
                  2: {"allow_force_push": False, "allowed_to_push": [{"access_level": 40}]},
                  3: {"allow_force_push": False, "allowed_to_push": [{"access_level": 40}]}}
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
    return forge.api_url(url, "/api/v4", "GitLab")


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-gitlab-posture", "X-Next-Page", ca_cert, timeout, sleep)


class GitLabPosture(forge.Reader):
    def __init__(self, fetch: Fetch, api: str = API):
        super().__init__(fetch, api)
        self.runners: dict[Any, dict] = {}
        self.version: tuple[int, ...] = ()

    def _hooks(self, path: str, quiet: tuple[int, ...] = ()) -> list[dict] | None:
        hooks = self.get(path, many=True, quiet=quiet)
        if any("token_present" not in h for h in hooks or []):
            self.unreadable.append(f"{path}: this version of GitLab does not say which webhooks have a secret token (19.0 does)")
        return None if hooks is None else [pick(h, HOOK) | {"url": clean_url(h.get("url", ""))} for h in hooks]

    def _runners(self, path: str) -> list[dict] | None:
        """The runners of the project or of the group itself; those of the whole server are not theirs to set."""
        listed = self.get(path, many=True)
        if listed is None:
            return None
        out = []
        for item in listed:
            runner = pick(item, RUNNER)
            if runner.get("runner_type") != "instance_type" and isinstance(runner.get("id"), int):
                if runner["id"] not in self.runners:
                    detail = self.get(f"/runners/{runner['id']}")
                    self.runners[runner["id"]] = pick(detail, RUNNER_DETAIL) | (
                        {"projects": len(detail.get("projects") or [])} if detail else {})
                runner |= self.runners[runner["id"]]
            out.append(runner)
        return out

    def project(self, path: str) -> dict | None:
        base = f"/projects/{quote(path, safe='')}"
        project = self.get(base)
        if project is None:
            return None
        branches = self.get(f"{base}/protected_branches", many=True)
        tags = self.get(f"{base}/protected_tags", many=True)
        mirrors = self.get(f"{base}/remote_mirrors", many=True)
        scope = self.get(f"{base}/job_token_scope")
        return {
            "path": project.get("path_with_namespace") or path,
            "settings": pick(project, PROJECT),
            "protected_branches": None if branches is None else [
                pick(b, ("name", "allow_force_push", "inherited")) | {
                    k: [pick(a, ACCESS) for a in b.get(k) or []] for k in ("push_access_levels", "merge_access_levels")}
                for b in branches],
            "protected_tags": None if tags is None else [
                {"name": t.get("name"), "create_access_levels": [pick(a, ACCESS) for a in t.get("create_access_levels") or []]}
                for t in tags],
            "has_tags": self.has_any(f"{base}/repository/tags?per_page=1"),
            "job_token": None if scope is None else pick(scope, ("inbound_enabled",)),
            "variables": self.rows(f"{base}/variables", VARIABLES),
            "runners": self._runners(f"{base}/runners"),
            "hooks": self._hooks(f"{base}/hooks"),
            "deploy_keys": self.rows(f"{base}/deploy_keys", DEPLOY_KEY),
            "deploy_tokens": self.rows(f"{base}/deploy_tokens", DEPLOY_TOKEN),
            "access_tokens": self.rows(f"{base}/access_tokens", ACCESS_TOKEN),
            "triggers": self.rows(f"{base}/triggers", TRIGGER),
            "mirrors": None if mirrors is None else [
                pick(m, MIRROR) | {"url": clean_url(m.get("url", ""))} for m in mirrors],
        }

    def group(self, path: str) -> dict | None:
        base = f"/groups/{quote(path, safe='')}"
        group = self.get(f"{base}?with_projects=false")
        if group is None:
            return None
        defaults = group.get("default_branch_protection_defaults")
        if self.version and self.version < (17, 0) or not defaults:
            defaults = OLDER_DEFAULTS.get(group.get("default_branch_protection"))
        return {
            "path": group.get("full_path") or path,
            "settings": pick(group, GROUP),
            "default_branch_protection": None if not isinstance(defaults, dict) else {
                "allow_force_push": defaults.get("allow_force_push"),
                "allowed_to_push": [pick(a, ACCESS) for a in defaults.get("allowed_to_push") or []]},
            "variables": self.rows(f"{base}/variables", VARIABLES),
            "runners": self._runners(f"{base}/runners"),
            "hooks": self._hooks(f"{base}/hooks", quiet=(404,)),      # Premium and Ultimate: 404 in the free edition
            "deploy_tokens": self.rows(f"{base}/deploy_tokens", DEPLOY_TOKEN),
            "access_tokens": self.rows(f"{base}/access_tokens", ACCESS_TOKEN),
        }

    def _under(self, group: str, what: str, names: str, most: int) -> list[str]:
        """The paths of the groups, or of the projects, under a group."""
        query = "?include_subgroups=true&with_shared=false&archived=false&simple=true" if what == "projects" else ""
        found = self.get(f"/groups/{quote(group, safe='')}/{what}{query}", many=True) or []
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
        instance = self.get("/metadata", quiet=(401, 403, 404, 429))
        version = re.match(r"(\d+)\.(\d+)", str((instance or {}).get("version") or ""))
        self.version = tuple(map(int, version.groups())) if version else ()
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
            "instance": pick(instance, ("version", "enterprise")),
            "projects": read_projects,
            "groups": read_groups,
            "unreadable": self.unreadable,
        }


def collect(projects: list[str], groups: list[str] | None = None, api: str = API, token_env: str = TOKEN_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a GitLab with nothing to report."""
    api = api_url(api)
    token, ca_cert = forge.token_from_env(token_env), forge.certificate(ca_cert)
    fetch = fetch or http_fetch(token, ca_cert)
    inv = forge.reading(urlsplit(api).netloc, lambda: GitLabPosture(fetch, api).collect(list(projects), list(groups or [])))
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
