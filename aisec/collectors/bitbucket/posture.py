"""Bitbucket Cloud posture (``aisec recon bitbucket``, collector kind ``bitbucket-posture``).

Read-only REST calls (GET, API 2.0) to api.bitbucket.org with the token of ``BITBUCKET_TOKEN``: an access token of the
workspace or of the repository, or an API token. Bitbucket shows the branch restrictions to an administrator of the
repository only; each part it refuses is listed under ``unreadable``. Bitbucket Data Center has another API: not read.

Nothing secret is kept: to a token that only reads, the API returns the VALUE of every variable that is not secured. Only
the fields named in this module are copied from an answer, and of a webhook the scheme and the host.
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
from aisec.core.forge import Fetch, pick
from aisec.core.inventory import write_inventory
from aisec.ingest import bitbucket_posture as posture_parser

FORMAT = posture_parser.FORMAT
API = "https://api.bitbucket.org/2.0"
TOKEN_ENV = "BITBUCKET_TOKEN"
MAX_REPOSITORIES = 100          # when none is named
NAME = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")       # of a workspace, or of a repository in its address


def http_fetch(token: str | None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-bitbucket-posture", "Link", None, timeout, sleep)


def origin(url: Any) -> str:
    """Scheme and host only: the path of a webhook is often what lets one post to it."""
    parts = urlsplit(url if isinstance(url, str) else "")
    return f"{parts.scheme}://{parts.hostname}" if parts.scheme and parts.hostname else ""


def _names(accounts: Any) -> int:
    return len(accounts) if isinstance(accounts, list) else 0


class BitbucketPosture(forge.Reader):

    def one(self, path: str, quiet: tuple[int, ...] = ()) -> dict | None:
        return self.get(path, quiet=quiet)

    def listed(self, path: str, quiet: tuple[int, ...] = ()) -> list[dict] | None:
        """Every item of a list: ``values``, and the address of the page that follows in ``next``."""
        items: list[dict] = []
        url = f"{self.api}{path}?pagelen=50"
        for _ in range(forge.MAX_PAGES):
            status, body, _more = self.fetch(url)
            page = body.get("values") if status == 200 and isinstance(body, dict) else None
            if not isinstance(page, list):
                if status not in quiet:
                    self.unreadable.append(f"{path}: HTTP {status}" + (" (not what the API answers)" if status == 200 else ""))
                return None
            items += [i for i in page if isinstance(i, dict)]
            following = body.get("next")
            if not following:
                return items
            if not str(following).startswith(self.api + "/"):       # the token goes to the API, and nowhere else
                break
            url = str(following)
        self.unreadable.append(f"{path}: only the first {len(items)} were read")
        return items

    def _variables(self, path: str, quiet: tuple[int, ...] = ()) -> list[dict] | None:
        """The names, and whether each is secured. Never the values."""
        found = self.listed(path, quiet)
        return None if found is None else [{"name": v.get("key"), "secured": v.get("secured") is True} for v in found]

    def _hooks(self, path: str) -> list[dict] | None:
        found = self.listed(path)
        return None if found is None else [pick(h, ("uuid", "active", "secret_set")) | {"url": origin(h.get("url"))} for h in found]

    def _model(self, base: str) -> dict | None:
        found = self.one(f"{base}/effective-branching-model")
        return None if found is None else {
            "types": [pick(t, ("kind", "prefix")) for t in found.get("branch_types") or []]} | {
            k: pick(found[k], ("name", "use_mainbranch")) for k in ("development", "production") if isinstance(found.get(k), dict)}

    def repository(self, found: dict) -> dict:
        name = str(found["full_name"])
        base = "/repositories/" + quote(name)
        restrictions = self.listed(f"{base}/branch-restrictions")
        pipelines = self.one(f"{base}/pipelines_config", quiet=(404,))      # 404: Pipelines was never turned on
        environments = self.listed(f"{base}/environments", quiet=(404,)) or []
        return pick(found, ("full_name", "is_private", "fork_policy")) | {
            "main_branch": (found.get("mainbranch") or {}).get("name"),
            "restrictions": None if restrictions is None else [
                pick(r, ("id", "kind", "branch_match_kind", "branch_type", "pattern", "value")) | {
                    "users": _names(r.get("users")), "groups": _names(r.get("groups"))} for r in restrictions],
            "branching_model": self._model(base),
            "pipelines": None if pipelines is None else pipelines.get("enabled") is True,
            "variables": self._variables(f"{base}/pipelines_config/variables", quiet=(404,)),
            "environments": [{"name": e.get("name"), "variables": self._variables(
                f"{base}/deployments_config/environments/{quote(str(e.get('uuid')))}/variables", quiet=(404,))} for e in environments],
            "hooks": self._hooks(f"{base}/hooks"),
        }

    def collect(self, workspace: str, repositories: list[str]) -> dict:
        for name in [workspace, *repositories]:
            if not NAME.match(name or ""):
                raise ValueError(f"not the name of a workspace or of a repository, as it is written in its address ({name!r})")
        base = f"/repositories/{workspace}"
        if repositories:
            found = [r for r in (self.one(f"{base}/{n}") for n in dict.fromkeys(repositories)) if r]
        else:
            found = self.listed(base) or []
            if len(found) > MAX_REPOSITORIES:
                self.unreadable.append(f"{len(found)} repositories, only the first {MAX_REPOSITORIES} were read: name the others")
        found = [r for r in found[:MAX_REPOSITORIES if not repositories else None] if r.get("full_name")]
        shared = f"/workspaces/{workspace}"
        return {
            "format": FORMAT,
            "server": "bitbucket.org",
            "workspace": {"name": workspace} | ({} if not found else {
                "variables": self._variables(f"{shared}/pipelines-config/variables"), "hooks": self._hooks(f"{shared}/hooks")}),
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "repositories": [self.repository(r) for r in found],
            "unreadable": self.unreadable,
        }


def collect(workspace: str, repositories: list[str] | None = None, token_env: str = TOKEN_ENV, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a workspace with nothing to report."""
    token = forge.token_from_env(token_env, example=TOKEN_ENV)
    fetch = fetch or http_fetch(token)
    inv = forge.reading("api.bitbucket.org", lambda: BitbucketPosture(fetch, API).collect(workspace, list(repositories or [])))
    if not inv["repositories"]:
        raise ValueError(f"no repository of {workspace} could be read: " + ("; ".join(inv["unreadable"][:5]) or "the list is empty")
                         + f" (is {token_env} set, not expired, with the scope read:repository:bitbucket?)")
    return inv


@register("bitbucket-posture", keys={"workspace", "repos", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``bitbucket-posture``: settings of the repositories of ``workspace``, or of those of ``repos``; token from
    BITBUCKET_TOKEN, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(str(spec.get("workspace") or ""), as_list(spec.get("repos")),
                                  spec.get("token_env") or TOKEN_ENV)
    return write_inventory(ctx.out, inv)
