"""JFrog Artifactory posture (``aisec recon artifactory``, collector kind ``artifactory-posture``).

Read-only REST calls (GET) to your server, with the access token of ``ARTIFACTORY_TOKEN``; one of them is sent without the
token, to see what is open to anybody. Artifactory shows the settings of its repositories and the list of all the tokens to
an administrator only: give this command a token that ends within the hour. Each part the server refuses is listed under
``unreadable``.

Only the fields named in this module are copied from an answer: no account or password of a remote repository, no
description of a token. No package is downloaded.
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
from aisec.ingest import artifactory_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "ARTIFACTORY_TOKEN"
API, ACCESS = "/artifactory/api", "/access/api"
NAME = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
VERSION = re.compile(r"\A\d+\.\d+\.\d+")
MAX_REPOSITORIES, MAX_PERMISSIONS = 300, 200
EVERY_PATH = {"", "**/*", "**"}


def api_url(url: str) -> str:
    return forge.api_url(url, "/artifactory", "Artifactory").removesuffix("/artifactory")


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-artifactory-posture", "X-JFrog-Version", ca_cert, timeout, sleep)


class ArtifactoryPosture(forge.Reader):
    def __init__(self, fetch: Fetch, outside: Fetch, root: str):
        super().__init__(fetch, root)
        self.outside = outside                  # the same requests, without the token

    def whole(self, path: str, kind: type = dict) -> Any:
        """The answer, or None when the server refuses it."""
        status, body, _ = self.fetch(self.api + path)
        if status == 200 and isinstance(body, kind):
            return body
        paid = status == 400 and "available only in Artifactory Pro" in str(body)
        self.unreadable.append(f"{path}: HTTP {status}" + (" (the free edition does not give it)" if paid else
                                                            " (not what the API answers)" if status == 200 else ""))
        return None

    def _empty(self, name: str) -> bool | None:
        body = self.whole(f"{API}/storage/{quote(name)}")
        return None if body is None else not body.get("children")

    def _repository(self, kind: str, r: dict) -> dict:
        read = {"name": str(r.get("key")), "type": kind, "format": str(r.get("packageType") or "").lower()}
        if kind in ("local", "federated"):
            read["empty"] = self._empty(read["name"])
            if "priorityResolution" in r:
                read["priority"] = str(r["priorityResolution"]).lower() == "true"       # a word, in JFrog's definition
        elif kind == "remote":
            read["remote"] = clean_url(r.get("url") or "")
            if "rclass" in r or "excludesPattern" in r:         # its settings, not only its line in the list
                read |= {"has_credential": bool(r.get("username")), "any_host": bool(r.get("allowAnyHostAuth")),
                         "filtered": bool(r.get("excludesPattern")) or (r.get("includesPattern") or "") not in EVERY_PATH}
        elif kind == "virtual" and "repositories" in r:
            read["members"] = [str(m) for m in r.get("repositories") or []]
        return read

    def _repositories(self, found: list[dict]) -> list[dict]:
        settings = self.whole(f"{API}/repositories/configurations")
        if settings is None:
            return [self._repository(str(r.get("type") or "").lower(), r) for r in found]
        full = {str(r.get("key")): (str(kind).lower(), r) for kind, rows in settings.items() for r in rows or [] if isinstance(r, dict)}
        return [self._repository(*full.get(str(r["key"]), (str(r.get("type") or "").lower(), r))) for r in found]

    def _anonymous(self) -> dict:
        """What a request without the token is shown: a refusal when anonymous access is off, else the repositories it may read."""
        status, body, _ = self.outside(f"{self.api}{API}/repositories")
        if status == 200 and isinstance(body, list):
            return {"enabled": True, "reads": sorted(str(r.get("key")) for r in body if isinstance(r, dict))}
        if status not in (401, 403):
            self.unreadable.append(f"{API}/repositories without a token: HTTP {status}")
        return {"enabled": False if status in (401, 403) else None, "reads": []}

    def _tokens(self) -> list[dict] | None:
        body = self.whole(f"{ACCESS}/v1/tokens")
        return None if body is None else [
            pick(t, ("token_id", "expiry", "issued_at", "last_used", "scope")) | {"user": str(t.get("subject") or "").rsplit("/", 1)[-1]}
            for t in body.get("tokens") or [] if isinstance(t, dict)]

    def _permissions(self) -> list[dict] | None:
        body = self.whole(f"{ACCESS}/v2/permissions")
        if body is None:
            return None
        names = [str(p.get("name")) for p in body.get("permissions") or [] if isinstance(p, dict) and p.get("name")]
        if body.get("cursor") or len(names) > MAX_PERMISSIONS:
            self.unreadable.append(f"{ACCESS}/v2/permissions: only the first {min(len(names), MAX_PERMISSIONS)} were read")
        read = []
        for name in names[:MAX_PERMISSIONS]:
            artifact = ((self.whole(f"{ACCESS}/v2/permissions/{quote(name, safe='')}") or {}).get("resources") or {}).get("artifact") or {}
            actions = artifact.get("actions") or {}
            read.append({"name": name, "targets": sorted(artifact.get("targets") or {}),
                         "users": actions.get("users") or {}, "groups": actions.get("groups") or {}})
        return read

    def collect(self, repositories: list[str], token: str) -> dict:
        for name in repositories:
            if not NAME.match(name):
                raise ValueError(f"not the name of an Artifactory repository ({name!r})")
        server = urlsplit(self.api).netloc
        status, found, _ = self.fetch(f"{self.api}{API}/repositories")
        if status in (401, 403):
            raise ValueError(f"{server} did not accept the token of {token}: nothing was checked")
        if status != 200 or not isinstance(found, list):
            raise ValueError(f"{server} did not answer as an Artifactory server does (HTTP {status}): nothing was checked")
        found = [r for r in found if isinstance(r, dict) and NAME.match(str(r.get("key")))]
        shown = {r["key"] for r in found}
        self.unreadable += [f"repository {n}: not shown to this token" for n in repositories if n not in shown]
        if repositories:
            found = [r for r in found if r["key"] in repositories]
        elif len(found) > MAX_REPOSITORIES:
            self.unreadable.append(f"{len(found)} repositories, only the first {MAX_REPOSITORIES} were read")
            found = found[:MAX_REPOSITORIES]
        if not found:
            return {"server": server, "repositories": [], "unreadable": self.unreadable}
        about = self.whole(f"{API}/system/version") or {}
        version = VERSION.match(str(about.get("version") or ""))
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "artifactory", "version": version[0], "edition": str(about.get("license") or "")} if version else {},
            "anonymous": self._anonymous(),
            "tokens": self._tokens(),
            "permissions": self._permissions(),
            "repositories": self._repositories(found),
            "unreadable": self.unreadable,
        }


def collect(repositories: list[str] | None = None, api: str = "", token_env: str = TOKEN_ENV, ca_cert: str | None = None,
            fetch: Fetch | None = None, outside: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    root = api_url(api)
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV)
    if not token:
        raise ValueError(f"set {token_env}: an access token of Artifactory, best an administrator's that ends within the hour "
                         "(the server shows the settings of its repositories to nobody else)")
    ca_cert = forge.certificate(ca_cert)
    fetch, outside = fetch or http_fetch(token, ca_cert), outside or http_fetch(None, ca_cert)
    inv = forge.reading(urlsplit(root).netloc, lambda: ArtifactoryPosture(fetch, outside, root).collect(list(repositories or []), token_env))
    if not inv["repositories"]:
        raise ValueError(f"no repository could be read on {inv['server']}"
                         + (": " + "; ".join(inv["unreadable"][:5]) if inv["unreadable"] else " (this token is shown none)"))
    return inv


@register("artifactory-posture", keys={"repos", "api", "ca_cert", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``artifactory-posture``: settings of the Artifactory server of ``api`` and of its repositories (all, or those of
    ``repos``); token from ARTIFACTORY_TOKEN, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(as_list(spec.get("repos")), spec.get("api") or "", spec.get("token_env") or TOKEN_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
