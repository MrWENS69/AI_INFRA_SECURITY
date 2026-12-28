"""Sonatype Nexus Repository posture (``aisec recon nexus``, collector kind ``nexus-posture``).

Read-only REST calls (GET) to your server, as the account of ``NEXUS_USERNAME`` and ``NEXUS_PASSWORD``. An account that
has the rights of ``PRIVILEGES`` is enough, and is what to use: it changes nothing. Each part the server refuses to it is
listed under ``unreadable``.

Only the fields named in this module are copied from an answer: no name nor e-mail address of a person, no password of a
remote repository. No package is downloaded.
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
from aisec.ingest import nexus_posture as posture_parser

FORMAT = posture_parser.FORMAT
USER_ENV, PASSWORD_ENV = "NEXUS_USERNAME", "NEXUS_PASSWORD"
PRIVILEGES = ("nx-repository-admin-*-*-read", "nx-repository-view-*-*-browse", "nx-settings-read", "nx-users-read",
              "nx-roles-read", "nx-privileges-read", "nx-capabilities-read")
NAME = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
VERSION = re.compile(r"\ANexus/(\d+\.\d+\.\d+)(?:-\d+)?(?: \((\w+)\))?")
MAX_REPOSITORIES = 300
PRIVILEGE = ("type", "pattern", "format", "repository", "actions", "contentSelector")


def api_url(url: str) -> str:
    return forge.api_url(url, "/service/rest/v1", "Nexus")


def http_fetch(user: str, password: str, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    # the server says its version in the Server header of every answer
    return forge.http_fetch(password, "aisec-nexus-posture", "Server", ca_cert, timeout, sleep, user=user)


class NexusPosture(forge.Reader):
    says = ""                               # the Server header

    def whole(self, path: str, kind: type = list) -> Any:
        """The answer, which comes in one piece, or None when the server refuses it."""
        status, body, header = self.fetch(self.api + path)
        self.says = header or self.says
        if status == 200 and isinstance(body, kind):
            return body
        self.unreadable.append(f"{path}: HTTP {status}" + (" (not what the API answers)" if status == 200 else ""))
        return None

    def _empty(self, name: str) -> bool | None:
        body = self.whole(f"/components?repository={quote(name)}", dict)
        return None if body is None else not body.get("items")

    def _repository(self, r: dict) -> dict:
        kind = r.get("type")
        read = pick(r, ("name", "format", "type", "online"))
        if kind == "hosted":
            storage = r.get("storage") or {}
            read |= {"write_policy": storage.get("writePolicy"), "version_policy": (r.get("maven") or {}).get("versionPolicy"),
                     "empty": self._empty(str(r["name"]))}
        elif kind == "proxy":
            read |= {"remote": clean_url((r.get("proxy") or {}).get("remoteUrl") or ""), "routing_rule": r.get("routingRuleName"),
                     "has_credential": bool((r.get("httpClient") or {}).get("authentication"))}
        elif kind == "group":
            read["members"] = [str(m) for m in (r.get("group") or {}).get("memberNames") or []]
        return read

    def _roles(self) -> tuple[dict | None, dict | None]:
        """The roles, and the privileges they name: a server ships hundreds that nobody has."""
        roles, privileges = self.whole("/security/roles"), self.whole("/security/privileges")
        if roles is None or privileges is None:
            return None, None
        named = {p for r in roles for p in r.get("privileges") or []}
        return ({str(r.get("id")): {"privileges": list(r.get("privileges") or []), "roles": list(r.get("roles") or [])} for r in roles},
                {p["name"]: pick(p, PRIVILEGE) for p in privileges if p.get("name") in named})

    def _header_sign_in(self, realms: list | None) -> bool | None:
        """Does a request header say who signs in? It takes the realm and an active Rut Auth capability; None when the
        capabilities cannot be read (the API of older servers has none)."""
        if realms is not None and posture_parser.HEADER_REALM not in realms:
            return False
        status, body, _ = self.fetch(self.api + "/capabilities")
        if status == 200 and isinstance(body, list):
            return any(c.get("type") == "rutauth" and c.get("active") is not False for c in body if isinstance(c, dict))
        if status != 404:
            self.unreadable.append(f"/capabilities: HTTP {status}")
        return None

    def collect(self, repositories: list[str], account: str) -> dict:
        for name in repositories:
            if not NAME.match(name):
                raise ValueError(f"not the name of a Nexus repository ({name!r})")
        server = urlsplit(self.api).netloc
        status, found, header = self.fetch(self.api + "/repositorySettings")
        self.says = header or ""
        if status in (401, 403):
            raise ValueError(f"{server} did not accept the account of {account}: nothing was checked")
        if status != 200 or not isinstance(found, list):
            raise ValueError(f"{server} did not answer as a Nexus Repository 3 server does (HTTP {status}): nothing was checked")
        found = [r for r in found if isinstance(r, dict) and NAME.match(str(r.get("name")))]
        shown = {r["name"] for r in found}
        # the settings are shown to who may administer a repository, its name to who may only open it
        listed = [str(r.get("name")) for r in self.whole("/repositories") or [] if isinstance(r, dict)]
        hidden = [n for n in repositories if n not in shown] if repositories else [n for n in listed if n not in shown]
        self.unreadable += [f"repository {n}: its settings are not shown to this account" for n in hidden]
        if repositories:
            found = [r for r in found if r["name"] in repositories]
        elif len(found) > MAX_REPOSITORIES:
            self.unreadable.append(f"{len(found)} repositories, only the first {MAX_REPOSITORIES} were read")
            found = found[:MAX_REPOSITORIES]
        if not found:
            return {"server": server, "repositories": [], "unreadable": self.unreadable}
        users, anonymous = self.whole("/security/users"), self.whole("/security/anonymous", dict)
        roles, privileges = self._roles()
        realms = self.whole("/security/realms/active")
        version = VERSION.match(self.says)
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "nexus", "version": version[1], "edition": version[2] or ""} if version else {},
            "anonymous": None if anonymous is None else {"enabled": bool(anonymous.get("enabled")), "user": anonymous.get("userId")},
            "realms": realms,
            "header_sign_in": self._header_sign_in(realms),
            "users": None if users is None else [
                {"id": u.get("userId"), "status": u.get("status"), "source": u.get("source"),
                 "roles": sorted({*(u.get("roles") or []), *(u.get("externalRoles") or [])})} for u in users],
            "roles": roles,
            "privileges": privileges,
            "repositories": [self._repository(r) for r in found],
            "unreadable": self.unreadable,
        }


def collect(repositories: list[str] | None = None, api: str = "", user_env: str = USER_ENV, password_env: str = PASSWORD_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    api = api_url(api)
    user = forge.token_from_env(user_env, "user_env", USER_ENV, "a name")
    password = forge.token_from_env(password_env, "password_env", PASSWORD_ENV, "a password")
    if not user or not password:
        raise ValueError(f"set {user_env} and {password_env}: Nexus shows its settings to an account only (the privileges it "
                         f"needs: {', '.join(PRIVILEGES)})")
    ca_cert = forge.certificate(ca_cert)
    fetch = fetch or http_fetch(user, password, ca_cert)
    inv = forge.reading(urlsplit(api).netloc, lambda: NexusPosture(fetch, api).collect(
        list(repositories or []), f"{user_env} and {password_env}"))
    if not inv["repositories"]:
        raise ValueError(f"no repository could be read on {inv['server']}"
                         + (": " + "; ".join(inv["unreadable"][:5]) if inv["unreadable"] else "")
                         + f" (the account needs the privileges {', '.join(PRIVILEGES)})")
    return inv


@register("nexus-posture", keys={"repos", "api", "ca_cert", "user_env", "password_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``nexus-posture``: settings of the Nexus Repository server of ``api`` and of its repositories (all, or those of
    ``repos``); account from NEXUS_USERNAME and NEXUS_PASSWORD, or from the variables ``user_env`` and ``password_env`` name."""
    inv: dict[str, Any] = collect(as_list(spec.get("repos")), spec.get("api") or "", spec.get("user_env") or USER_ENV,
                                  spec.get("password_env") or PASSWORD_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
