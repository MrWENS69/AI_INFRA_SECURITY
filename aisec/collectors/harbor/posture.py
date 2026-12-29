"""Harbor registry posture (``aisec recon harbor``, collector kind ``harbor-posture``).

Read-only REST calls (GET) to your server, as the account of ``HARBOR_USERNAME`` and ``HARBOR_PASSWORD``. A robot
account of the system with the rights to list and read is enough, and is what to use: Harbor gives it everything this
module asks for. To the account of one project the server refuses the rest; each part refused is listed under
``unreadable``.

Nothing secret is kept, and that needs care here: to an account that only reads, the API returns the Authorization
header of a webhook and its whole address, with the token it may hold. Only the fields named in this module are copied
from an answer. No image is pulled.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch, clean_url, pick
from aisec.core.inventory import write_inventory
from aisec.ingest import harbor_posture as posture_parser

FORMAT = posture_parser.FORMAT
USER_ENV, PASSWORD_ENV = "HARBOR_USERNAME", "HARBOR_PASSWORD"
PROJECT = re.compile(r"\A[a-z0-9]+(?:[._-]+[a-z0-9]+)*\Z")
MAX_PROJECTS = 200

SERVER = ("auth_mode", "self_registration", "project_creation_restriction")
METADATA = ("public", "auto_scan", "prevent_vul", "severity", "enable_content_trust", "enable_content_trust_cosign")
ROBOT = ("id", "name", "level", "disable", "duration", "expires_at")


def api_url(url: str) -> str:
    return forge.api_url(url, "/api/v2.0", "Harbor")


def http_fetch(user: str | None, password: str | None, ca_cert: str | None = None, timeout: int = 30,
               sleep=time.sleep) -> Fetch:
    return forge.http_fetch(password, "aisec-harbor-posture", "X-Total-Count", ca_cert, timeout, sleep, user=user or "")


class HarborPosture(forge.CountedReader):
    page_size = "page_size=100"         # the most the server accepts

    def _robots(self, path: str) -> list[dict] | None:
        robots = self.get(path, many=True)
        return None if robots is None else [pick(r, ROBOT) | {"permissions": [
            {"kind": p.get("kind"), "namespace": p.get("namespace"),
             "access": [f"{a.get('resource')}:{a.get('action')}" for a in p.get("access") or [] if a.get("effect") != "deny"]}
            for p in r.get("permissions") or []]} for r in robots]

    def _scan_schedule(self) -> str | None:
        """``Daily``, ``Weekly``..., ``None`` (the word) when the server scans nothing by itself, ``No scanner`` when it has
        nothing to scan with; None when refused."""
        path = "/system/scanAll/schedule"
        status, body, _ = self.fetch(self.api + path)       # the answer is empty when there is no schedule
        if status == 412:
            return posture_parser.NO_SCANNER
        if status != 200:
            self.unreadable.append(f"{path}: HTTP {status}")
            return None
        return str(((body or {}).get("schedule") or {}).get("type") or "None")

    def _project(self, project: dict) -> dict:
        name, number, refused = str(project["name"]), project["project_id"], len(self.unreadable)
        base = f"/projects/{number}"
        rules = self.get(f"{base}/immutabletagrules", many=True)
        hooks = self.get(f"{base}/webhook/policies", many=True)
        read = {
            "name": name,
            "settings": pick(project.get("metadata"), METADATA),
            "repositories": project.get("repo_count") or 0,
            "proxy_cache": bool(project.get("registry_id")),
            "immutable_tags": None if rules is None else [
                {"disabled": bool(r.get("disabled")),
                 "tags": [f"{s.get('decoration')} {s.get('pattern')}" for s in r.get("tag_selectors") or []],
                 "repositories": [f"{s.get('decoration')} {s.get('pattern')}"
                                  for s in (r.get("scope_selectors") or {}).get("repository") or []]} for r in rules],
            "webhooks": None if hooks is None else [
                {"id": h.get("id"), "name": h.get("name"), "enabled": bool(h.get("enabled")), "targets": [
                    {"url": clean_url(t.get("address", "")), "skip_cert_verify": bool(t.get("skip_cert_verify"))}
                    for t in h.get("targets") or []]} for h in hooks],
            "robots": self._robots(f"/robots?q=Level%3Dproject%2CProjectID%3D{number}"),
        }
        # the server is asked by number, a person reads names
        self.unreadable[refused:] = [u.replace(f"{base}/", f"/projects/{name}/").replace(
            f"/robots?q=Level%3Dproject%2CProjectID%3D{number}:", f"/projects/{name}/robots:") for u in self.unreadable[refused:]]
        return read

    def collect(self, projects: list[str], account: str = "") -> dict:
        for name in projects:
            if not PROJECT.match(name):
                raise ValueError(f"not the name of a Harbor project ({name!r})")
        info = self.get("/systeminfo") or {}
        # a wrong password is not refused: the public projects are then shown, as to anybody. The older servers say their version to
        # anybody too, but who may create a project only to an account they know
        if account and "project_creation_restriction" not in info:
            raise ValueError(f"{urlsplit(self.api).netloc} did not accept the account of {account}: nothing was checked")
        found = [p for p in self.get("/projects", many=True) or [] if isinstance(p, dict) and PROJECT.match(str(p.get("name")))]
        if projects:
            seen = {p["name"] for p in found}
            self.unreadable += [f"project {n}: not on the server, or not shown to this account" for n in projects if n not in seen]
            found = [p for p in found if p["name"] in projects]
        elif len(found) > MAX_PROJECTS:
            self.unreadable.append(f"{len(found)} projects, only the first {MAX_PROJECTS} were read")
            found = found[:MAX_PROJECTS]
        if not found:           # nothing to look at: the rest of the server is not a result by itself
            return {"server": urlsplit(self.api).netloc, "projects": [], "unreadable": self.unreadable}
        registries = self.get("/registries", many=True)
        version = re.match(r"v?(\d+\.\d+\.\d+)", str(info.get("harbor_version") or ""))
        return {
            "format": FORMAT,
            "server": urlsplit(self.api).netloc,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "harbor", "version": version[1]} if version else {},
            "settings": pick(info, SERVER),
            "scan_schedule": self._scan_schedule(),
            "registries": None if registries is None else [
                {"name": r.get("name"), "type": r.get("type"), "url": clean_url(r.get("url", "")),
                 "insecure": bool(r.get("insecure")), "has_credential": bool((r.get("credential") or {}).get("access_key"))}
                for r in registries],
            "robots": self._robots("/robots"),
            "projects": [self._project(p) for p in found],
            "unreadable": self.unreadable,
        }


def collect(projects: list[str] | None = None, api: str = "", user_env: str = USER_ENV, password_env: str = PASSWORD_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    api = api_url(api)
    user = forge.token_from_env(user_env, "user_env", USER_ENV, "a name")
    password = forge.token_from_env(password_env, "password_env", PASSWORD_ENV, "a password")
    if bool(user) != bool(password):
        raise ValueError(f"set both {user_env} and {password_env}, or none of them (then only what anybody sees is read)")
    ca_cert = forge.certificate(ca_cert)
    fetch = fetch or http_fetch(user, password, ca_cert)
    inv = forge.reading(urlsplit(api).netloc, lambda: HarborPosture(fetch, api).collect(
        list(projects or []), f"{user_env} and {password_env}" if user else ""))
    if not inv["projects"]:
        raise ValueError(f"no project could be read on {inv['server']}"
                         + (": " + "; ".join(inv["unreadable"][:5]) if inv["unreadable"] else "")
                         + f" (are {user_env} and {password_env} set? A robot account of the system, with the rights to list "
                           "and read, sees every project)")
    return inv


@register("harbor-posture", keys={"projects", "api", "ca_cert", "user_env", "password_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``harbor-posture``: settings of the Harbor server of ``api`` and of its projects (all, or those of ``projects``);
    account from HARBOR_USERNAME and HARBOR_PASSWORD, or from the variables ``user_env`` and ``password_env`` name."""
    inv: dict[str, Any] = collect(as_list(spec.get("projects")), spec.get("api") or "", spec.get("user_env") or USER_ENV,
                                  spec.get("password_env") or PASSWORD_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
