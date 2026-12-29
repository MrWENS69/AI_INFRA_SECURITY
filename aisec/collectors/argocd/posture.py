"""Argo CD posture (``aisec recon argocd``, collector kind ``argocd-posture``).

Read-only requests (GET) to your server: some without an account, to see what a stranger gets, the others with the token
of ``ARGOCD_AUTH_TOKEN``. What each of the two may change is asked of the server ("can I create an application?"), not
tried: nothing is deployed, synchronised or changed. Each part the server does not show is listed under ``unreadable``.

The sources of an application are read, not kept: a key written in them is only said to be there.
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
from aisec.core.forge import Fetch
from aisec.core.inventory import secrets_written, write_inventory
from aisec.ingest import argocd_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "ARGOCD_AUTH_TOKEN"         # the name Argo CD's own command line gives it
MAX_PROJECTS = 50                       # those the rights are asked for, one by one
VERSION = re.compile(r"\Av?(\d+\.\d+\.\d+)")
NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,252}\Z")
# what gives a say in what runs on the clusters: asked for one application of a project, then for the whole server
IN_A_PROJECT = ("applications/create", "applications/update", "applications/override", "applications/sync", "applications/delete",
                "applicationsets/create", "exec/create")
ON_THE_SERVER = ("projects/create", "projects/update", "repositories/create", "clusters/create", "accounts/update")
# a list only holds what the account may see: an empty one says nothing without this right
SEEN = {"applications": "*/*", "projects": "*", "repositories": "*", "clusters": "*", "accounts": "*"}


def api_url(url: str, token: bool = True) -> str:
    return forge.api_url(url, "", "Argo CD", sends_token=token)


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-argocd-posture", "Link", ca_cert, timeout, sleep)


def keys_in(source: Any, name: str = "") -> list[str]:
    """Where the source of an application holds a key: the names of the parameters, and those written in a text."""
    if isinstance(source, list):
        return [place for item in source for place in keys_in(item, name)]
    if not isinstance(source, dict):
        return secrets_written(name, source) if isinstance(source, str) else []
    if isinstance(source.get("name"), str) and isinstance(source.get("value"), str):
        return secrets_written(source["name"], source["value"])
    return [place for key, value in source.items() for place in keys_in(value, str(key))]


class ArgoPosture(forge.Reader):
    def __init__(self, fetch: Fetch, stranger: Fetch, api: str):
        super().__init__(fetch, api)
        self.stranger = stranger

    def _may(self, fetch: Fetch, right: str) -> bool | None:
        """Whether the server says that one may do this; None when it does not answer the question."""
        status, body, _ = fetch(f"{self.api}/api/v1/account/can-i/{quote(right, safe='/*')}")
        said = body.get("value") if status == 200 and isinstance(body, dict) else None
        return {"yes": True, "no": False}.get(str(said))

    def _changes(self, fetch: Fetch, projects: list[str]) -> list[str]:
        """What one may change: ``applications/create in team-a``, ``clusters/create``. An older server does not know every
        question: without an answer, nobody said no."""
        asked = {f"{what} in {project}": self._may(fetch, f"{what}/{project}/aisec") for project in projects for what in IN_A_PROJECT}
        asked |= {what: self._may(fetch, f"{what}/aisec") for what in ON_THE_SERVER}
        for what in dict.fromkeys(right.partition(" in ")[0] for right, said in asked.items() if said is None):
            missing = f"who may do {what}: the server does not answer"
            if missing not in self.unreadable:
                self.unreadable.append(missing)
        return [right for right, said in asked.items() if said]

    def _items(self, path: str) -> list[dict]:
        body = self.get(path)
        return [i for i in (body or {}).get("items") or [] if isinstance(i, dict)]

    def _without_account(self, projects: list[str]) -> dict:
        """What the server answers to somebody who has no account."""
        if self._may(self.stranger, "applications/get/*/*") is None:       # anonymous access is off: 401
            return {"signed_in": False, "applications": [], "logs": False, "changes": []}
        status, body, _ = self.stranger(self.api + "/api/v1/applications?fields=items.metadata.name")
        items = body.get("items") if status == 200 and isinstance(body, dict) else None
        names = [str(((i or {}).get("metadata") or {}).get("name")) for i in items or [] if isinstance(i, dict)]
        # the logs are those of an application one may see; before 3.0, the server says yes for them to everybody
        logs = any((names or self._may(self.stranger, f"applications/get/{project}/aisec"))
                   and self._may(self.stranger, f"logs/get/{project}/aisec") for project in projects)
        return {"signed_in": True, "applications": names, "changes": self._changes(self.stranger, projects), "logs": logs}

    def _project(self, item: dict) -> dict:
        spec, meta = item.get("spec") or {}, item.get("metadata") or {}
        tokens = [{"role": str(role.get("name")), "ends": bool(t.get("exp"))}
                  for role in spec.get("roles") or [] for t in role.get("jwtTokens") or []]
        return {"name": str(meta.get("name")), "namespace": str(meta.get("namespace") or ""),
                "sources": [forge.clean_url(r) if "://" in r else r for r in map(str, spec.get("sourceRepos") or [])],
                "destinations": [forge.pick(d, ("server", "name", "namespace")) for d in spec.get("destinations") or []],
                "cluster_resources": [f"{r.get('group')}/{r.get('kind')}" for r in spec.get("clusterResourceWhitelist") or []],
                "tokens": tokens}

    def _application(self, item: dict) -> dict:
        spec = item.get("spec") or {}
        sources = [s for s in [spec.get("source"), *(spec.get("sources") or [])] if isinstance(s, dict)]
        return {"name": str((item.get("metadata") or {}).get("name")), "project": str(spec.get("project") or "default"),
                "repositories": sorted({forge.clean_url(str(s.get("repoURL"))) for s in sources if "://" in str(s.get("repoURL"))}),
                "keys_in": list(dict.fromkeys(keys_in(sources)))}

    def collect(self, only: list[str], token: str | None) -> dict:
        for name in only:
            if not NAME.match(name):
                raise ValueError(f"not the name of an application ({name!r})")
        server = urlsplit(self.api).netloc
        status, about, _ = self.stranger(self.api + "/api/version")
        if status != 200 or not isinstance(about, dict) or "Version" not in about:
            raise ValueError(f"{server} did not answer as an Argo CD server does (HTTP {status}): nothing was checked")
        if token and self._may(self.fetch, "applications/get/*/*") is None:
            raise ValueError(f"{server} did not accept the token of {token}: nothing was checked")
        version, inv = VERSION.match(str(about["Version"])), {}
        settings = self.get("/api/v1/settings") or {}
        if token:
            for part, scope in SEEN.items():
                seen = self._may(self.fetch, f"{part}/get/{scope}")
                if not seen:
                    self.unreadable.append(f"{part}: " + ("the server does not say whether this account sees all of them" if seen is None
                                                          else "this account does not see all of them"))
            applications = [self._application(i) for i in self._items(
                "/api/v1/applications?fields=items.metadata.name,items.spec.project,items.spec.source,items.spec.sources")]
            if only:
                known = [a["name"] for a in applications]
                self.unreadable += [f"application {n}: not shown to this account" for n in only if n not in known]
                applications = [a for a in applications if a["name"] in only]
            projects = [self._project(i) for i in self._items("/api/v1/projects")]
            inv = {
                "applications": applications,
                "projects": projects,
                "accounts": [{"name": str(a.get("name")), "enabled": bool(a.get("enabled")), "capabilities": as_list(a.get("capabilities")),
                              "tokens": [{"ends": bool(t.get("expiresAt"))} for t in a.get("tokens") or []]}
                             for a in self._items("/api/v1/account")],
                "clusters": [{"name": str(c.get("name") or ""), "server": forge.clean_url(str(c.get("server"))),
                              "insecure": bool(((c.get("config") or {}).get("tlsClientConfig") or {}).get("insecure"))}
                             for c in self._items("/api/v1/clusters")],
                "repositories": [{"url": forge.clean_url(str(r.get("repo"))) if "://" in str(r.get("repo")) else str(r.get("repo")),
                                  "insecure": bool(r.get("insecure") or r.get("insecureIgnoreHostKey") or r.get("insecureOCIForceHttp"))}
                                 for r in self._items("/api/v1/repositories")],
            }
        else:
            self.unreadable.append(f"applications, projects, repositories, clusters and accounts (no token in {TOKEN_ENV})")
        names = [p["name"] for p in inv.get("projects") or []] or ["default"]
        if len(names) > MAX_PROJECTS:
            self.unreadable.append(f"what may be changed in {len(names) - MAX_PROJECTS} of the {len(names)} projects")
            names = names[:MAX_PROJECTS]
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "argo-cd", "version": version[1]} if version else {},
            "account": bool(token),
            "stranger": self._without_account(names),
            "account_changes": self._changes(self.fetch, names) if token else [],
            "terminal": bool(settings.get("execEnabled")),
            **{key: inv.get(key) or [] for key in ("applications", "projects", "accounts", "clusters", "repositories")},
            "unreadable": self.unreadable,
        }


def collect(applications: list[str] | None = None, api: str = "", token_env: str = TOKEN_ENV, ca_cert: str | None = None,
            fetch: Fetch | None = None, stranger: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV)
    api = api_url(api, bool(token))
    ca_cert = forge.certificate(ca_cert)
    stranger = stranger or http_fetch(None, ca_cert)
    fetch = fetch or (http_fetch(token, ca_cert) if token else stranger)
    return forge.reading(urlsplit(api).netloc, lambda: ArgoPosture(fetch, stranger, api).collect(
        list(applications or []), token_env if token else None))


@register("argocd-posture", keys={"applications", "api", "ca_cert", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``argocd-posture``: settings of the Argo CD server of ``api``, its projects and its applications (all, or those of
    ``applications``); token from ARGOCD_AUTH_TOKEN, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(as_list(spec.get("applications")), spec.get("api") or "", spec.get("token_env") or TOKEN_ENV,
                                  spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
