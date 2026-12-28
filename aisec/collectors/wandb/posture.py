"""Weights & Biases posture (``aisec recon wandb``, collector kind ``wandb-posture``).

The API of W&B is GraphQL, asked with POST requests: the four questions below only read (``query``, never ``mutation``).
They are written after those of W&B's own client (wandb 0.32.0), and ask for the fields named here, no other: the client's
question on a team also returns the e-mail address and an ``apiKey`` of each member.

Whether a project is open to the world is not read from a setting: aisec asks for it a second time WITHOUT the key, and
notes whether the server shows it.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.inventory import write_inventory
from aisec.ingest import wandb_posture as posture_parser

FORMAT = posture_parser.FORMAT
API = "https://api.wandb.ai"
TOKEN_ENV = "WANDB_API_KEY"         # the name W&B's own client reads
USER = "api"                        # the key is the password of this user, whoever it belongs to
MAX_PROJECTS = 200                  # of a team: each one is asked for again, without the key

TEAM = "query Team($name: String!) { entity(name: $name) { name isTeam privateOnly } }"
PROJECTS = """query Projects($entity: String, $cursor: String) {
  models(entityName: $entity, after: $cursor, first: 50) { pageInfo { endCursor hasNextPage } edges { node { name } } } }"""
PROJECT = "query Project($name: String!, $entity: String!) { project(name: $name, entityName: $entity) { name } }"
WEBHOOKS = """query Webhooks($name: String!, $cursor: String) { entity(name: $name) {
  integrations(after: $cursor, first: 50) { pageInfo { endCursor hasNextPage }
    edges { node { __typename ... on GenericWebhookIntegration { name urlEndpoint } } } } } }"""

Fetch = Callable[[str, dict], "tuple[int, Any, str | None]"]


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-wandb-posture", "Link", ca_cert, timeout, sleep, user=USER)


def origin(url: Any) -> str:
    """Scheme and host only: the path of a webhook is often what lets one post to it."""
    parts = urlsplit(url if isinstance(url, str) else "")
    return f"{parts.scheme}://{parts.hostname}" if parts.scheme and parts.hostname else ""


def at(data: Any, *path: str) -> Any:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data


class WandbPosture:
    def __init__(self, fetch: Fetch, stranger: Fetch, api: str):
        self.fetch, self.stranger, self.api = fetch, stranger, api
        self.unreadable: list[str] = []

    def ask(self, what: str, query: str, **variables) -> dict | None:
        """``data``, or None when the server refuses the question (said in ``unreadable``). It answers a question it
        refuses with 200 and a list of ``errors``."""
        status, body, _ = self.fetch(self.api, {"query": query, "variables": variables})
        if status == 200 and isinstance(at(body, "data"), dict) and not body.get("errors"):
            return body["data"]
        self.unreadable.append(f"{what}: HTTP {status}" + (" (the server refused the question)" if at(body, "errors") else
                                                           " (not what the API answers)" if status == 200 else ""))
        return None

    def listed(self, what: str, query: str, path: tuple[str, ...], **variables) -> list[dict] | None:
        """Every item of a list, page after page."""
        items: list[dict] = []
        cursor = None
        for _ in range(forge.MAX_PAGES):
            data = self.ask(what, query, cursor=cursor, **variables)
            if data is None:
                return None
            page = at(data, *path)
            if not isinstance(page, dict):
                self.unreadable.append(f"{what}: not shown to this key")
                return None
            items += [n for n in (at(e, "node") for e in page.get("edges") or []) if isinstance(n, dict)]
            cursor = at(page, "pageInfo", "endCursor") if at(page, "pageInfo", "hasNextPage") else None
            if not cursor:
                return items
        self.unreadable.append(f"{what}: only the first {len(items)} were read")
        return items

    def world(self, entity: str, project: str) -> bool | None:
        """Whether the server shows the project to somebody who has no key. None: it did not say."""
        status, body, _ = self.stranger(self.api, {"query": PROJECT, "variables": {"name": project, "entity": entity}})
        if status in (401, 403):
            return False
        if status != 200 or not isinstance(at(body, "data"), dict) or body.get("errors"):
            return None
        return at(body, "data", "project", "name") is not None

    def entity(self, name: str) -> dict | None:
        found = at(self.ask(name, TEAM, name=name), "entity")
        if not found:
            if not any(u.startswith(f"{name}: ") for u in self.unreadable):
                self.unreadable.append(f"{name}: not shown to this key")
            return None
        projects = self.listed(f"{name}, projects", PROJECTS, ("models",), entity=name)
        if projects and len(projects) > MAX_PROJECTS:
            self.unreadable.append(f"{name}: {len(projects)} projects, only the first {MAX_PROJECTS} were tried without the key")
        shown = [{"name": p.get("name"), "world": self.world(name, str(p.get("name")))} for p in (projects or [])[:MAX_PROJECTS]]
        silent = sum(p["world"] is None for p in shown)
        if silent:
            self.unreadable.append(f"{name}: for {silent} project(s) of {len(shown)}, the server did not say whether it shows them "
                                   "without a key")
        hooks = self.listed(f"{name}, webhooks", WEBHOOKS, ("entity", "integrations"), name=name)
        return {"name": name, "team": found.get("isTeam") is True, "private_only": found.get("privateOnly"), "projects": shown,
                "webhooks": None if hooks is None else [{"name": h.get("name"), "url": origin(h.get("urlEndpoint"))}
                                                        for h in hooks if h.get("__typename") == "GenericWebhookIntegration"]}

    def collect(self, entities: list[str]) -> dict:
        found = [self.entity(n) for n in dict.fromkeys(entities)]
        return {"format": FORMAT, "server": urlsplit(self.api).netloc,
                "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "entities": [e for e in found if e], "unreadable": self.unreadable}


def collect(entities: list[str], url: str = API, token_env: str = TOKEN_ENV, ca_cert: str | None = None,
            fetch: Fetch | None = None, stranger: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a team with nothing to report."""
    api = forge.api_url(url, "/graphql", "Weights & Biases")
    if not entities or not all(isinstance(n, str) and n.strip() for n in entities):
        raise ValueError("name the teams to read, or your own user name, as they are written in the address of a project")
    token, ca_cert = forge.token_from_env(token_env, example=TOKEN_ENV, what="a key"), forge.certificate(ca_cert)
    if not token and not fetch:
        raise ValueError(f"{token_env} is not set: it holds the API key of an account that is a member of the team")
    ask, stranger = fetch or http_fetch(token, ca_cert), stranger or http_fetch(None, ca_cert)
    inv = forge.reading(urlsplit(api).netloc, lambda: WandbPosture(ask, stranger, api).collect(entities))
    if not inv["entities"]:
        raise ValueError(f"nothing of {', '.join(entities)} could be read: {'; '.join(inv['unreadable'][:5])} (is the key in "
                         f"{token_env} one of a member of the team?)")
    return inv


@register("wandb-posture", keys={"entities", "url", "token_env", "ca_cert"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``wandb-posture``: the projects, the settings and the webhooks of the teams of ``entities``, at api.wandb.ai or at
    ``url``; key from WANDB_API_KEY, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(as_list(spec.get("entities")), spec.get("url") or API, spec.get("token_env") or TOKEN_ENV,
                                  spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
