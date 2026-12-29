"""LiteLLM gateway posture (``aisec recon litellm``, collector kind ``litellm-posture``).

Read-only requests (GET) to your gateway: some without a key, to see what a stranger gets, the others with the key of
``LITELLM_PROXY_API_KEY``, best one of an account whose role is ``proxy_admin_viewer``. No model is called and no route is
tried: a call costs money, and a route reaches the provider with your key. Each part the gateway does not show is listed
under ``unreadable``.

Some settings are only in the configuration file of the gateway: ``config`` reads a copy of it. A key written there, or in
the header of a route, is only said to be there.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch
from aisec.core.inventory import SECRET_VALUE, URL_PASSWORD, write_inventory
from aisec.ingest import litellm_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "LITELLM_PROXY_API_KEY"     # the name LiteLLM's own command line gives it
VERSION = re.compile(r"\Av?(\d+\.\d+\.\d+)")
LABEL = re.compile(r'\b(user_email|client_ip|api_key_alias|end_user|team_alias)="(?!None"|")')
# in a header or in the configuration file: "os.environ/NAME" is where the key is, not the key
ELSEWHERE = re.compile(r"os\.environ/")
# what holds a key, and not auth_type, custom_auth or configurable_clientside_auth_params
HOLDS_A_KEY = re.compile(r"(api_?key|master_key|salt_key|secret|secret_key|secret_access_key|private_key|password|token|auth_value|authorization)\Z")
ADDRESS = ("api_base", "base_url")
QUERY = re.compile(r"\?[^:\s]*")          # of a path that was refused
# read in the published packages: before the first, a route of which nothing is said is open to a stranger; before the second, the
# gateway does not show the routes written in its configuration file; before the third, a key that was given no MCP server calls them
# all; before the fourth, the page takes the password shared by all, and no setting refuses it; before the last, the role that only
# reads is refused several parts
ASKS_FOR_A_KEY, SHOWS_ROUTES, TOOLS_ARE_GIVEN = (1, 84, 0), (1, 81, 11), (1, 80, 0)
CLOSES_THE_SHARED_LOGIN, READER_READS_ALL = (1, 102, 0), (1, 84, 0)
ITS_OWN_TOOLS = "a7f1c3d2-8e4b-4a9e-9c2f-3b5d7e1f4a8c"        # "artifacts", which comes with the gateway


def api_url(url: str, token: bool = True) -> str:
    return forge.api_url(url, "", "LiteLLM", sends_token=token)


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    return forge.http_fetch(token, "aisec-litellm-posture", "Link", ca_cert, timeout, sleep, text=True)


def is_written(name: str, value: Any) -> bool:
    """Whether a setting holds the key itself: not the name of its variable, nor the "none" or "fake-key" that is written
    for a model that asks for no key."""
    if not isinstance(value, str) or not value.strip() or ELSEWHERE.search(value):
        return False
    if SECRET_VALUE.search(value) or URL_PASSWORD.search(value) or name == "master_key":
        return True
    looks_like_one = len(value) >= 16 and " " not in value and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
    return looks_like_one and bool(HOLDS_A_KEY.search(re.sub(r"[^a-z0-9]+", "_", name.lower())))


def written(item: Any, place: str = "", name: str = "") -> list[str]:
    """Where a key is written in the configuration: ``general_settings.master_key``, ``model_list.chat.api_key``."""
    if isinstance(item, dict):
        return [p for key, value in item.items() for p in written(value, f"{place}.{key}" if place else str(key), str(key))]
    if isinstance(item, list):
        named = [(i.get("model_name") or i.get("path") or n) if isinstance(i, dict) else n for n, i in enumerate(item)]
        return [p for n, value in zip(named, item) for p in written(value, f"{place}.{n}", name)]
    return [place] if is_written(name, item) else []


def caller_sets(params: Any) -> str:
    """What the caller of a model may replace: its ``address``, ``something`` when the gateway hides what, or nothing.
    An address that has to match a pattern is not counted."""
    names = [p for p in as_list(params) if isinstance(p, str)]
    if any(n in ADDRESS for n in names):
        return "address"
    return "something" if any(set(n) == {"*"} for n in names) else ""


def read_config(path: str) -> dict:
    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"the configuration {path} could not be read: {type(exc).__name__}") from exc
    if not isinstance(doc, dict) or not {"model_list", "general_settings", "litellm_settings"} & set(doc):
        raise ValueError(f"{path} is not the configuration file of a LiteLLM gateway: no model_list, general_settings or litellm_settings")
    return doc


class LiteLLMPosture(forge.Reader):
    def __init__(self, fetch: Fetch, stranger: Fetch, api: str):
        super().__init__(fetch, api)
        self.stranger = stranger
        self.version: tuple[int, ...] = ()          # of the gateway; empty when it does not say it

    def _asked(self, path: str) -> Any:
        """What a stranger is answered, or None when the gateway refuses."""
        status, body, _ = self.stranger(self.api + path)
        return body if status == 200 else None

    def _without_key(self) -> dict:
        models, metrics, docs = self._asked("/v1/models"), self._asked("/metrics/"), self._asked("/openapi.json")
        shown = models.get("data") if isinstance(models, dict) else None
        about = str((docs.get("info") or {}).get("version") or "") if isinstance(docs, dict) and "paths" in docs else None
        return {"models": [str(m.get("id")) for m in shown if isinstance(m, dict)] if isinstance(shown, list) else None,
                "metrics": sorted(set(LABEL.findall(metrics))) if isinstance(metrics, str) and "litellm" in metrics else None,
                "docs": about is not None, "version": about or ""}

    def _pages(self, path: str, key: str) -> list[dict]:
        """The lists that say how many pages they have."""
        items: list[dict] = []
        for page in range(1, forge.MAX_PAGES + 1):
            body = self.get(f"{path}&page={page}")
            if body is None:
                return items
            items += [i for i in body.get(key) or [] if isinstance(i, dict)]
            if page >= int(body.get("total_pages") or 1):
                return items
        self.unreadable.append(f"{path.partition('?')[0]}: only the first {len(items)} were read")
        return items

    def _model(self, item: dict) -> dict:
        params = item.get("litellm_params") or {}
        return {"name": str(item.get("model_name")), "address": forge.clean_url(str(params.get("api_base") or params.get("base_url") or "")),
                "checked": params.get("ssl_verify") is not False,
                "caller_sets": caller_sets(params.get("configurable_clientside_auth_params"))}

    def _route(self, item: dict) -> dict:
        headers, asks = item.get("headers") if isinstance(item.get("headers"), dict) else {}, item.get("auth")
        if asks is None and self.version:
            asks = self.version >= ASKS_FOR_A_KEY
        elif asks is None:
            self.unreadable.append(f"whether the route {item.get('path')} asks for a key: it depends on the version, which the gateway does not say")
        return {"path": str(item.get("path")), "target": forge.clean_url(str(item.get("target") or "")), "asks_for_a_key": asks is not False,
                "sends_a_key": any(HOLDS_A_KEY.search(re.sub(r"[^a-z0-9]+", "_", str(h).lower())) for h in headers),
                "written": [str(h) for h, value in headers.items() if is_written(str(h), re.sub(r"(?i)^(bearer|basic) +", "", str(value)))]}

    def _before(self, version: tuple[int, ...]) -> bool:
        """Whether the gateway is older than that. One that does not say its version is not taken for an old one."""
        return bool(self.version) and self.version < version

    def _tool(self, item: dict) -> dict:
        return {"name": str(item.get("server_name") or item.get("alias") or item.get("server_id")),
                "address": forge.clean_url(str(item.get("url") or "")), "for_every_key": bool(item.get("allow_all_keys"))}

    def _key(self, item: dict, teams: dict[str, dict], users: dict[str, dict]) -> dict:
        user = item["user"] if isinstance(item.get("user"), dict) else users.get(str(item.get("user_id"))) or {}
        payer = teams.get(str(item.get("team_id"))) or {} if item.get("team_id") else user      # whose budget it draws from
        return {"name": str(item.get("key_alias") or item.get("key_name")), "role": str(user.get("user_role") or ""),
                "ends": bool(item.get("expires")), "blocked": bool(item.get("blocked")),
                "budget": any(x.get("max_budget") is not None for x in (item, payer))}

    def _with_key(self, details: dict, database: bool) -> dict:
        always = self._before(CLOSES_THE_SHARED_LOGIN)
        if database and not always and "show_env_credential_login_warning" not in details:
            self.unreadable.append("whether the administration page takes a password shared by all: the gateway does not say it")
        found: dict = {"shared_login": always or bool(details.get("show_env_credential_login_warning")), "shared_login_stays": always,
                       "default_role": str(((self.get("/get/internal_user_settings") or {}).get("values") or {}).get("user_role") or ""),
                       "models": [self._model(m) for m in (self.get("/model/info") or {}).get("data") or [] if isinstance(m, dict)],
                       "tools": [self._tool(t) for t in self.get("/v1/mcp/server", many=True) or [] if isinstance(t, dict) and t.get("server_id") != ITS_OWN_TOOLS],
                       "routes": [], "keys": [], "settings": {}}
        if not database:
            return found                    # it keeps nothing: its keys are none, its routes and settings are in the file
        found["settings"] = {str(f.get("field_name")): f.get("field_value") for f in self.get("/config/list?config_type=general_settings", many=True) or []
                             if isinstance(f, dict) and f.get("field_name") in posture_parser.SETTINGS}
        found["routes"] = [self._route(r) for r in (self.get("/config/pass_through_endpoint") or {}).get("endpoints") or [] if isinstance(r, dict)]
        teams = {str(t.get("team_id")): t for t in self.get("/team/list", many=True) or [] if isinstance(t, dict)}
        keys = self._pages("/key/list?return_full_object=true&include_team_keys=true&expand=user&size=100", "keys")
        users = {}
        if any(k.get("user_id") and "user" not in k for k in keys):         # before 1.81.0 a key does not come with its user
            users = {str(u.get("user_id")): u for u in self._pages("/user/list?page_size=100", "users")}
        found["keys"] = [self._key(k, teams, users) for k in keys]
        return found

    def _from_file(self, config: dict, found: dict) -> None:
        """What the configuration file adds to what the gateway showed."""
        general, common = config.get("general_settings") or {}, config.get("litellm_settings") or {}
        models = [self._model(m) for m in config.get("model_list") or [] if isinstance(m, dict)]
        for model in models:
            model["checked"] = model["checked"] and common.get("ssl_verify") is not False
        named = {(m["name"], m["address"]) for m in models}
        found["models"] = models + [m for m in found["models"] if (m["name"], m["address"]) not in named]
        routes = [self._route(r) for r in general.get("pass_through_endpoints") or [] if isinstance(r, dict)]
        found["routes"] = routes + [r for r in found["routes"] if r["path"] not in {x["path"] for x in routes}]
        tools = [self._tool({"server_name": name} | t) for name, t in (config.get("mcp_servers") or {}).items() if isinstance(t, dict)]
        found["tools"] = tools + [t for t in found["tools"] if t["name"] not in {x["name"] for x in tools}]
        found["settings"].update({k: general[k] for k in posture_parser.SETTINGS if k in general})
        role = (common.get("default_internal_user_params") or {}).get("user_role")
        found["default_role"] = found["default_role"] or str(role or "")
        found["written"] = written(config)

    def collect(self, token: str | None, config: dict | None) -> dict:
        server = urlsplit(self.api).netloc
        about, ready = self._asked("/.well-known/litellm-ui-config"), self._asked("/health/readiness")
        if not (isinstance(about, dict) and "server_root_path" in about and isinstance(ready, dict)):
            raise ValueError(f"{server} did not answer as a LiteLLM gateway does: nothing was checked")
        if token and self.fetch(self.api + "/v1/models")[0] != 200:
            raise ValueError(f"{server} did not accept the key of {token}: nothing was checked")
        stranger, database = self._without_key(), ready.get("db") != "Not connected"
        details = (self.get("/health/readiness/details", quiet=(404,)) or {}) if token else {}      # 404: not in the older ones
        shown = stranger.pop("version")
        version = VERSION.match(str(details.get("litellm_version") or shown or ready.get("litellm_version") or ""))
        self.version = tuple(map(int, version[1].split("."))) if version else ()
        found: dict = {"shared_login": False, "shared_login_stays": False, "default_role": "", "models": [], "tools": [], "routes": [],
                       "keys": [], "settings": {}}
        if token:
            found = self._with_key(details, database)
        else:
            self.unreadable.append(f"models, routes, tools, keys and settings (no key in {TOKEN_ENV})")
        found["written"] = []
        if config is not None:
            self._from_file(config, found)
        else:
            hidden = "" if database else "routes to a provider, general settings, "
            if database and token and self.version and self.version < SHOWS_ROUTES:
                hidden = "the routes to a provider that are written there, "
            self.unreadable.append(f"{hidden}allow_client_side_credentials and allow_requests_on_db_unavailable: only in the configuration "
                                   "file of the gateway (--config)")
        if database and self._before(TOOLS_ARE_GIVEN) and not found["tools"] and any("/mcp/server" in u for u in self.unreadable):
            self.unreadable.append("which MCP servers there are: before 1.80.0, every key calls them all")
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "litellm", "version": version[1]} if version else {},
            "account": bool(token),
            "database": database,
            "stranger": stranger,
            "tools_for_every_key": self._before(TOOLS_ARE_GIVEN),
            "reader_reads_all": not self._before(READER_READS_ALL),
            **found,
            "unreadable": [QUERY.sub("", u) for u in self.unreadable],
        }


def collect(api: str = "", token_env: str = TOKEN_ENV, config: str | None = None, ca_cert: str | None = None,
            fetch: Fetch | None = None, stranger: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a gateway with nothing to report."""
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV, "a key")
    api = api_url(api, bool(token))
    ca_cert, doc = forge.certificate(ca_cert), read_config(config) if config else None
    stranger = stranger or http_fetch(None, ca_cert)
    fetch = fetch or (http_fetch(token, ca_cert) if token else stranger)
    return forge.reading(urlsplit(api).netloc, lambda: LiteLLMPosture(fetch, stranger, api).collect(token_env if token else None, doc))


@register("litellm-posture", keys={"api", "ca_cert", "config", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``litellm-posture``: settings of the LiteLLM gateway of ``api``, its models, routes, tools and keys, and those of its
    configuration file when ``config`` names a copy; key from LITELLM_PROXY_API_KEY, or from the variable ``token_env`` names."""
    inv: dict[str, Any] = collect(spec.get("api") or "", spec.get("token_env") or TOKEN_ENV, spec.get("config"), spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
