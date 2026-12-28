"""Open WebUI posture (``aisec recon open-webui``, collector kind ``open-webui-posture``).

Read-only requests (GET) to your server: two without a key, to see what a stranger is told and what the server answers
to a page of another address (CORS); the others with the key of an administrator (Settings, Account, API keys). A few
of the most dangerous settings are only in the environment of the process and not in any API: ``--env`` reads a copy
of it. No model is called, no chat is read. No key and no e-mail address is kept, and an address is kept without its
user, password and query.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aisec.collectors.base import Context, register
from aisec.core import forge
from aisec.core.forge import Fetch, clean_url
from aisec.core.inventory import write_inventory
from aisec.ingest import open_webui_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "OPEN_WEBUI_API_KEY"
VERSION = re.compile(r"\Av?(\d+\.\d+\.\d+)")
FOREIGN_ORIGIN = "https://probe.example.net"        # an address the server does not know, to see what CORS answers it
# how the names of an Open WebUI environment start: a copy with none of them is the environment of something else
ENV_NAMES = ("WEBUI_", "OPENAI_API", "OLLAMA_", "RAG_", "ENABLE_", "DEFAULT_USER_ROLE", "AIOHTTP_CLIENT_", "AUDIT_LOG")
# what each version does, read in the published packages of Open WebUI, version by version
ADDRESSES_BLOCKED = (0, 6, 37)      # the addresses of cloud metadata services are refused, whatever the setting says
REQUESTS_VERIFY = (0, 7, 0)         # the variable exists
PASSTHROUGH_OPT_IN = (0, 9, 0)      # before it, the passthrough is always on
CA_BUNDLE = (0, 10, 0)              # the certificate variables take a path; before it, anything but "true" is off
LOCAL_FETCH_RENAMED = (0, 10, 0)    # ENABLE_LOCAL_WEB_FETCH; before it, ENABLE_RAG_LOCAL_WEB_FETCH only
SSO_IN_API = (0, 10, 0)
PLUGINS_SWITCH, TOOLS_SWITCH = (0, 11, 0), (0, 12, 0)


def api_url(url: str, token: bool = True) -> str:
    return forge.api_url(url, "", "Open WebUI", sends_token=token)


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30) -> Fetch:
    return forge.http_fetch(token, "aisec-open-webui-posture", "X-Total-Count", ca_cert, timeout)


def on(value: str) -> bool:
    """As the server reads a switch: only "true" is on. "1" and "yes" are off."""
    return value.lower() == "true"


def read_env(path: str) -> dict[str, str]:
    """A copy of the environment of the server (``KEY=VALUE`` lines, ``export`` and quotes allowed); only the variables
    the findings need are kept, and never a value that holds a secret."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the environment file {path} could not be read: {type(exc).__name__}") from exc
    kept: dict[str, str] = {}
    known = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.removeprefix("export ").strip()
        known = known or name in posture_parser.ENV_FLAGS or name.startswith(ENV_NAMES)
        if name in posture_parser.ENV_FLAGS:
            kept[name] = value.strip().strip('"').strip("'")
    if not known:
        raise ValueError(f"{path} is not the environment of an Open WebUI server: none of its settings were found")
    return kept


class OpenWebUIPosture(forge.Reader):
    def __init__(self, fetch: Fetch, stranger: Fetch, cors: Callable[[], dict], api: str):
        super().__init__(fetch, api)
        self.stranger = stranger
        self.cors = cors
        self.version: tuple[int, ...] = ()

    def since(self, version: tuple[int, ...]) -> bool:
        """Whether the server is of this version or later. One that hides its version is taken for a recent one."""
        return not self.version or self.version >= version

    def _config(self, data: dict) -> dict:
        features = data["features"]
        cors = self.cors()
        if cors.get("error"):
            self.unreadable.append(f"what a page of another address may read ({cors['error']})")
        return {"auth": features.get("auth"), "onboarding": bool(data.get("onboarding")),
                "trusted_header": bool(features.get("auth_trusted_header")),
                "signup": features.get("enable_signup"), "ldap": features.get("enable_ldap"),
                "cors": cors, "version": str(data.get("version") or "")}

    def _jupyter(self, code: dict, use: str) -> dict | None:
        """The Jupyter server one of the two uses of code sends it to, when that use is on."""
        if not code.get(f"ENABLE_{use}") or code.get(f"{use}_ENGINE") != "jupyter":
            return None
        way = code.get(f"{use}_JUPYTER_AUTH")           # the token is sent only when this says "token"
        secret = {"token": code.get(f"{use}_JUPYTER_AUTH_TOKEN"), "password": code.get(f"{use}_JUPYTER_AUTH_PASSWORD")}
        return {"use": use.replace("_", " ").lower(), "url": clean_url(str(code.get(f"{use}_JUPYTER_URL") or "")),
                "auth": bool(secret.get(str(way)))}

    def _tools_off(self, env: dict[str, str] | None) -> bool | None:
        """Whether tools are switched off for the whole server; None when only its environment would say it."""
        if not self.since(PLUGINS_SWITCH):
            return False                                # no switch yet
        status, seen, _ = self.fetch(self.api + "/api/config")          # said to a session, not to an API key
        features = seen.get("features") if status == 200 and isinstance(seen, dict) else None
        said = [features[k] for k in ("enable_plugins", "enable_tools") if isinstance(features, dict) and k in features]
        if said:
            return not all(said)
        if env is None:
            return None
        names = ("ENABLE_PLUGINS", "ENABLE_TOOLS") if self.since(TOOLS_SWITCH) else ("ENABLE_PLUGINS",)
        return not all(on(env.get(name, "true")) for name in names)

    def _admin(self, env: dict[str, str] | None) -> dict:
        def part(value: Any, name: str) -> dict:
            return value[name] if isinstance(value, dict) and isinstance(value.get(name), dict) else {}

        cfg = self.get("/api/v1/auths/admin/config") or {}
        perms = self.get("/api/v1/users/default/permissions")
        openai = self.get("/openai/config") or {}
        ollama = self.get("/ollama/config") or {}
        tools = self.get("/api/v1/configs/tool_servers") or {}
        code = self.get("/api/v1/configs/code_execution") or {}
        ldap_on = self.get("/api/v1/auths/admin/config/ldap") or {}
        server = (self.get("/api/v1/auths/admin/config/ldap/server") or {}) if ldap_on.get("ENABLE_LDAP") else {}
        oauth: dict = {}
        if self.since(SSO_IN_API):
            oauth = self.get("/api/v1/auths/admin/config/oauth") or {}
        else:
            self.unreadable.append("SSO (this version does not give it in its API)")
        groups = self.rows("/api/v1/groups/", ("name", "member_count", "permissions")) or []
        addresses = [("model provider", str(u)) for u in openai.get("OPENAI_API_BASE_URLS") or [] if openai.get("ENABLE_OPENAI_API") is not False]
        addresses += [("Ollama", str(u)) for u in ollama.get("OLLAMA_BASE_URLS") or [] if ollama.get("ENABLE_OLLAMA_API") is not False]
        addresses += [("tool server", str(c.get("url") or "")) for c in tools.get("TOOL_SERVER_CONNECTIONS") or []
                      if isinstance(c, dict) and part(c, "config").get("enable") is not False]
        found: dict = {
            "admin": {
                "default_role": str(cfg.get("DEFAULT_USER_ROLE") or ""),
                "signup": cfg.get("ENABLE_SIGNUP"),
                "api_keys": cfg.get("ENABLE_API_KEYS", cfg.get("ENABLE_API_KEY")),
            },
            "providers": {"addresses": [{"kind": kind, "url": clean_url(u)} for kind, u in addresses if u],
                          "key": any(openai.get("OPENAI_API_KEYS") or []) if openai else None},
            "code": [j for j in (self._jupyter(code, "CODE_EXECUTION"), self._jupyter(code, "CODE_INTERPRETER")) if j],
            "ldap": {
                "enabled": bool(ldap_on.get("ENABLE_LDAP")),
                "host": str(server.get("host") or ""),
                "tls": server.get("use_tls"),
                "validate_cert": server.get("validate_cert"),
            },
            "oauth": {
                "enabled": bool(oauth.get("ENABLE_OAUTH")),
                "merge_by_email": bool(oauth.get("OAUTH_MERGE_ACCOUNTS_BY_EMAIL")),
            },
            "tools_off": self._tools_off(env),
            "groups": [{"name": str(g.get("name") or ""), "members": g.get("member_count")} for g in groups
                       if any(part(g.get("permissions"), "workspace").get(k) for k in ("tools", "tools_import"))],
        }
        if perms is not None:
            workspace = part(perms, "workspace")
            found["permissions"] = {
                "workspace_tools": bool(workspace.get("tools")),
                "workspace_tools_import": bool(workspace.get("tools_import")),
                "features_api_keys": bool(part(perms, "features").get("api_keys")),
            }
        return found

    def _from_env(self, env: dict[str, str]) -> dict:
        """What the copy of the environment says, a variable that is not there being at its default."""
        fetch = env.get("ENABLE_RAG_LOCAL_WEB_FETCH", "")
        if self.since(LOCAL_FETCH_RENAMED):
            fetch = env.get("ENABLE_LOCAL_WEB_FETCH", fetch)
        unchecked = []
        for name in ("AIOHTTP_CLIENT_SESSION_SSL", "AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL"):
            value = env.get(name, "true").lower()
            if value == "false" or value != "true" and not self.since(CA_BUNDLE):
                unchecked.append(name)
        if self.since(REQUESTS_VERIFY) and not on(env.get("REQUESTS_VERIFY", "true")):
            unchecked.append("REQUESTS_VERIFY")
        session = {"secure": env.get("WEBUI_SESSION_COOKIE_SECURE", ""), "same_site": env.get("WEBUI_SESSION_COOKIE_SAME_SITE", "lax")}
        kept = {
            "local_web_fetch": on(fetch),
            "bypass_model_access": on(env.get("BYPASS_MODEL_ACCESS_CONTROL", "")),
            "audit": env.get("AUDIT_LOG_LEVEL", "NONE").upper(),
            "cookie_secure": on(env.get("WEBUI_AUTH_COOKIE_SECURE", session["secure"])),
            "cookie_same_site": env.get("WEBUI_AUTH_COOKIE_SAME_SITE", session["same_site"]).lower(),
            "https": self.api.startswith("https://") or env.get("WEBUI_URL", "").startswith("https://"),
            "unchecked": unchecked,
        }
        if "ENABLE_PERSISTENT_CONFIG" in env and not on(env["ENABLE_PERSISTENT_CONFIG"]):
            kept["default_role"] = env.get("DEFAULT_USER_ROLE", "pending")      # nothing saved in its pages wins over it
        return kept

    def collect(self, token: str | None, env: dict[str, str] | None) -> dict:
        server = urlsplit(self.api).netloc
        status, config, _ = self.stranger(self.api + "/api/config")
        if not (status == 200 and isinstance(config, dict) and "version" in config
                and isinstance(config.get("features"), dict) and "auth" in config["features"]):
            raise ValueError(f"{server} did not answer as an Open WebUI server does: nothing was checked")
        if token and self.fetch(self.api + "/api/v1/auths/")[0] == 401:
            raise ValueError(f"{server} did not accept the key of {TOKEN_ENV}: nothing was checked")
        stranger = self._config(config)
        version = VERSION.match(stranger["version"])
        self.version = tuple(map(int, version[1].split("."))) if version else ()
        found: dict = {}
        if token:
            found = self._admin(env)
        else:
            self.unreadable.append(f"the administrator's settings, the permissions, the providers, code execution, LDAP and "
                                   f"SSO (no key in {TOKEN_ENV})")
        kept: dict[str, Any] = self._from_env(env) if env is not None else {}
        if not self.since(PASSTHROUGH_OPT_IN):
            kept["passthrough"] = "always"
        elif env is not None:
            kept["passthrough"] = "on" if on(env.get("ENABLE_OPENAI_API_PASSTHROUGH", "")) else "off"
        if env is None:
            hidden = "whether " + ("the OpenAI passthrough, " if "passthrough" not in kept else "")
            self.unreadable.append(hidden + "local web fetch, the model-access bypass, the audit log, the Secure mark of the cookie "
                                   "and the check of certificates are set: only in the environment of the server (--env)")
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "open-webui", "version": version[1]} if version else {},
            "account": bool(token),
            "metadata_blocked": self.since(ADDRESSES_BLOCKED),
            "stranger": stranger,
            **found,
            "env_given": env is not None,
            "env": kept,
            "unreadable": list(self.unreadable),
        }


def cors_probe(api: str, ca_cert: str | None = None) -> Callable[[], dict]:
    """What the server answers a page of an address it does not know. A cookie is sent, as the browser of a signed-in user
    does: some servers name the address only then. It is not a real one."""
    def probe() -> dict:
        import requests

        from aisec.core import net
        try:
            with net.Session() as s:
                s.headers["User-Agent"] = "aisec-open-webui-posture"
                if ca_cert:
                    s.verify = ca_cert
                r = s.get(api + "/api/config", headers={"Origin": FOREIGN_ORIGIN, "Cookie": "token=none"}, timeout=20)
        except requests.RequestException as exc:
            return {"error": type(exc).__name__}
        if r.status_code != 200:
            return {"error": f"HTTP {r.status_code}"}
        return {"acao": r.headers.get("Access-Control-Allow-Origin"), "origin": FOREIGN_ORIGIN,
                "acac": str(r.headers.get("Access-Control-Allow-Credentials") or "").lower() == "true"}
    return probe


def collect(api: str = "", token_env: str = TOKEN_ENV, env_file: str | None = None, ca_cert: str | None = None,
            fetch: Fetch | None = None, stranger: Fetch | None = None, cors: Callable[[], dict] | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV, "a key")
    api = api_url(api, bool(token))
    ca_cert, env = forge.certificate(ca_cert), read_env(env_file) if env_file else None
    stranger = stranger or http_fetch(None, ca_cert)
    fetch = fetch or (http_fetch(token, ca_cert) if token else stranger)
    cors = cors or cors_probe(api, ca_cert)
    return forge.reading(urlsplit(api).netloc,
                         lambda: OpenWebUIPosture(fetch, stranger, cors, api).collect(token_env if token else None, env))


@register("open-webui-posture", keys={"api", "ca_cert", "env_file", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``open-webui-posture``: settings of the Open WebUI server at ``api`` — what a stranger is told, who becomes an
    administrator, what an ordinary account may do, LDAP and SSO, the providers; key from OPEN_WEBUI_API_KEY, or from the
    variable ``token_env`` names, and ``env_file`` a copy of the server's environment for the settings its API keeps out."""
    inv: dict[str, Any] = collect(spec.get("api") or "", spec.get("token_env") or TOKEN_ENV, spec.get("env_file"), spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
