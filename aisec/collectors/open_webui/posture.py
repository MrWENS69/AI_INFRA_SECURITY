"""Open WebUI posture (``aisec recon open-webui``, collector kind ``open-webui-posture``).

Read-only requests (GET) to your server: one without a key, to see what a stranger is told and whether another site may
read a signed-in user's data (the CORS answer); the others with the key of an administrator (Settings, Account, API
keys). A few of the most dangerous settings are only in the environment of the process and not in any API: ``--env``
reads a copy of it. No model is called, no chat is read. No key and no e-mail address is kept.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aisec.collectors.base import Context, register
from aisec.core import forge
from aisec.core.forge import Fetch
from aisec.core.inventory import write_inventory
from aisec.ingest import open_webui_posture as posture_parser

FORMAT = posture_parser.FORMAT
TOKEN_ENV = "OPEN_WEBUI_API_KEY"
VERSION = re.compile(r"\Av?(\d+\.\d+\.\d+)")
FOREIGN_ORIGIN = "https://probe.example.net"        # a site the server does not know, to see what CORS lets it read
TRUE = {"1", "true", "yes", "on"}


def api_url(url: str, token: bool = True) -> str:
    return forge.api_url(url, "", "Open WebUI", sends_token=token)


def http_fetch(token: str | None, ca_cert: str | None = None, timeout: int = 30) -> Fetch:
    return forge.http_fetch(token, "aisec-open-webui-posture", "X-Total-Count", ca_cert, timeout)


def truthy(value: Any) -> bool:
    return str(value).strip().lower() in TRUE


def read_env(path: str) -> dict[str, str]:
    """A copy of the environment of the server (``KEY=VALUE`` lines, ``export`` and quotes allowed); only the variables
    the findings need are kept, and never a value that holds a secret."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the environment file {path} could not be read: {type(exc).__name__}") from exc
    kept: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.removeprefix("export ").strip()
        if name in posture_parser.ENV_FLAGS or name == "DEFAULT_USER_ROLE":
            kept[name] = value.strip().strip('"').strip("'")
    if not kept:
        raise ValueError(f"{path} is not the environment of an Open WebUI server: none of its settings were found")
    return kept


class OpenWebUIPosture(forge.Reader):
    def __init__(self, fetch: Fetch, stranger: Fetch, cors, api: str):
        super().__init__(fetch, api)
        self.stranger = stranger
        self.cors = cors
        self.version: tuple[int, ...] = ()

    def _asked(self, path: str) -> Any:
        status, body, _ = self.stranger(self.api + path)
        return body if status == 200 else None

    def _config(self, data: dict) -> dict:
        features = data.get("features") if isinstance(data.get("features"), dict) else {}
        return {"auth": features.get("auth"), "onboarding": bool(data.get("onboarding")),
                "trusted_header": bool(features.get("auth_trusted_header")),
                "signup": features.get("enable_signup"), "ldap": features.get("enable_ldap"),
                "cors": self.cors(), "version": str(data.get("version") or "")}

    def _admin(self) -> dict:
        cfg = self.get("/api/v1/auths/admin/config") or {}
        perms = self.get("/api/v1/users/default/permissions") or {}
        workspace = perms.get("workspace") if isinstance(perms.get("workspace"), dict) else {}
        feats = perms.get("features") if isinstance(perms.get("features"), dict) else {}
        openai = self.get("/openai/config", quiet=(401, 403, 404)) or {}
        code = self.get("/api/v1/configs/code_execution", quiet=(401, 403, 404)) or {}
        ldap_on = self.get("/api/v1/auths/admin/config/ldap", quiet=(401, 403, 404)) or {}
        server = self.get("/api/v1/auths/admin/config/ldap/server", quiet=(401, 403, 404)) or {}
        oauth = self.get("/api/v1/auths/admin/config/oauth", quiet=(401, 403, 404)) or {}
        engine = code.get("CODE_EXECUTION_ENGINE") if code.get("ENABLE_CODE_EXECUTION") else code.get("CODE_INTERPRETER_ENGINE")
        return {
            "admin": {
                "default_role": str(cfg.get("DEFAULT_USER_ROLE") or ""),
                "signup": cfg.get("ENABLE_SIGNUP"),
                "api_keys": cfg.get("ENABLE_API_KEYS", cfg.get("ENABLE_API_KEY")),
            },
            "permissions": {
                "workspace_tools": bool(workspace.get("tools")),
                "workspace_tools_import": bool(workspace.get("tools_import")),
                "features_api_keys": bool(feats.get("api_keys")),
            },
            "providers": {"bases": [str(b) for b in openai.get("OPENAI_API_BASE_URLS") or [] if b]},
            "code": {
                "execution": bool(code.get("ENABLE_CODE_EXECUTION")),
                "interpreter": bool(code.get("ENABLE_CODE_INTERPRETER")),
                "engine": str(engine or ""),
                "jupyter_url": str(code.get("CODE_EXECUTION_JUPYTER_URL") or code.get("CODE_INTERPRETER_JUPYTER_URL") or ""),
                "jupyter_auth": bool(code.get("CODE_EXECUTION_JUPYTER_AUTH_TOKEN") or code.get("CODE_EXECUTION_JUPYTER_AUTH")
                                     or code.get("CODE_INTERPRETER_JUPYTER_AUTH_TOKEN") or code.get("CODE_INTERPRETER_JUPYTER_AUTH")),
            },
            "ldap": {
                "enabled": bool(ldap_on.get("ENABLE_LDAP")),
                "host": str(server.get("host") or ""),
                "tls": server.get("use_tls"),
                "validate_cert": server.get("validate_cert"),
            },
            "oauth": {
                "enabled": bool(oauth.get("ENABLE_OAUTH")),
                "merge_by_email": bool(oauth.get("OAUTH_MERGE_ACCOUNTS_BY_EMAIL")),
                "signup": oauth.get("ENABLE_OAUTH_SIGNUP"),
            },
        }

    def _from_env(self, env: dict[str, str]) -> dict:
        def flag(name: str) -> bool:
            return truthy(env.get(name))
        kept: dict[str, Any] = {}
        if "ENABLE_OPENAI_API_PASSTHROUGH" in env:
            kept["passthrough"] = flag("ENABLE_OPENAI_API_PASSTHROUGH")
        if "ENABLE_LOCAL_WEB_FETCH" in env or "ENABLE_RAG_LOCAL_WEB_FETCH" in env:
            kept["local_web_fetch"] = flag("ENABLE_LOCAL_WEB_FETCH") or flag("ENABLE_RAG_LOCAL_WEB_FETCH")
        if "BYPASS_MODEL_ACCESS_CONTROL" in env:
            kept["bypass_model_access"] = flag("BYPASS_MODEL_ACCESS_CONTROL")
        if "AUDIT_LOG_LEVEL" in env:
            kept["audit"] = env.get("AUDIT_LOG_LEVEL", "")
        if "WEBUI_SESSION_COOKIE_SECURE" in env:
            kept["cookie_secure"] = flag("WEBUI_SESSION_COOKIE_SECURE")
        if "WEBUI_URL" in env:
            kept["url"] = env.get("WEBUI_URL", "")
        if "AIOHTTP_CLIENT_SESSION_SSL" in env and not flag("AIOHTTP_CLIENT_SESSION_SSL"):
            kept["ssl_verify"] = False
        if "REQUESTS_VERIFY" in env and not flag("REQUESTS_VERIFY"):
            kept["ssl_verify"] = False
        if "DEFAULT_USER_ROLE" in env:
            kept["default_role"] = env.get("DEFAULT_USER_ROLE", "")
        return kept

    def collect(self, token: str | None, env: dict[str, str] | None) -> dict:
        server = urlsplit(self.api).netloc
        config = self._asked("/api/config")
        if not (isinstance(config, dict) and "version" in config and isinstance(config.get("features"), dict)
                and "auth" in config["features"]):
            raise ValueError(f"{server} did not answer as an Open WebUI server does: nothing was checked")
        if token and self.fetch(self.api + "/api/v1/auths/")[0] not in (200, 403):
            raise ValueError(f"{server} did not accept the key of {TOKEN_ENV}: nothing was checked")
        stranger = self._config(config)
        version = VERSION.match(stranger["version"])
        self.version = tuple(map(int, version[1].split("."))) if version else ()
        found: dict = {"admin": {}, "permissions": {}, "providers": {"bases": []}, "code": {}, "ldap": {}, "oauth": {}}
        if token:
            found = self._admin()
        else:
            self.unreadable.append(f"the administrator's settings, the permissions, the providers, code execution, LDAP and "
                                   f"SSO (no key in {TOKEN_ENV})")
        env_kept = self._from_env(env) if env is not None else {}
        if env is None:
            self.unreadable.append("whether the OpenAI passthrough, local web fetch, model-access bypass, the audit log and "
                                   "the outbound certificate check are set: only in the environment of the server (--env)")
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "open-webui", "version": version[1]} if version else {},
            "account": bool(token),
            "stranger": stranger,
            **found,
            "env": env_kept,
            "unreadable": list(self.unreadable),
        }


def cors_probe(stranger: Fetch, api: str):
    """What the server answers a foreign origin: whether another site may read a signed-in user's data."""
    def probe() -> dict:
        try:
            import requests

            from aisec.core import net
            s = net.Session()
            s.headers["User-Agent"] = "aisec-open-webui-posture"
            r = s.get(api + "/api/config", headers={"Origin": FOREIGN_ORIGIN}, timeout=20)
            acao = r.headers.get("Access-Control-Allow-Origin")
            acac = str(r.headers.get("Access-Control-Allow-Credentials") or "").lower() == "true"
            return {"acao": acao, "acac": acac, "origin": FOREIGN_ORIGIN}
        except requests.RequestException:
            return {"acao": None, "acac": False, "origin": FOREIGN_ORIGIN}
    return probe


def collect(api: str = "", token_env: str = TOKEN_ENV, env_file: str | None = None, ca_cert: str | None = None,
            fetch: Fetch | None = None, stranger: Fetch | None = None, cors=None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV, "a key")
    api = api_url(api, bool(token))
    ca_cert, env = forge.certificate(ca_cert), read_env(env_file) if env_file else None
    stranger = stranger or http_fetch(None, ca_cert)
    fetch = fetch or (http_fetch(token, ca_cert) if token else stranger)
    cors = cors or cors_probe(stranger, api)
    return forge.reading(urlsplit(api).netloc,
                         lambda: OpenWebUIPosture(fetch, stranger, cors, api).collect(token_env if token else None, env))


@register("open-webui-posture", keys={"api", "ca_cert", "env_file", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``open-webui-posture``: settings of the Open WebUI server at ``api`` — what a stranger is told, who becomes an
    administrator, what an ordinary account may do, LDAP and SSO, the providers; key from OPEN_WEBUI_API_KEY, or from the
    variable ``token_env`` names, and ``env_file`` a copy of the server's environment for the settings its API keeps out."""
    inv: dict[str, Any] = collect(spec.get("api") or "", spec.get("token_env") or TOKEN_ENV, spec.get("env_file"), spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
