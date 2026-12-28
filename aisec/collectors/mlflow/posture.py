"""MLflow posture (``aisec recon mlflow``, collector kind ``mlflow-posture``): who can change the models of your registry,
where they come from, and which ones run code when they are loaded.

Read-only REST calls (GET) to your server, as the account of ``MLFLOW_TRACKING_USERNAME`` and
``MLFLOW_TRACKING_PASSWORD``, the variables MLflow's own client reads; and one call as nobody, to see whether the server
asks for an account at all. An administrator sees everything read here. Another account is refused the webhooks and the
list of rights: each part refused is listed under ``unreadable``.

No model is downloaded and none is loaded: only its description, the ``MLmodel`` file, is read. A key left in a tag or a
parameter is reported by the name of that tag; its value is not kept.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import yaml

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch, clean_url
from aisec.core.inventory import holds_a_secret, write_inventory
from aisec.core.scope import ScopeError, check_target, confirmed
from aisec.ingest import mlflow_posture as posture_parser

FORMAT = posture_parser.FORMAT
USER_ENV, PASSWORD_ENV = "MLFLOW_TRACKING_USERNAME", "MLFLOW_TRACKING_PASSWORD"
# the password of the account "admin" in mlflow/server/auth/basic_auth.ini, until it was taken out in 3.17.0
SHIPPED_PASSWORDS = {"password", "password1234"}
MAX_MODELS = 200
MAX_DESCRIPTION = 1_000_000     # an MLmodel file is a few kilobytes
API, API3 = "/api/2.0/mlflow", "/api/3.0/mlflow"
SINCE = "MLflow tells it since 3.13"
NO_SUCH_MODEL = "aisec-asks-for-the-default"
TRACED = ("models", "runs", "mlflow-artifacts")     # an address inside MLflow, which says what made the model


def how_it_loads(description: str) -> tuple[str, str] | None:
    """What an MLmodel file says of the way its model is loaded: ``("pickle", file)``, ``("code", folder)`` for a model
    that brings its own Python, ``("data", "")``, or ``("unknown", flavor)`` where the file does not say it."""
    try:
        flavors = (yaml.safe_load(description[:MAX_DESCRIPTION]) or {}).get("flavors")
    except (yaml.YAMLError, AttributeError, RecursionError):
        return None
    if not isinstance(flavors, dict):
        return None
    flavors = {str(name): f for name, f in flavors.items() if isinstance(f, dict)}
    for flavor in flavors.values():
        files = [v for v in flavor.values() if isinstance(v, str)]
        pickled = next((f for f in files if f.lower().endswith((".pkl", ".pickle", ".joblib"))), "")
        if pickled or "pickle" in str(flavor.get("serialization_format")):
            return "pickle", pickled
    for flavor in flavors.values():
        code = flavor.get("model_code_path") or flavor.get("code")
        if code:
            return "code", str(code)
    if "pytorch" in flavors:        # torch.save (a pickle) and torch.export are described with the same words
        return "unknown", "pytorch"
    return "data", ""


class MlflowPosture(forge.Reader):
    def rows(self, path: str, key: str) -> list[dict] | None:     # type: ignore[override]
        """A list, which MLflow gives page by page with a token in the answer."""
        items: list[dict] = []
        token = ""
        for _ in range(forge.MAX_PAGES):
            page = self.get(path + (f"{'&' if '?' in path else '?'}page_token={quote(token, safe='')}" if token else ""))
            if page is None:
                return items or None
            items += [i for i in page.get(key) or [] if isinstance(i, dict)]
            token = str(page.get("next_page_token") or "")
            if not token:
                return items
        self.unreadable.append(f"{path}: only the first {len(items)} were read")
        return items

    def text(self, path: str) -> str | None:
        status, body, _ = self.fetch(self.api + path)
        return body if status == 200 and isinstance(body, str) else None

    def _me(self, user: str) -> dict:
        """The account that reads: its name and whether it is an administrator."""
        me = (self.get(f"{API}/users/current", quiet=(404,)) or {}).get("user")
        if not me:      # before 3.13, an account asks for itself by its name
            me = (self.get(f"{API}/users/get?username={quote(user, safe='')}", quiet=(404,)) or {}).get("user") or {}
        return {"name": user, "administrator": bool(me.get("is_admin"))}

    def _accounts(self, me: dict) -> dict:
        """Who can change every model, and what an account may do on a model nobody gave it a right on."""
        read: dict[str, Any] = {"default_permission": None, "administrators": None, "every_model": []}
        asked = None
        if me["administrator"]:
            if not self._has(f"{API}/users/list"):
                self.unreadable.append("which accounts can change every model, and the default permission: " + SINCE)
                return read
            users = self.rows(f"{API}/users/list", "users")
            if users is None:
                return read
            read["administrators"] = sum(bool(u.get("is_admin")) for u in users)
            for user in users:
                if user.get("is_admin"):
                    continue
                wide = _every_model([p for r in user.get("roles") or [] for p in r.get("permissions") or []])
                if wide:
                    read["every_model"].append({"name": user.get("username"), "permission": wide})
                asked = asked or (None if wide else user.get("username"))
            if not asked:
                self.unreadable.append("the default permission: there is no ordinary account to ask it for")
        else:
            mine = self.get(f"{API3}/users/current/permissions", quiet=(404,)) or {}
            wide = _every_model(mine.get("permissions") or [])
            asked = None if wide else me["name"]
            if wide:
                read["every_model"].append({"name": me["name"], "permission": wide})
        if asked:
            answer = self.get(f"{API3}/users/permissions/get?username={quote(str(asked), safe='')}"
                              f"&resource_type=registered_model&resource_id={NO_SUCH_MODEL}", quiet=(404,))
            read["default_permission"] = (answer or {}).get("permission")
            if answer is None:
                self.unreadable.append("the default permission: " + SINCE)
        return read

    def _version(self, version: dict, aliases: list[str]) -> dict:
        name, number, run = str(version.get("name")), str(version.get("version")), str(version.get("run_id") or "")
        source = str(version.get("source") or "")
        description = self.text(f"/model-versions/get-artifact?name={quote(name, safe='')}&version={quote(number, safe='')}&path=MLmodel")
        loads = how_it_loads(description) if description else None
        if not loads:
            self.not_described.append(f"{name} {number}")
        keys = _keys(version)
        if run:
            data = ((self.get(f"{API}/runs/get?run_id={quote(run, safe='')}") or {}).get("run") or {}).get("data") or {}
            keys += [f"parameter {p.get('key')} of its run" for p in data.get("params") or [] if _secret(p)]
            keys += [f"tag {t.get('key')} of its run" for t in data.get("tags") or [] if _secret(t)]
        return {
            "version": number, "aliases": aliases,
            "stage": version.get("current_stage") if version.get("current_stage") not in (None, "", "None") else None,
            "source": clean_url(source), "traced": bool(run) or urlsplit(source).scheme in TRACED,
            "loads": loads[0] if loads else None, "loads_from": loads[1] if loads else "", "keys_in": keys,
        }

    def _model(self, model: dict) -> dict:
        name = str(model.get("name"))
        aliases: dict[str, list[str]] = {}
        for a in model.get("aliases") or []:
            aliases.setdefault(str(a.get("version")), []).append(str(a.get("alias")))
        versions = {str(v.get("version")): v for v in model.get("latest_versions") or []}
        for number in set(aliases) - set(versions):       # an alias often stays on an older version than the last
            one = self.get(f"{API}/model-versions/get?name={quote(name, safe='')}&version={quote(number, safe='')}")
            if one and isinstance(one.get("model_version"), dict):
                versions[number] = one["model_version"]
        return {"name": name, "keys_in": _keys(model),
                "versions": [self._version(v | {"name": name}, sorted(aliases.get(n, []))) for n, v in sorted(versions.items())]}

    def collect(self, wanted: list[str], user: str, shipped_password: bool, as_nobody: Fetch) -> dict:
        path = f"{API}/registered-models/search?max_results=100"
        status, body, _ = as_nobody(self.api + f"{API}/registered-models/search?max_results=1")
        is_open = status == 200 and isinstance(body, dict)
        self.not_described: list[str] = []
        found = self.rows(path, "registered_models")
        if found is None:
            return {"server": urlsplit(self.api).netloc, "models": None, "unreadable": self.unreadable}
        if wanted:
            seen = {m.get("name") for m in found}
            self.unreadable += [f"model {n}: not in the registry, or not shown to this account" for n in wanted if n not in seen]
            found = [m for m in found if m.get("name") in wanted]
        elif len(found) > MAX_MODELS:
            self.unreadable.append(f"{len(found)} models, only the first {MAX_MODELS} were read")
            found = found[:MAX_MODELS]
        me = self._me(user) if user else None
        asks = bool(me) and not is_open
        accounts = self._accounts(me) if me and asks else None
        info = self.get(f"{API3}/server-info", quiet=(401, 404)) or {}
        if info.get("workspaces_enabled"):
            self.unreadable.append("workspaces are enabled: only the default one was read")
        hooks = self.rows(f"{API}/webhooks", "webhooks") if self._has(f"{API}/webhooks") else None
        keys = self.rows(f"{API3}/gateway/secrets/list", "secrets") if self._has(f"{API3}/gateway/secrets/list") else None
        version = re.match(r"\d+\.\d+\.\d+", self.text("/version") or "")
        models = [self._model(m) for m in found]
        if self.not_described:
            more = len(self.not_described) - 20
            self.unreadable.append("the MLmodel file (how the model is loaded) of " + ", ".join(self.not_described[:20])
                                   + (f" and {more} more" if more > 0 else ""))
        return {
            "format": FORMAT,
            "server": urlsplit(self.api).netloc,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "mlflow", "version": version[0]} if version else {},
            "open": is_open,
            "account": me,
            "shipped_password": bool(asks and me and me["administrator"] and shipped_password),
            "accounts": accounts,
            "webhooks": None if hooks is None else [{"name": h.get("name"), "url": clean_url(str(h.get("url") or "")),
                                                     "active": h.get("status") != "DISABLED"} for h in hooks],
            "provider_keys": None if keys is None else len(keys),
            "models": models,
            "unreadable": self.unreadable,
        }

    def _has(self, path: str) -> bool:
        """False for a part this version of MLflow does not have: nothing was refused there."""
        return self.fetch(self.api + path)[0] != 404


def _every_model(permissions: list[dict]) -> str | None:
    """The right to change every model, those registered later included."""
    return next((str(p.get("permission")) for p in permissions
                 if p.get("resource_type") == "registered_model" and p.get("resource_pattern") == "*"
                 and p.get("permission") in posture_parser.CHANGES), None)


def _secret(pair: dict) -> bool:
    return holds_a_secret(str(pair.get("key") or ""), str(pair.get("value") or ""))


def _keys(item: dict) -> list[str]:
    """Where a model, or one of its versions, holds what looks like a key: never the key."""
    return (["description"] if holds_a_secret("", str(item.get("description") or "")) else []) \
        + [f"tag {t.get('key')}" for t in item.get("tags") or [] if _secret(t)]


def collect(models: list[str] | None = None, api: str = "", user_env: str = USER_ENV, password_env: str = PASSWORD_ENV,
            ca_cert: str | None = None, scope: tuple[str, ...] = (), authorized: bool = False, fetch: Fetch | None = None,
            as_nobody: Fetch | None = None) -> dict:
    """The inventory. ValueError when the registry could not be read: that is not a server with nothing to report.

    An account is what says that you may read a server. Without one, the scope guard asks: an MLflow left open is not
    yours for that (``scope`` and ``authorized``, as in ``aisec recon web``)."""
    user = forge.token_from_env(user_env, "user_env", USER_ENV, "a name")
    password = forge.token_from_env(password_env, "password_env", PASSWORD_ENV, "a password")
    if bool(user) != bool(password):
        raise ValueError(f"set both {user_env} and {password_env}, or none of them if your server asks for no account")
    api = forge.api_url(api, "", "MLflow", sends_token=bool(password))
    if not user:
        try:
            check_target(api, scope, authorized)
        except ScopeError as exc:
            raise ValueError(f"{exc} This applies to a server read without an account: with {user_env} and {password_env}, "
                             "it is not asked.") from exc
    ca_cert = forge.certificate(ca_cert)

    def client(name: str, secret: str | None) -> Fetch:
        return forge.http_fetch(secret, "aisec-mlflow-posture", "X-None", ca_cert, user=name, text=True)

    fetch, as_nobody = fetch or client(user or "", password), as_nobody or client("", None)
    inv = forge.reading(urlsplit(api).netloc, lambda: MlflowPosture(fetch, api).collect(
        list(models or []), user or "", password in SHIPPED_PASSWORDS, as_nobody))
    ordinary = inv.get("account") and not inv["account"]["administrator"]
    if inv["models"] is None or (not inv["models"] and (models or ordinary) and not inv.get("open")):
        raise ValueError(f"no model could be read on {inv['server']}"
                         + (": " + "; ".join(inv["unreadable"][:5]) if inv["unreadable"] else "")
                         + f" (are {user_env} and {password_env} set, and right? An administrator sees every model)")
    return inv


@register("mlflow-posture", keys={"models", "api", "ca_cert", "user_env", "password_env", "scope", "authorized"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``mlflow-posture``: who can change the models of the MLflow server of ``api``, and how each one is loaded (all, or
    those of ``models``); account from MLFLOW_TRACKING_USERNAME and MLFLOW_TRACKING_PASSWORD, or from the variables
    ``user_env`` and ``password_env`` name. A server that asks for no account is read when it is a lab host, or in
    ``scope`` with ``authorized: true``."""
    inv: dict[str, Any] = collect(as_list(spec.get("models")), spec.get("api") or "", spec.get("user_env") or USER_ENV,
                                  spec.get("password_env") or PASSWORD_ENV, spec.get("ca_cert"),
                                  tuple(list(ctx.scope) + as_list(spec.get("scope"))), confirmed(spec.get("authorized")))
    return write_inventory(ctx.out, inv)
