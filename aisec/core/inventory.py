"""Writing inventories: no secret value ever reaches the file.

Collectors are built to keep names, counts and flags, never values (a Secrets Manager secret is its name, a console
password is a yes / no). ``write_inventory`` checks it on every write instead of trusting it: any string that looks
like a credential (cloud and SaaS keys, tokens, JWTs, private keys) is replaced by ``[redacted]`` and its location is
listed under ``redacted`` (the value itself is never logged). Every inventory write goes through it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SECRET_VALUE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"
    r"|xox[abpre]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{34}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY")
REDACTED = "[redacted]"
# whole name segments only (DB_PASSWORD, API_TOKEN, STRIPE_SECRET_KEY), so TOKENIZER_MODEL or PASSAGE_ID do not match
SECRET_NAME = re.compile(r"(^|_)(PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?|"
                         r"AUTH|DSN|CONNECTION_?STRING|CONN_?STR)(_|$)", re.I)
_ALSO_SECRET = re.compile(r"(^|_)(SSH_KEY|DEPLOY_KEY|SIGNING_KEY|KUBE_?CONFIG|PAT)(_|$)", re.I)
URL_PASSWORD = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
_RANDOM = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
_NOT_THE_SECRET = re.compile(r"(_ID|_URL|_URI|_HOST|_NAME|_PATH|_ENDPOINT|_REGION|_EXPIR(Y|ES|ATION))$|(^|_)PUBLIC_", re.I)


def names_a_secret(variable: str) -> bool:
    """Whether the name of a CI variable says that it holds a secret: DEPLOY_SSH_KEY, not TOKEN_URL."""
    return bool((SECRET_NAME.search(variable) or _ALSO_SECRET.search(variable)) and not _NOT_THE_SECRET.search(variable))


def holds_a_secret(name: str, value: str) -> bool:
    """Whether a value kept under a name (a tag, a parameter) is a secret: it has the shape of a known key, it is an
    address with a password, or its name says so and it looks drawn at random (not ``pad_token: [PAD]``)."""
    if SECRET_VALUE.search(value) or URL_PASSWORD.search(value):
        return True
    return bool(names_a_secret(name) and _RANDOM.fullmatch(value) and any(c.isdigit() for c in value)
                and any(c.isupper() for c in value) and any(c.islower() for c in value))


# name: value, name = "value", on one line of a script or of a YAML text; a name starts where the text before it ends (a long line is
# read once, not once from each of its letters)
_ASSIGNED = re.compile(r"""(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]*)["']?[ \t]*[=:][ \t]*["']?([^\s"';,]+)""")


def secrets_written(name: str, text: str) -> list[str]:
    """The names of the secrets written in a text kept under ``name``: this name when the text is one, and the names given
    to those written inside it. ``redis.adminPassword`` is read as redis_admin_Password."""
    def held(key: str, value: str) -> bool:
        return holds_a_secret(re.sub(r"[^A-Za-z0-9]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)), value)

    inside = list(dict.fromkeys(key for key, value in _ASSIGNED.findall(text) if held(key, value)))
    return inside or ([name] if held(name, text.strip()) else [])


def scrub(obj: Any, path: str = "") -> tuple[Any, list[str]]:
    """A copy of ``obj`` with secret-looking substrings redacted, and the JSON paths where it happened."""
    found: list[str] = []

    def walk(value: Any, where: str) -> Any:
        if isinstance(value, str):
            if SECRET_VALUE.search(value):
                found.append(where or "$")
                return SECRET_VALUE.sub(REDACTED, value)
            return value
        if isinstance(value, dict):
            return {k: walk(v, f"{where}.{k}" if where else str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, f"{where}[{i}]") for i, v in enumerate(value)]
        return value

    return walk(obj, path), found


def write_inventory(path: str | Path, inv: dict, indent: int | None = 1) -> Path:
    """Write an inventory as JSON after redacting any secret-looking value (see module docstring)."""
    clean, found = scrub(inv)
    if found:
        clean["redacted"] = sorted(set(clean.get("redacted", []) if isinstance(clean.get("redacted"), list) else [])
                                   | set(found))
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(clean, indent=indent, default=str), encoding="utf-8")
    return target
