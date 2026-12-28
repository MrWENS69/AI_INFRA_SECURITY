"""What the collectors of GitLab, Gitea, Forgejo, Harbor, Jenkins, Argo CD, LiteLLM, Open WebUI and MLflow share: the address of the server, the token, the requests, and the
rule that only named fields are copied from an answer (their APIs return secrets to a token that only reads)."""
from __future__ import annotations

import base64
import ipaddress
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

import requests

from aisec.core import net

log = logging.getLogger(__name__)

VARIABLE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
MAX_PAGES = 10
TRIES = 5               # for a request the server is too busy to answer
PATIENCE = 240          # seconds waited for one request in all: a server that asks for longer is not waited for
WORTH_SAYING = 5        # seconds from which a wait is said

# (status, JSON or None, the header that says whether there is more, or None)
Fetch = Callable[[str], tuple[int, Any, "str | None"]]


def api_url(url: str, path: str, name: str, sends_token: bool = True) -> str:
    """The address of the API from the address of the server, or of its API. The token is sent there: https only,
    except to this machine, or when there is none (``sends_token``)."""
    parts = urlsplit(url or "")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(f"the address of the {name} server is written without a user, a password or a query string")
    if not parts.hostname:
        raise ValueError(f"not the address of a {name} server: {url!r}")
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"the address of the {name} server starts with https://: {url!r}")
    if parts.scheme == "http" and sends_token and not _this_machine(parts.hostname):
        raise ValueError(f"the address of the {name} server must be https:// (the token is sent to it): {url!r}")
    base = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, base if base.endswith(path) else base + path, "", ""))


def _this_machine(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def token_from_env(name: str, key: str = "token_env", example: str = "GITLAB_TOKEN", what: str = "a token") -> str | None:
    if not VARIABLE.match(str(name)):
        raise ValueError(f"{key} takes the NAME of an environment variable (such as {example}), not {what}")
    return os.environ.get(name) or None


def certificate(path: str | None) -> str | None:
    if path and not Path(path).is_file():
        raise ValueError(f"no certificate file at {path}")
    return path


def http_fetch(token: str | None, agent: str, more: str, ca_cert: str | None = None, timeout: int = 30,
               sleep=time.sleep, user: str | None = None, text: bool = False) -> Fetch:
    """``more``: the header of an answer that says whether the list goes on. ``user``: whose password ``token`` is, for
    a server that asks for both. ``text``: an answer that is not JSON is returned as it is written. A GET request, or
    the POST of ``question`` for a GraphQL API, which has no other way to be asked."""
    session = net.Session()
    session.headers["User-Agent"] = agent
    session.headers["Accept-Language"] = "en"          # Jenkins writes its pages in the language that is asked for
    if ca_cert:
        session.verify = ca_cert
    if token:       # not a header of the server's own (PRIVATE-TOKEN): when another host is redirected to, requests
        session.headers["Authorization"] = (f"Bearer {token}" if user is None else     # takes Authorization away, and only it
                                            "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode())

    refused = False

    def fetch(url: str, question: dict | None = None) -> tuple[int, Any, str | None]:
        nonlocal refused
        # a group of 200 projects is some 3000 requests, which gitlab.com may ask to slow down: wait, then ask again
        waited = 0
        for attempt in range(TRIES):
            r = session.get(url, timeout=timeout) if question is None else session.post(url, json=question, timeout=timeout)
            if r.status_code not in (429, 502, 503, 504) or attempt == TRIES - 1:
                break
            asked = r.headers.get("Retry-After", "")
            wait = int(asked) if asked.isascii() and asked.isdigit() else 2 ** attempt
            busy = f"{urlsplit(url).hostname} answers HTTP {r.status_code} and asks to come back in {wait} s"
            if waited + wait > PATIENCE:        # tried again before that, it would only refuse again
                if not refused:                 # once, not for each of the 3000
                    log.warning("%s: not waited for", busy)
                refused = True
                break
            if wait >= WORTH_SAYING:
                log.warning("%s: waiting", busy)
            sleep(wait)
            waited += wait
        try:
            body = r.json()
        except ValueError:
            body = r.text if text else None
        return r.status_code, body, r.headers.get(more) or None

    return fetch


def pick(item: Any, names: tuple[str, ...]) -> dict:
    return {k: item[k] for k in names if k in item} if isinstance(item, dict) else {}


def clean_url(url: str) -> str:
    """Scheme, host and path only: user info and query strings can carry tokens."""
    parts = urlsplit(url or "")
    host = parts.hostname or ""
    try:
        host += f":{parts.port}" if parts.port else ""
    except ValueError:
        pass
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


class Reader:
    """Reads the parts of a server one by one, and keeps the list of those it refused."""

    page_size = "per_page=100"

    def __init__(self, fetch: Fetch, api: str):
        self.fetch, self.api = fetch, api
        self.unreadable: list[str] = []

    def next_page(self, header: str | None, page: str, read: int) -> str | None:
        """The page that follows, from the header the server says it with; None when the list is complete."""
        return header

    def get(self, path: str, many: bool = False, quiet: tuple[int, ...] = ()) -> Any:
        """The answer, or None when the server refuses it (said in ``unreadable``, but for the status in ``quiet``)."""
        items: list = []
        page: str | None = "1"
        for _ in range(MAX_PAGES if many else 1):
            url = self.api + path
            if many:
                url += f"{'&' if '?' in path else '?'}{self.page_size}&page={page}"
            status, body, header = self.fetch(url)
            if status != 200 or not isinstance(body, list if many else dict):
                if status not in quiet:
                    self.unreadable.append(f"{path}: HTTP {status}" + (" (not what the API answers)" if status == 200 else ""))
                return None
            if not many:
                return body
            items += body
            page = self.next_page(header, page, len(items)) if body else None
            if not page:
                return items
        self.unreadable.append(f"{path}: only the first {len(items)} were read")
        return items

    def rows(self, path: str, names: tuple[str, ...], quiet: tuple[int, ...] = ()) -> list[dict] | None:
        items = self.get(path, many=True, quiet=quiet)
        return None if items is None else [pick(i, names) for i in items]

    def has_any(self, path: str) -> bool | None:
        """Whether a list has one item at least: ``path`` asks for one, not for a thousand."""
        status, body, _ = self.fetch(self.api + path)
        if status == 200 and isinstance(body, list):
            return bool(body)
        self.unreadable.append(f"{path}: HTTP {status}")
        return None


class CountedReader(Reader):
    """The header is the number of items there are in all; a list that comes whole has none."""

    def next_page(self, header: str | None, page: str, read: int) -> str | None:
        return str(int(page) + 1) if header and header.isdigit() and int(header) > read else None


def reading(server: str, read: Callable[[], dict]) -> dict:
    """What ``read`` returns; a server that cannot be reached is a ValueError in one line."""
    try:
        return read()
    except (requests.RequestException, OSError) as exc:
        hint = " (its certificate is not trusted here: give its authority with ca_cert)" if isinstance(exc, requests.exceptions.SSLError) else ""
        raise ValueError(f"{server} could not be read: {type(exc).__name__}{hint}") from exc
