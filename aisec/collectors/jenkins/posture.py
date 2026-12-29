"""Jenkins posture (``aisec recon jenkins``, collector kind ``jenkins-posture``).

Read-only requests (GET) to your server: some without an account, to see what a stranger gets, the others as the account
of ``JENKINS_USERNAME`` and ``JENKINS_TOKEN``. No build is started and no script is run. Each part the server refuses is
listed under ``unreadable``.

The configuration of a job is read, not kept: what is written in it is only said to be there. With an account that has
the rights to read and not those to configure, Jenkins masks the secrets it knows of.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from aisec.collectors.base import Context, as_list, register
from aisec.core import forge
from aisec.core.forge import Fetch
from aisec.core.inventory import secrets_written, write_inventory
from aisec.ingest import jenkins_posture as posture_parser

FORMAT = posture_parser.FORMAT
USER_ENV, TOKEN_ENV = "JENKINS_USERNAME", "JENKINS_TOKEN"
RIGHTS = "Overall/Read, Overall/System Read, Job/Read and Job/Extended Read"
MAX_JOBS = 500
DEPTH = 6               # folders in folders
VERSION = re.compile(r"\A\d+(?:\.\d+)+\Z")
JOB = re.compile(r"\A[^/\\?#\x00-\x1f]+(?:/[^/\\?#\x00-\x1f]+)*\Z")
# the security page, at its address and at the one it had until 2.346; it is asked for in English. The choice is made in a list, and
# was made with buttons until 2.319
PAGES = ("/manage/configureSecurity/", "/configureSecurity/")
CHOSEN = re.compile(r'<option[^>]*\bselected="true"[^>]*>([^<]+)<'
                    r'|<input(?=[^>]*\bname="authorization")(?=[^>]*\bchecked="true")[^>]*>([^<]+)<')
# whether what an agent asks of the server is checked; the newer versions always check it, and have no such box
AGENTS_CHECKED = re.compile(r'<input(?=[^>]*\bname="_\.masterToSlaveAccessControl")([^>]*)>')
SCRIPT_CONSOLE = re.compile(r'<textarea[^>]*\bname="script"')
SIGN_UP_FORM = re.compile(r'<input[^>]*\bname="password1"')
XML_VERSION = re.compile(r"\A\s*<\?xml[^>]*\?>")


def api_url(url: str, account: bool = True) -> str:
    return forge.api_url(url, "", "Jenkins", sends_token=account)


def http_fetch(user: str | None, token: str | None, ca_cert: str | None = None, timeout: int = 30, sleep=time.sleep) -> Fetch:
    # the server says its version in the X-Jenkins header
    return forge.http_fetch(token, "aisec-jenkins-posture", "X-Jenkins", ca_cert, timeout, sleep, user=user, text=True)


def _tree(depth: int = DEPTH) -> str:
    return "jobs[name,_class" + ("," + _tree(depth - 1) if depth else "") + "]"


def _path(name: str) -> str:
    return "".join(f"/job/{quote(part, safe='')}" for part in name.split("/"))


def read_job(text: str) -> dict | None:
    """What the rules need of the configuration of a job, or None when it is not one."""
    text = XML_VERSION.sub("", text)        # Jenkins writes XML 1.1, which expat does not take
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return None
    keys: list[str] = []

    def walk(item, inside: str) -> None:
        named = item.findtext("name") or ""             # a parameter: its name beside its value
        for child in item:
            value = (child.text or "").strip()
            name = named if named and child.tag in ("defaultValue", "value") else child.tag
            if value and secrets_written(name, value):
                where = f"parameter {name}" if name != child.tag else f"{inside}{child.tag}"
                if where not in keys:
                    keys.append(where)
            walk(child, f"{child.tag.rsplit('.', 1)[-1]} > ")

    walk(root, "")
    return {
        "trusts_every_fork": any(e.tag == "trust" and str(e.get("class")).endswith("$TrustEveryone") for e in root.iter()),
        "start_token": bool((root.findtext("authToken") or "").strip()),
        "keys_in": keys,
    }


class JenkinsPosture(forge.Reader):
    def __init__(self, fetch: Fetch, stranger: Fetch, api: str):
        super().__init__(fetch, api)
        self.stranger = stranger

    def _without_account(self) -> dict:
        """What the server answers to somebody who has no account."""
        status, body, header = self.stranger(self.api + f"/api/json?tree={_tree()}")
        open_, jobs = status == 200 and isinstance(body, dict) and bool(header), []
        if open_:
            jobs = [name for name, _ in self._names(body)]
        status, page, header = self.stranger(self.api + "/script")
        console = status == 200 and bool(header) and bool(SCRIPT_CONSOLE.search(str(page)))
        status, page, _ = self.stranger(self.api + "/signup")
        return {"reads": open_, "jobs": jobs, "script_console": console,
                "sign_up": status == 200 and bool(SIGN_UP_FORM.search(str(page)))}

    def _names(self, item: dict, above: str = "", depth: int = 0) -> list[tuple[str, dict]]:
        """The jobs and folders, each with its full name. The branches of a multibranch job have its configuration."""
        found = []
        for job in item.get("jobs") or []:
            if not isinstance(job, dict) or not JOB.match(str(job.get("name"))):
                continue
            name = f"{above}{job['name']}"
            found.append((name, job))
            if not str(job.get("_class")).endswith("MultiBranchProject"):
                if depth < DEPTH:
                    found += self._names(job, f"{name}/", depth + 1)
                elif "jobs" in job or str(job.get("_class")).endswith("Folder"):
                    self.unreadable.append(f"{name}: what is in this folder (more than {DEPTH} levels)")
        return found

    def _security(self) -> dict:
        """Who may do what, as the security page names it, and whether what the agents ask of the server is checked."""
        for path in PAGES:
            status, page, _ = self.fetch(self.api + path)
            if status != 404:
                break
        page = str(page) if status == 200 else ""
        chosen = [(a or b).strip() for a, b in CHOSEN.findall(page)]
        known = next((posture_parser.STRATEGIES[c] for c in chosen if c in posture_parser.STRATEGIES), None)
        if known is None:
            self.unreadable.append(f"{path}: HTTP {status}" + (" (no strategy known here)" if status == 200 else ""))
        box = AGENTS_CHECKED.search(page)
        return {"strategy": known, "agents_checked": "checked=" in box[1] if box else None}

    def _plugins(self) -> list[dict] | None:
        body = self.get("/pluginManager/api/json?tree=plugins[shortName,version,active]")
        return None if body is None else [{"name": str(p.get("shortName")), "version": str(p.get("version")), "active": bool(p.get("active"))}
                                          for p in body.get("plugins") or []]

    def _job(self, name: str) -> dict:
        status, text, _ = self.fetch(f"{self.api}{_path(name)}/config.xml")
        read = read_job(text) if status == 200 and isinstance(text, str) else None
        if read is None:
            self.unreadable.append(f"job {name}: HTTP {status}" + (" (not a configuration)" if status == 200 else ""))
        return {"name": name, **(read or {})}

    def collect(self, jobs: list[str], account: str | None) -> dict:
        for name in jobs:
            if not JOB.match(name):
                raise ValueError(f"not the name of a job ({name!r}): written as folder/job")
        server = urlsplit(self.api).netloc
        stranger = self._without_account()
        status, root, header = self.fetch(self.api + f"/api/json?tree=useSecurity,useCrumbs,{_tree()}")
        if status in (401, 403):
            raise ValueError(f"{server} did not accept the account of {account}: nothing was checked" if account else
                             f"{server} shows nothing without an account: set {USER_ENV} and {TOKEN_ENV}")
        if status != 200 or not isinstance(root, dict) or not header:
            raise ValueError(f"{server} did not answer as a Jenkins server does (HTTP {status}): nothing was checked")
        found = [name for name, _ in self._names(root)]
        if jobs:
            self.unreadable += [f"job {n}: not shown to this account" for n in jobs if n not in found]
            found = [n for n in found if n in jobs]
        elif len(found) > MAX_JOBS:
            self.unreadable.append(f"{len(found)} jobs and folders, only the first {MAX_JOBS} were read")
            found = found[:MAX_JOBS]
        nodes = self.get("/computer/api/json?tree=computer[_class,numExecutors]")
        computers = [] if nodes is None else [c for c in nodes.get("computer") or [] if isinstance(c, dict)]
        own = [c for c in computers if str(c.get("_class")).endswith("$MasterComputer")]
        return {
            "format": FORMAT,
            "server": server,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "instance": {"software": "jenkins", "version": header} if VERSION.match(header) else {},
            "account": bool(account),
            "stranger": stranger,
            "security": root.get("useSecurity"),
            "crumbs": root.get("useCrumbs"),
            **self._security(),
            "controller_executors": None if nodes is None else sum(int(c.get("numExecutors") or 0) for c in own),
            "agents": None if nodes is None else len(computers) - len(own),
            "plugins": self._plugins(),
            "jobs": [self._job(name) for name in found],
            "unreadable": self.unreadable,
        }


def collect(jobs: list[str] | None = None, api: str = "", user_env: str = USER_ENV, token_env: str = TOKEN_ENV,
            ca_cert: str | None = None, fetch: Fetch | None = None, stranger: Fetch | None = None) -> dict:
    """The inventory. ValueError when nothing could be read: that is not a server with nothing to report."""
    user = forge.token_from_env(user_env, "user_env", USER_ENV, "a name")
    token = forge.token_from_env(token_env, "token_env", TOKEN_ENV)
    if bool(user) != bool(token):
        raise ValueError(f"set both {user_env} and {token_env}, or neither to read what the server shows without an account")
    api = api_url(api, bool(token))
    ca_cert = forge.certificate(ca_cert)
    stranger = stranger or http_fetch(None, None, ca_cert)
    fetch = fetch or (http_fetch(user, token, ca_cert) if token else stranger)
    return forge.reading(urlsplit(api).netloc, lambda: JenkinsPosture(fetch, stranger, api).collect(
        list(jobs or []), f"{user_env} and {token_env}" if token else None))


@register("jenkins-posture", keys={"jobs", "api", "ca_cert", "user_env", "token_env"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``jenkins-posture``: settings of the Jenkins server of ``api`` and of its jobs (all, or those of ``jobs``); account
    from JENKINS_USERNAME and JENKINS_TOKEN, or from the variables ``user_env`` and ``token_env`` name."""
    inv: dict[str, Any] = collect(as_list(spec.get("jobs")), spec.get("api") or "", spec.get("user_env") or USER_ENV,
                                  spec.get("token_env") or TOKEN_ENV, spec.get("ca_cert"))
    return write_inventory(ctx.out, inv)
