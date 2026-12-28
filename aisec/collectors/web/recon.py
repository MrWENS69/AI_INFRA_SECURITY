"""External web checks (``aisec recon web``, collector kind ``recon-web``): what the internet sees of a site.

- TLS: certificate validity (expiry, hostname, trusted chain), old protocol versions offered (TLS 1.0 / 1.1, when the
  local OpenSSL can still negotiate them; otherwise reported as unknown).
- HTTP: redirect from http:// to https://, security headers, cookie flags, version banners.
- Files left in the web root: a fixed list of paths, GET only, each confirmed by a content signature and compared
  with the answer to a random path (a catch-all page that answers 200 everywhere is not a finding). Only the fact
  that a file is exposed is kept, never its content.
- PHP / CMS sites: WordPress, Drupal and Joomla with their version, the WordPress plugins and themes the home page
  loads (with versions), WordPress xmlrpc.php and user listing through the REST API (a count, never the names), and
  framework debug tools left in production (Symfony profiler, Laravel Ignition).

Active requests: targets go through the scope guard (``aisec/core/scope.py``): lab hosts by default, anything else listed
in the scope and confirmed with ``--authorized``.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import socket
import ssl
import subprocess
import time
import warnings
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

from aisec.collectors.base import SCOPE_KEYS, Context, as_list, register
from aisec.core import net
from aisec.core.models import findings_document
from aisec.core.scope import check_target, confirmed
from aisec.ingest import web as web_parser

FORMAT = "aisec-web-inventory"
MAX_BYTES = 65536
# path -> (what, content signature, severity label)
PATHS = {
    ".git/HEAD": ("Git repository (source code and history)", r"^ref: refs/|^[0-9a-f]{40}\s*$", "high"),
    ".git/config": ("Git repository configuration", r"\[core\]", "high"),
    ".env": ("environment file (usually credentials)", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical"),
    ".env.local": ("environment file (usually credentials)", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical"),
    "phpinfo.php": ("phpinfo() page (configuration, paths, environment)", r"phpinfo\(\)|PHP Version", "medium"),
    "info.php": ("phpinfo() page (configuration, paths, environment)", r"phpinfo\(\)|PHP Version", "medium"),
    "server-status": ("Apache server-status (live requests, client IPs)", r"Apache Server Status|Server Version:", "medium"),
    ".svn/entries": ("Subversion metadata", r"^(\d+\s*$|dir\s*$)", "high"),
    ".htpasswd": ("password hashes", r"(?m)^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", "critical"),
    "backup.sql": ("database dump", r"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", "critical"),
    "dump.sql": ("database dump", r"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", "critical"),
    "composer.lock": ("dependency lock file (exact versions for attackers)", r'"packages"\s*:', "low"),
    "composer.json": ("Composer manifest (dependencies and versions)", r'"require(-dev)?"\s*:\s*\{', "low"),
    "CHANGELOG.txt": ("Drupal changelog (exact core version)", r"(?m)^Drupal \d+\.\d+", "low"),
    ".DS_Store": ("macOS folder index (file names)", r"Bud1", "low"),
}
# CMS fingerprints: the generator meta tag / header first, then files the CMS ships (GET only)
GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I)
CMS_NAMES = (("WordPress", re.compile(r"WordPress\s*([\d.]+)?", re.I)), ("Drupal", re.compile(r"Drupal\s*([\d.]+)?", re.I)),
             ("Joomla", re.compile(r"Joomla!?\s*([\d.]+)?", re.I)))
WP_ASSET = re.compile(r"/wp-content/(plugins|themes)/([a-z0-9_-]{2,80})/[^\"'\s>]*?(?:\?ver=([\d.]+))?[\"'\s>]", re.I)
STABLE_TAG = re.compile(r"(?mi)^\s*Stable tag:\s*([\d.]+)")
MAX_PLUGINS = 15
LISTING_DIRS = ["", "uploads/", "backup/", "backups/", "files/", "storage/"]
LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /", re.I)


class NotReached(RuntimeError):
    """The site did not answer: nothing was looked at. Not an empty inventory, which would read as a site with
    nothing to report, and would let its earlier findings be marked as resolved when the cycle holds other
    findings of the same tool (#356)."""


# What an AI agent that fetches a page for its user says it is, as each vendor's documentation gives it (read in
# December 2026). OpenAI and Perplexity publish a full string; Anthropic's page gives a token and no full string, so
# the token is sent alone. A site that serves these agents something else (MITRE ATLAS AML.T0134: "identify AI
# browsers or agents via user-agent strings and condition the server response") decides on them.
AI_AGENTS = {
    "ChatGPT-User": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    "Perplexity-User": "Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
    "Claude-User": "Claude-User",
}
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
# what, in a page, is aimed at a model or at an agent that acts: the kinds of the document scan that say so
AIMED_AT_MODELS = {"hidden-injection", "visible-injection", "agent-bait", "invisible-unicode"}


def _fetch(session, url: str, verify: bool = False, timeout: int = 10,
           max_bytes: int = MAX_BYTES, errors: list[str] | None = None,
           user_agent: str = "aisec-recon-web") -> requests.Response | None:
    """``errors``: when given, what the connection said is added to it when the request gets no answer."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # certificate problems are reported by the TLS checks, not here
            resp = session.get(url, allow_redirects=False, verify=verify, timeout=timeout, stream=True,
                               headers={"User-Agent": user_agent})
            resp._content = resp.raw.read(max_bytes, decode_content=True) or b""
            return resp
    except (requests.RequestException, OSError) as exc:
        if errors is not None:
            errors.append(" ".join(f"{type(exc).__name__}: {exc}".split())[:300])
        return None


def unreachable(url: str, timeout: int = 10, session=None) -> str:
    """An empty string when the server answers a request for the URL, whatever the HTTP status (an error page is
    an answer of the server), else what the connection said."""
    errors: list[str] = []
    answer = _fetch(session or net.Session(), url, timeout=timeout, errors=errors)
    return "" if answer is not None else (errors[0] if errors else "no answer")


# API keys that must never ship to a browser. Google "AIza" keys are often public by design (restricted by referrer):
# reported lower, with that note. Only the type, the file and a short hash are kept, never the key.
CLIENT_KEYS = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"), "high"),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}"), "high"),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"), "high"),
    ("Slack token", re.compile(r"\bxox[abpre]-[A-Za-z0-9-]{10,}"), "high"),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"), "high"),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "medium"),
]
MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
SCRIPT_SRC = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"'#]+)", re.I)


def client_keys(text: str, where) -> list[dict]:
    """The keys a text holds. ``where``: the name of the file, or a function that names the place of a position.
    AWS's own example (AKIAIOSFODNN7EXAMPLE), that a page of documentation shows, is not a key."""
    found, seen = [], set()
    for kind, pattern, severity in CLIENT_KEYS:
        for m in pattern.finditer(text):
            digest = hashlib.sha256(m.group(0).encode()).hexdigest()[:12]
            if digest not in seen and not m.group(0).endswith("EXAMPLE"):
                seen.add(digest)
                found.append({"type": kind, "file": where if isinstance(where, str) else where(m.start()),
                              "sha256": digest, "severity": severity})
    return found


def page_keys(page: str) -> list[dict]:
    """The keys a page holds, wherever they are in it: in a script, in an attribute, in a script whose end the page
    does not write as expected. All of the page is sent to the browser, so no part of it is a place for a key."""
    lower = page.lower()

    def place(position: int) -> str:
        start = lower.rfind("<script", 0, position)
        inside = start > lower.rfind("</script", 0, position) and lower.find(">", start, position) > 0
        return "/ (inline script)" if inside else "/ (page)"

    return client_keys(page, place)


def _cookies(resp: requests.Response) -> list[dict]:
    raw = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else \
        [resp.headers["Set-Cookie"]] if "Set-Cookie" in resp.headers else []
    out = []
    for header in raw:
        name = header.split("=", 1)[0].strip()
        flags = {p.strip().split("=", 1)[0].lower() for p in header.split(";")[1:]}
        same = re.search(r"samesite=(\w+)", header, re.I)
        out.append({"name": name, "secure": "secure" in flags, "httponly": "httponly" in flags,
                    "samesite": same.group(1).lower() if same else ""})
    return out


def tls_facts(host: str, port: int, server_name: str, timeout: int = 10) -> dict:
    facts: dict = {"reachable": False, "verified": False, "error": "", "not_after": None, "protocols": {}}
    try:
        pem = ssl.get_server_certificate((host, port), timeout=timeout)
        facts["reachable"] = True
    except (OSError, ssl.SSLError) as exc:
        facts["error"] = str(exc)[:200]
        return facts
    out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-subject", "-issuer"], input=pem,
                         capture_output=True, encoding="utf-8", errors="replace", timeout=30).stdout
    m = re.search(r"notAfter=(.+)", out)
    if m:
        try:
            import calendar
            facts["not_after"] = calendar.timegm(time.strptime(" ".join(m.group(1).replace("GMT", "").split()),
                                                               "%b %d %H:%M:%S %Y"))
        except ValueError:
            pass
    subject = re.search(r"subject=(.*)", out)
    issuer = re.search(r"issuer=(.*)", out)
    facts["self_signed"] = bool(subject and issuer and subject.group(1).strip() == issuer.group(1).strip())
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name) as tls:
                facts["verified"], facts["negotiated"] = True, tls.version()
    except ssl.SSLCertVerificationError as exc:
        facts["error"] = exc.verify_message or str(exc)[:200]
    except (OSError, ssl.SSLError) as exc:
        facts["error"] = str(exc)[:200]
    for name, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = version
        except (ValueError, ssl.SSLError):
            facts["protocols"][name] = None  # this OpenSSL cannot test it
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=server_name):
                    facts["protocols"][name] = True
        except ssl.SSLError as exc:
            # "no protocols available" / "unsupported protocol" from our side means it cannot be tested
            local = "no protocols available" in str(exc) or "NO_PROTOCOLS_AVAILABLE" in str(exc)
            facts["protocols"][name] = None if local else False
        except OSError:
            facts["protocols"][name] = False
    return facts


class WebRecon:
    def __init__(self, url: str, session: requests.Session | None = None, timeout: int = 10,
                 http_url: str | None = None, scope: tuple[str, ...] = (), authorized: bool = False,
                 ai_cloaking: bool = False):
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("url must look like https://host[:port]/")
        self.url, self.host, self.timeout = url.rstrip("/") + "/", u.hostname, timeout
        self.https = u.scheme == "https"
        self.port = u.port or (443 if self.https else 80)
        self.session = session or net.Session()
        # where plain HTTP is served (to check the redirect): http://host/ by default for a site on port 443
        self.http_url = http_url or (f"http://{u.hostname}/" if self.https and self.port == 443 else None)
        self.scope, self.authorized = tuple(scope), authorized   # for the MCP probe (it checks the scope again)
        self.ai_cloaking = ai_cloaking      # asked for: it sends requests under the names of other products

    def _cloaking(self, base: str) -> dict:
        """The home page as a browser gets it and as AI agents get it: what is aimed at a model in an agent's
        version and not in the browser's. A page that only differs is not reported: sites serve agents a lighter
        page, or refuse them. A cookie-less session each time, so that the first answer does not shape the next."""
        from aisec.ai import scan_docs

        def read(agent: str):
            resp = _fetch(net.Session(), base, timeout=self.timeout, user_agent=agent)
            if resp is None:
                return None, None
            text = resp.content.decode("utf-8", "replace")
            aimed = {(i["kind"], i["how"], i["text"], i["why"]) for i in scan_docs.scan_text(text)["issues"]
                     if i["kind"] in AIMED_AT_MODELS and (i["kind"] != "invisible-unicode" or i["why"])}
            return resp.status_code, aimed

        status, seen = read(BROWSER)
        out: dict = {"browser_status": status, "agents": []}
        if status is None:
            return out
        for name, agent in AI_AGENTS.items():
            agent_status, served = read(agent)
            entry: dict = {"agent": name, "status": agent_status}
            if served is not None:
                only = sorted(served - seen)
                entry["passages"] = [{"kind": k, "how": how, "text": text, "why": why} for k, how, text, why in only]
            out["agents"].append(entry)
        return out

    def _json(self, url: str):
        resp = _fetch(self.session, url, timeout=self.timeout)
        if resp is None or resp.status_code != 200:
            return None
        try:
            return json.loads(resp.content.decode("utf-8", "replace"))
        except ValueError:
            return None

    def _ai_endpoints(self, base: str) -> list[dict]:
        """AI endpoints answered without authentication (read-only discovery: model lists, MCP tools/list, agent
        cards). Names are kept (models, tools, skills), never prompts or outputs."""
        found: list[dict] = []
        tags = self._json(base + "api/tags")
        if isinstance(tags, dict) and isinstance(tags.get("models"), list):
            names = [str(m.get("name", "")) for m in tags["models"] if isinstance(m, dict)][:20]
            ver = self._json(base + "api/version")
            version = str(ver.get("version") or "") if isinstance(ver, dict) else ""
            found.append({"kind": "ollama", "path": "/api/tags", "models": names, "version": version})
        models = self._json(base + "v1/models")
        if isinstance(models, dict) and models.get("object") == "list" and isinstance(models.get("data"), list):
            # confirm it is really an inference server: /v1/chat/completions must exist (a GET gives 405, not 404);
            # no prompt is ever sent
            chat = _fetch(self.session, base + "v1/chat/completions", timeout=self.timeout)
            if chat is not None and chat.status_code != 404:
                ids = [str(m.get("id", "")) for m in models["data"] if isinstance(m, dict)][:20]
                found.append({"kind": "openai-compatible", "path": "/v1/models", "models": ids})
        for path in (".well-known/agent.json", ".well-known/agent-card.json"):
            card = self._json(base + path)
            if isinstance(card, dict) and card.get("name") and isinstance(card.get("skills"), list):
                auth = bool(card.get("securitySchemes") or card.get("security") or card.get("authentication"))
                found.append({"kind": "a2a-agent-card", "path": "/" + path, "name": str(card["name"])[:100],
                              "skills": [str(k.get("name") or k.get("id") or "") for k in card["skills"]
                                         if isinstance(k, dict)][:20], "authentication": auth})
                break
        from aisec.ai.mcp_scan import fetch_tools

        for path in ("mcp", "mcp/"):
            try:
                result = fetch_tools(base + path, scope=self.scope, authorized=self.authorized, timeout=self.timeout,
                                     session=self.session)
            except Exception:  # noqa: BLE001 - not an MCP endpoint, or it asks for authentication: nothing to report
                continue
            found.append({"kind": "mcp", "path": "/" + path, "server": result["server_info"],
                          "tools": [str(t.get("name", "")) for t in result["tools"]][:50]})
            break
        from aisec.collectors.web import ai_services

        def get(path: str) -> tuple[int, str, str]:
            resp = _fetch(self.session, base.rstrip("/") + path, timeout=self.timeout)
            if resp is None:
                return 0, "", ""
            return resp.status_code, resp.headers.get("Content-Type", ""), resp.content.decode("utf-8", "replace")

        found += ai_services.fingerprint(get)
        return found

    def _client_keys(self, base: str, home) -> list[dict]:
        """Keys in the home page and in its same-origin scripts (GET only, size-capped)."""
        if home is None or home.status_code != 200:
            return []
        page = home.content.decode("utf-8", "replace")
        found = page_keys(page)
        origin = urlparse(base)
        scripts = []
        for src in SCRIPT_SRC.findall(page):
            url = urljoin(base, src.strip())
            u = urlparse(url)
            if (u.scheme, u.hostname, u.port) == (origin.scheme, origin.hostname, origin.port) and url not in scripts:
                scripts.append(url)                      # same origin only: third-party CDNs are not the site's
        for url in scripts[:MAX_SCRIPTS]:
            resp = _fetch(self.session, url, timeout=self.timeout, max_bytes=MAX_SCRIPT_BYTES)
            if resp is not None and resp.status_code == 200:
                found += client_keys(resp.content.decode("utf-8", "replace"), urlparse(url).path or "/")
        unique = {k["sha256"]: k for k in found}
        return list(unique.values())

    def _text(self, url: str) -> str | None:
        resp = _fetch(self.session, url, timeout=self.timeout)
        return resp.content.decode("utf-8", "replace") if resp is not None and resp.status_code == 200 else None

    def _cms(self, base: str, home) -> dict | None:
        """CMS name and version (generator meta / header, readme.html, Drupal CHANGELOG.txt, Joomla manifest), and
        the WordPress plugins and themes the home page loads, with their versions (?ver=, readme.txt Stable tag)."""
        page = home.content.decode("utf-8", "replace") if home is not None and home.status_code == 200 else ""
        hints = [m.group(1) for m in GENERATOR.finditer(page)] + [home.headers.get("X-Generator", "")] if home else []
        cms = None
        for name, rx in CMS_NAMES:
            m = next((rx.search(h) for h in hints if h and rx.search(h)), None)
            if m:
                cms = {"name": name, "version": m.group(1) or "", "source": "generator"}
                break
        if cms is None and ("/wp-content/" in page or "/wp-includes/" in page):
            cms = {"name": "WordPress", "version": "", "source": "paths"}
        if cms is None:
            return None
        if cms["name"] == "WordPress":
            if not cms["version"]:
                readme = self._text(base + "readme.html") or ""
                m = re.search(r"Version\s+([\d.]+)", readme)
                cms.update({"version": m.group(1), "source": "readme.html"} if m else {})
            assets: dict[tuple[str, str], str] = {}
            for kind, slug, ver in WP_ASSET.findall(page):
                key = (kind.lower()[:-1], slug.lower())
                assets[key] = assets.get(key) or ver or ""
            items = []
            for (kind, slug), ver in sorted(assets.items())[:MAX_PLUGINS]:
                if kind == "plugin" and not ver:
                    m = STABLE_TAG.search(self._text(f"{base}wp-content/plugins/{slug}/readme.txt") or "")
                    ver = m.group(1) if m else ""
                items.append({"kind": kind, "slug": slug, "version": ver})
            cms["components"] = items
            xmlrpc = self._text(base + "xmlrpc.php") or ""
            cms["xmlrpc"] = "XML-RPC server accepts POST requests only" in xmlrpc
            users = self._json(base + "wp-json/wp/v2/users")
            cms["users_listed"] = len(users) if isinstance(users, list) and users and isinstance(users[0], dict) \
                and "slug" in users[0] else 0  # how many, never the names
        elif cms["name"] == "Joomla" and not cms["version"]:
            manifest = self._text(base + "administrator/manifests/files/joomla.xml") or ""
            m = re.search(r"<version>([\d.]+)</version>", manifest)
            cms.update({"version": m.group(1), "source": "joomla.xml"} if m else {})
        return cms

    def _debug(self, base: str) -> list[dict]:
        """Framework debug tools left reachable in production (GET only)."""
        found = []
        profiler = self._text(base + "_profiler/") or ""
        if re.search(r"<title>[^<]*Symfony Profiler", profiler, re.I):
            found.append({"tool": "Symfony profiler", "path": "/_profiler/"})
        health = self._json(base + "_ignition/health-check")
        if isinstance(health, dict) and "can_execute_commands" in health:
            found.append({"tool": "Laravel Ignition", "path": "/_ignition/health-check",
                          "can_execute_commands": bool(health["can_execute_commands"])})
        return found

    def collect(self) -> dict:
        base = self.url
        inv: dict = {"format": FORMAT, "url": base, "host": self.host, "collected_at": int(time.time())}
        if self.https:
            inv["tls"] = tls_facts(self.host, self.port, self.host, self.timeout)
            plain = _fetch(self.session, self.http_url, timeout=self.timeout) if self.http_url else None
            inv["http_redirect"] = None if plain is None else {
                "status": plain.status_code, "location": plain.headers.get("Location", "")}
        errors: list[str] = []
        home = _fetch(self.session, base, timeout=self.timeout, errors=errors)
        if home is None:
            raise NotReached(f"{base} did not answer: {errors[0] if errors else 'no answer'}")
        inv["home"] = None if home is None else {
            "status": home.status_code,
            "headers": {k.lower(): v for k, v in home.headers.items()
                        if k.lower() in ("strict-transport-security", "content-security-policy", "x-frame-options",
                                         "x-content-type-options", "referrer-policy", "server", "x-powered-by")},
            "cookies": _cookies(home)}
        random_path = f"aisec-{secrets.token_hex(6)}"
        baseline = _fetch(self.session, base + random_path, timeout=self.timeout)
        baseline_hash = hashlib.sha256(baseline.content).hexdigest() if baseline is not None and \
            baseline.status_code == 200 else None
        exposed = []
        for path, (what, signature, severity) in PATHS.items():
            resp = _fetch(self.session, base + path, timeout=self.timeout)
            if resp is None or resp.status_code != 200 or not resp.content:
                continue
            if baseline_hash and hashlib.sha256(resp.content).hexdigest() == baseline_hash:
                continue
            if re.search(signature, resp.content.decode("utf-8", "replace")):
                exposed.append({"path": path, "what": what, "severity": severity})  # the content is not kept
        inv["exposed"] = exposed
        inv["client_keys"] = self._client_keys(base, home)
        inv["ai_endpoints"] = self._ai_endpoints(base)
        inv["cms"] = self._cms(base, home)
        inv["debug_tools"] = self._debug(base)
        if self.ai_cloaking:
            inv["ai_cloaking"] = self._cloaking(base)
        inv["listings"] = [d or "/" for d in LISTING_DIRS
                           if (r := _fetch(self.session, base + d, timeout=self.timeout)) is not None
                           and r.status_code == 200 and LISTING.search(r.content.decode("utf-8", "replace"))]
        return inv


def add_advisories(inv: dict, cache_dir: str | Path | None = None, kev: set[str] | None = None) -> dict:
    """Known vulnerabilities of the detected CMS and AI service versions (``aisec.collectors.web.advisories``), stored
    in the inventory as finding dicts so that reading it stays offline. The advisories exploited in the wild are
    flagged from the CISA KEV catalog of the intel cache (``cache_dir`` is ``<intel dir>/cms``; nothing is downloaded,
    and without a catalog nothing is flagged)."""
    from aisec.collectors.web import advisories
    from aisec.core.intel import ThreatIntel

    if kev is None:
        kev = ThreatIntel.load(Path(cache_dir).parent).kev if cache_dir else set()
    if inv.get("cms"):
        found = advisories.lookup(inv["cms"], inv.get("url", ""), cache_dir=cache_dir, kev=kev)
        inv["cms"]["advisories"] = [f.to_dict() for f in found]
    services = advisories.ai_services(inv.get("ai_endpoints") or [], inv.get("url", ""), cache_dir=cache_dir, kev=kev)
    if services:
        inv["ai_service_advisories"] = [f.to_dict() for f in services]
    return inv


@register("recon-web", keys=SCOPE_KEYS | {"http_url", "advisories", "ai_cloaking"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-web``: external checks of sites; hosts that are not lab hosts must be in ``scope`` with
    ``authorized: true``; ``advisories: true`` looks up the detected CMS versions (WPVulnerability, OSV);
    ``ai_cloaking: true`` asks for the home page as AI agents too, and compares."""
    findings = []
    for url in as_list(spec.get("urls") or spec.get("url")):
        allowed = list(ctx.scope) + as_list(spec.get("scope"))
        check_target(url, allowed, confirmed(spec.get("authorized")))
        inv = WebRecon(url, http_url=spec.get("http_url"), scope=tuple(allowed),
                       authorized=confirmed(spec.get("authorized")),
                       ai_cloaking=spec.get("ai_cloaking") is True).collect()
        if spec.get("advisories"):
            add_advisories(inv, Path(ctx.intel_dir) / "cms")
        findings += web_parser.parse(inv)
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out
