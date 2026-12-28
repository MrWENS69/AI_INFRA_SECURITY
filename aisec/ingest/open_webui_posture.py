"""``aisec recon open-webui`` inventory -> findings: what a stranger can do without signing in, accounts that get too
much, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on
any path, connections that are not checked, and the settings that are only in the environment of the server.

Every reading is a GET. Open WebUI puts most of its settings behind an administrator's key; a few of the most dangerous
ones are only in the environment of the process, so ``--env`` reads a copy of it. No key and no e-mail address is kept.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aisec.core.host_access import inside
from aisec.core.models import Finding, Severity
from aisec.core.package_indexes import listed

FORMAT = "aisec-open-webui-posture"
SOURCE = "open-webui-posture"
DOCS = "https://docs.openwebui.com"
GUIDE = DOCS + "/getting-started/advanced-topics/hardening"
# names kept for internal use, or without a dot (a container, a service of the same namespace): not a crossed network
INSIDE = (".local", ".internal", ".localhost", ".svc", ".lan", ".home.arpa", ".intranet", ".corp")
# the environment variables ``--env`` reads; only these are kept from the copy of the environment
ENV_FLAGS = ("ENABLE_OPENAI_API_PASSTHROUGH", "ENABLE_LOCAL_WEB_FETCH", "ENABLE_RAG_LOCAL_WEB_FETCH",
             "BYPASS_MODEL_ACCESS_CONTROL", "AUDIT_LOG_LEVEL", "WEBUI_SESSION_COOKIE_SECURE", "WEBUI_URL",
             "WEBUI_AUTH_TRUSTED_EMAIL_HEADER", "FORWARDED_ALLOW_IPS", "ENABLE_PLUGINS", "AIOHTTP_CLIENT_SESSION_SSL",
             "AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL", "REQUESTS_VERIFY", "ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS",
             "CORS_ALLOW_ORIGIN")


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


def crosses_a_network(address: str) -> bool:
    """Whether an http:// address leaves the network of the server: not a name without a dot, not a name kept for
    internal use, not a private address."""
    parts = urlsplit(address)
    host = parts.hostname or ""
    if parts.scheme != "http" or "." not in host and ":" not in host:
        return False
    try:
        return not inside(host)
    except ValueError:
        return not host.endswith(INSIDE)


class _Server:
    def __init__(self, inv: dict):
        self.inv = inv
        self.server = str(inv.get("server") or "")
        self.stranger = inv.get("stranger") or {}
        self.admin = inv.get("admin") or {}
        self.perms = inv.get("permissions") or {}
        self.env = inv.get("env") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, category: str = "iam") -> None:
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"open-webui {self.server}", location=self.server, category=category,
            cloud="open-webui", tags=["open-webui", "ai"]))

    def findings(self) -> list[Finding]:
        self.without_account()
        self.accounts()
        self.ordinary_users()
        self.code_execution()
        self.directory_and_sso()
        self.providers()
        self.environment()
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("open-webui-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read",
                     Severity.INFO,
                     "Not checked" + (" with this key" if self.inv.get("account") else ", no key was given") + f": {listed(missing, 40)}.",
                     "Use the key of an administrator (Settings, Account, API keys), and give a copy of the environment of the "
                     "server with --env for the settings it keeps out of its API.", category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    # ---------------------------------------------------------------- what a stranger is told, no sign-in
    def without_account(self) -> None:
        s = self.stranger
        if s.get("auth") is False:
            self.add("open-webui-no-auth", "Anybody who reaches the server is an administrator", Severity.CRITICAL,
                     "WEBUI_AUTH is off: the server asks for no sign-in and answers every request as the administrator. A "
                     "stranger reads the chats, the keys of the providers and the settings, and runs code on the server.",
                     f"Never run it with WEBUI_AUTH=false where anyone can reach it; take the variable away and restart "
                     f"({GUIDE}#authentication-and-signup).")
        elif s.get("onboarding") is True:
            self.add("open-webui-first-visitor-admin", "The first visitor becomes the administrator", Severity.CRITICAL,
                     "No account exists yet (onboarding): whoever opens the page first makes the only administrator account, "
                     "and the server is theirs. On a server anyone can reach, a stranger takes it before you do.",
                     f"Make the administrator account now, from a trusted network, or set WEBUI_ADMIN_EMAIL and "
                     f"WEBUI_ADMIN_PASSWORD before the first start ({GUIDE}#admin-account-from-environment-variables).")
        if s.get("trusted_header") is True:
            self.add("open-webui-trusted-header", "A header decides who is signed in", Severity.HIGH,
                     "WEBUI_AUTH_TRUSTED_EMAIL_HEADER is set: the server believes the e-mail in that header and signs the "
                     "request in as them. A request that reaches the server without going through the proxy, with the header "
                     "written by hand, is signed in as anyone, the administrator included.",
                     f"Let only the proxy reach the server, and have the proxy set this header itself and strip it from what "
                     f"comes in. Take it away if no proxy authenticates ({GUIDE}#trusted-header-authentication).")
        self._cors()

    def _cors(self) -> None:
        cors = self.stranger.get("cors") or {}
        acao, acac, origin = cors.get("acao"), bool(cors.get("acac")), str(cors.get("origin") or "")
        if acao is None:
            return                              # the server did not answer a foreign origin: nothing shared
        reflected = acao == "*" or acao == origin
        if reflected and acac:
            self.add("open-webui-cors-credentials", "Another site can read a signed-in user's private data", Severity.MEDIUM,
                     f"The server answers a request from {origin} with Access-Control-Allow-Origin: {acao} and "
                     "Allow-Credentials: true. A page a user opens on another site reads, in their name, the chats and the "
                     "settings their browser is signed in to here.",
                     f"Set CORS_ALLOW_ORIGIN to your own address (https://chat.example.com), never '*' with credentials "
                     f"({GUIDE}#cors).", category="exposure")
        elif acao == "*":
            self.add("open-webui-cors-open", "Any site may read what needs no sign-in", Severity.LOW,
                     "Access-Control-Allow-Origin is '*': a page on any other site reads the endpoints that need no "
                     "credential, your version and settings among them. Browsers still block the reads that need the cookie.",
                     f"Set CORS_ALLOW_ORIGIN to your own address ({GUIDE}#cors).", category="exposure")

    # ---------------------------------------------------------------- accounts and how they are made
    def accounts(self) -> None:
        role = str(self.admin.get("default_role") or self.env.get("default_role") or "")
        signup = self.admin.get("signup")
        if signup is None:
            signup = self.stranger.get("signup")
        if role == "admin":
            self.add("open-webui-new-account-admin", "Every new account is an administrator", Severity.HIGH,
                     "DEFAULT_USER_ROLE is admin: an account made at sign-up, or at the first sign-in through SSO or a trusted "
                     "header, is an administrator at once — it reads everything and runs code on the server."
                     + (" Sign-up is open, so a stranger makes one." if signup else ""),
                     f"Set DEFAULT_USER_ROLE to pending (an administrator approves each account) or to user "
                     f"({GUIDE}#registration).")
        elif signup and role and role != "pending":
            self.add("open-webui-signup-open", "A stranger can get a working account", Severity.MEDIUM,
                     f"Sign-up is open and DEFAULT_USER_ROLE is {role}: whoever reaches the page makes an account that works "
                     "at once, without anyone approving it.",
                     f"Set DEFAULT_USER_ROLE to pending, so an administrator approves each account, or close sign-up "
                     f"(ENABLE_SIGNUP=false) and bring people in through SSO ({GUIDE}#registration).")
        elif signup and not role:
            self.add("open-webui-signup-open", "Sign-up is open", Severity.MEDIUM,
                     "Whoever reaches the page can make an account. The role it is given (DEFAULT_USER_ROLE) was not read: with "
                     "a key, or --env, aisec says whether that account works at once or waits for an administrator.",
                     f"Set DEFAULT_USER_ROLE to pending, or close sign-up ({GUIDE}#registration).")

    # ---------------------------------------------------------------- what an ordinary account may do
    def ordinary_users(self) -> None:
        if not self.perms:
            return
        if self.perms.get("workspace_tools") or self.perms.get("workspace_tools_import"):
            self.add("open-webui-users-run-code", "An ordinary account can run code on the server", Severity.HIGH,
                     "Ordinary users may make or import tools (workspace.tools). A tool is Python that the server runs with "
                     "the rights of the Open WebUI process — the official image runs it as root — so it reads files, the keys "
                     "in the environment, and reaches the inside of the network.",
                     f"Take the tools permission away from ordinary users (USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS=false); "
                     f"keep it for administrators, and review every tool before it is imported ({GUIDE}#tools-functions-and-pipelines).",
                     category="rce")
        if self.perms.get("features_api_keys") and self.admin.get("api_keys") is not False:
            self.add("open-webui-users-make-keys", "Ordinary accounts can make API keys", Severity.LOW,
                     "Ordinary users may mint API keys (features.api_keys). A key carries the same rights as the account and "
                     "does not end on sign-out, so one that leaks keeps working.",
                     f"Leave key creation to administrators (USER_PERMISSIONS_FEATURES_API_KEYS=false), or limit keys to the "
                     f"paths they need (ENABLE_API_KEYS_ENDPOINT_RESTRICTIONS=true) ({GUIDE}#api-keys).")

    # ---------------------------------------------------------------- code execution
    def code_execution(self) -> None:
        code = self.inv.get("code") or {}
        if not (code.get("execution") or code.get("interpreter")):
            return
        if code.get("engine") == "jupyter":
            sev = Severity.MEDIUM if code.get("jupyter_auth") else Severity.HIGH
            self.add("open-webui-code-jupyter", "Code runs on a Jupyter server", sev,
                     "The code engine is jupyter: the code a chat runs is sent to the Jupyter server at "
                     f"{code.get('jupyter_url') or 'the address set'}, which runs it with full access to its host"
                     + ("." if code.get("jupyter_auth") else ", and no token is set to reach it."),
                     f"Do not expose the jupyter engine without securing the Jupyter instance; prefer Open Terminal, which "
                     f"runs code in a container of its own, or turn code execution off (ENABLE_CODE_EXECUTION=false, "
                     f"ENABLE_CODE_INTERPRETER=false) if it is not needed ({GUIDE}#code-execution).", category="rce")

    # ---------------------------------------------------------------- LDAP and SSO
    def directory_and_sso(self) -> None:
        ldap = self.inv.get("ldap") or {}
        if ldap.get("enabled"):
            if ldap.get("tls") is False:
                self.add("open-webui-ldap-no-tls", "Passwords go to the directory in the clear", Severity.HIGH,
                         f"LDAP is on and LDAP_USE_TLS is off: the user and their password are sent to {ldap.get('host') or 'the directory'} "
                         "without encryption, so whoever is on the way reads them.",
                         f"Set LDAP_USE_TLS=true and LDAP_VALIDATE_CERT=true, and give the authority's certificate in "
                         f"LDAP_CA_CERT_FILE ({GUIDE}#ldap).", category="exposure")
            elif ldap.get("validate_cert") is False:
                self.add("open-webui-ldap-no-cert-check", "The directory's certificate is not checked", Severity.MEDIUM,
                         "LDAP is on over TLS, but LDAP_VALIDATE_CERT is off: a server on the way can pose as the directory "
                         "and read the passwords.",
                         f"Set LDAP_VALIDATE_CERT=true and give the authority's certificate in LDAP_CA_CERT_FILE ({GUIDE}#ldap).",
                         category="exposure")
        oauth = self.inv.get("oauth") or {}
        if oauth.get("merge_by_email"):
            self.add("open-webui-oauth-merge", "An SSO sign-in is merged into an account by its e-mail", Severity.MEDIUM,
                     "OAUTH_MERGE_ACCOUNTS_BY_EMAIL is on: a sign-in through the identity provider is joined to an existing "
                     "account that has the same e-mail. If the provider does not prove the e-mail, somebody who holds a "
                     "matching one takes the account over.",
                     f"Keep it off unless the provider is known to verify e-mail addresses ({GUIDE}#account-merging).")

    # ---------------------------------------------------------------- providers reached over the network
    def providers(self) -> None:
        bases = [str(b) for b in (self.inv.get("providers") or {}).get("bases") or []]
        plain = [b for b in bases if crosses_a_network(b)]
        ssl_off = self.env.get("ssl_verify") is False
        if plain or ssl_off:
            said = []
            if plain:
                said.append(f"over plain HTTP: {listed(plain)}")
            if ssl_off:
                said.append("without a check of the certificate (AIOHTTP_CLIENT_SESSION_SSL or REQUESTS_VERIFY is off)")
            self.add("open-webui-provider-not-checked", "What is sent to a provider can be read or answered on the way",
                     Severity.HIGH,
                     f"Reached {'; '.join(said)}. Whoever is on the way reads the prompts and the key the server sends, and "
                     "can write the answers.",
                     f"Use an https:// address for each provider, and leave AIOHTTP_CLIENT_SESSION_SSL and REQUESTS_VERIFY on "
                     f"({GUIDE}#outbound-tls).", category="exposure")

    # ---------------------------------------------------------------- settings only in the environment (--env)
    def environment(self) -> None:
        e = self.env
        if e.get("passthrough"):
            self.add("open-webui-openai-passthrough", "Any account can use a provider's key on any path", Severity.HIGH,
                     "ENABLE_OPENAI_API_PASSTHROUGH is on: an ordinary account reaches any path of the provider, including the "
                     "ones Open WebUI does not handle itself, with the administrator's key.",
                     f"Keep it off (ENABLE_OPENAI_API_PASSTHROUGH=false), as it is by default ({GUIDE}#openai-api-passthrough).")
        if e.get("local_web_fetch"):
            self.add("open-webui-local-web-fetch", "The server fetches addresses on the inside of the network", Severity.HIGH,
                     "ENABLE_LOCAL_WEB_FETCH is on: the web loader reaches private, loopback and link-local addresses. A user "
                     "has the server read a page on the inside of your network, the cloud metadata service included.",
                     f"Keep it off (ENABLE_LOCAL_WEB_FETCH=false), as it is by default ({GUIDE}#ssrf-prevention).", category="ssrf")
        if e.get("bypass_model_access"):
            self.add("open-webui-bypass-model-access", "Every user sees every model", Severity.MEDIUM,
                     "BYPASS_MODEL_ACCESS_CONTROL is on: every account reaches every model the server has, whatever a model's "
                     "own sharing says.",
                     f"Keep it off (BYPASS_MODEL_ACCESS_CONTROL=false), as it is by default ({GUIDE}#access-control).")
        audit = str(e.get("audit") or "").upper()
        if "audit" in e and audit in ("", "NONE"):
            self.add("open-webui-audit-off", "The server keeps no audit log", Severity.LOW,
                     "AUDIT_LOG_LEVEL is not set: the server records no API activity, so a key that is used wrongly, or an "
                     "account that is taken over, leaves no trace.",
                     f"Set AUDIT_LOG_LEVEL to METADATA and write it to a file (ENABLE_AUDIT_LOGS_FILE=true) ({GUIDE}#audit-logging).",
                     category="logging")
        if e.get("cookie_secure") is False and str(e.get("url") or "").startswith("https://"):
            self.add("open-webui-cookie-not-secure", "The session cookie is not marked Secure", Severity.LOW,
                     "WEBUI_URL is https:// but WEBUI_SESSION_COOKIE_SECURE is off: the session cookie may be sent over a "
                     "plain connection, where it can be read.",
                     f"Set WEBUI_SESSION_COOKIE_SECURE=true (and forward X-Forwarded-Proto from the proxy) ({GUIDE}#session-and-cookie-security).",
                     category="exposure")
