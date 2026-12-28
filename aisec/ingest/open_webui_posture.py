"""``aisec recon open-webui`` inventory -> findings: what a stranger can do without signing in, accounts that get too
much, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on
any path, connections that are not checked, and the settings that are only in the environment of the server.

Every reading is a GET. Open WebUI puts most of its settings behind an administrator's key; a few of the most dangerous
ones are only in the environment of the process, so ``--env`` reads a copy of it. No key and no e-mail address is kept.
What could not be read is said: no finding on it does not mean that it is well set.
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
             "BYPASS_MODEL_ACCESS_CONTROL", "AUDIT_LOG_LEVEL", "WEBUI_SESSION_COOKIE_SECURE", "WEBUI_AUTH_COOKIE_SECURE",
             "WEBUI_SESSION_COOKIE_SAME_SITE", "WEBUI_AUTH_COOKIE_SAME_SITE", "WEBUI_URL", "ENABLE_PLUGINS", "ENABLE_TOOLS",
             "AIOHTTP_CLIENT_SESSION_SSL", "AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL", "REQUESTS_VERIFY",
             "ENABLE_PERSISTENT_CONFIG", "DEFAULT_USER_ROLE")
# what each certificate variable covers
CERTIFICATES = {"AIOHTTP_CLIENT_SESSION_SSL": "the model providers", "AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL": "the tool servers",
                "REQUESTS_VERIFY": "the document reader and the reranker"}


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


def on_this_machine(host: str) -> bool:
    return host == "localhost" or host.startswith("127.") or host == "::1"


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
            return                              # nothing shared; a question that failed is among what could not be read
        if acac and acao in ("*", origin):
            anywhere = self.env.get("cookie_same_site") == "none"
            who = ("The session cookie is SameSite=None, so a page on any site" if anywhere else
                   "A page on another address of the same site (another port of this host, another name of the same domain)")
            self.add("open-webui-cors-credentials", "Another page can read a signed-in user's private data",
                     Severity.HIGH if anywhere else Severity.MEDIUM,
                     f"The server answers a page of an address it does not know ({origin}) with Access-Control-Allow-Credentials: "
                     f"true. {who} reads the chats and the settings of a user who is signed in here, in their name."
                     + ("" if anywhere else " A page on a foreign site does too when the session cookie is SameSite=None; "
                        "it is Lax by default, and the browser then keeps it back."),
                     f"Set CORS_ALLOW_ORIGIN to your own address (https://chat.example.com), never '*' ({GUIDE}#cors).",
                     category="exposure")
        elif acao == "*":
            self.add("open-webui-cors-open", "Any site may read what needs no sign-in", Severity.LOW,
                     "Access-Control-Allow-Origin is '*': a page on any other site reads what this server says without a "
                     "sign-in, your version among it, from the network of whoever opens that page. Browsers keep back what "
                     "needs the cookie.",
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
                     "the key of an administrator, aisec says whether that account works at once or waits for an approval.",
                     f"Set DEFAULT_USER_ROLE to pending, or close sign-up ({GUIDE}#registration).")

    # ---------------------------------------------------------------- what an ordinary account may do
    def ordinary_users(self) -> None:
        everyone = bool(self.perms.get("workspace_tools") or self.perms.get("workspace_tools_import"))
        groups = [g for g in self.inv.get("groups") or [] if isinstance(g, dict)]
        off = self.inv.get("tools_off")
        what = ("A tool is Python that the server runs with the rights of the Open WebUI process — the official image runs it "
                "as root — so it reads files, the keys in the environment, and reaches the inside of the network.")
        unless = "" if off is False else (" Not so if ENABLE_TOOLS or ENABLE_PLUGINS is false in the environment of the server, "
                                          "which was not read (--env).")
        if everyone and off is not True:
            self.add("open-webui-users-run-code", "An ordinary account can run code on the server", Severity.HIGH,
                     f"Ordinary users may make or import tools (workspace.tools). {what}{unless}",
                     f"Take the tools permission away from ordinary users (USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS=false); "
                     f"keep it for administrators, and review every tool before it is imported ({GUIDE}#tools-functions-and-pipelines).",
                     category="rce")
        elif groups and off is not True:
            names = listed([f"{g.get('name')} ({g.get('members')} member(s))" if g.get("members") is not None else str(g.get("name"))
                            for g in groups])
            self.add("open-webui-group-runs-code", "The members of a group can run code on the server", Severity.MEDIUM,
                     f"These groups may make or import tools (workspace.tools): {names}. {what} Give it only to people you would "
                     f"give a shell on this server.{unless}",
                     f"Take the tools permission away from the groups that do not need it, and check who is a member of the "
                     f"others ({GUIDE}#tools-functions-and-pipelines).", category="rce")
        if self.perms.get("features_api_keys") and self.admin.get("api_keys") is not False:
            self.add("open-webui-users-make-keys", "Ordinary accounts can make API keys", Severity.LOW,
                     "Ordinary users may mint API keys (features.api_keys). A key carries the same rights as the account and "
                     "does not end on sign-out, so one that leaks keeps working.",
                     f"Leave key creation to administrators (USER_PERMISSIONS_FEATURES_API_KEYS=false), or limit keys to the "
                     f"paths they need (ENABLE_API_KEYS_ENDPOINT_RESTRICTIONS=true) ({GUIDE}#api-keys).")

    # ---------------------------------------------------------------- code execution
    def code_execution(self) -> None:
        uses = [c for c in self.inv.get("code") or [] if isinstance(c, dict)]
        if not uses:
            return
        unprotected = any(not c.get("auth") for c in uses)
        said = "; ".join(f"{c.get('use')} sends it to {c.get('url') or 'the address set'}, "
                         + ("with a token or a password" if c.get("auth") else "with no token and no password") for c in uses)
        self.add("open-webui-code-jupyter", "Code runs on a Jupyter server", Severity.HIGH if unprotected else Severity.MEDIUM,
                 f"The code of a chat is run by a Jupyter server, with everything that server can reach: {said}."
                 + (" Whoever reaches a Jupyter server that asks for nothing runs code on it, without Open WebUI." if unprotected else ""),
                 f"Do not use the jupyter engine without securing the Jupyter server; prefer Open Terminal, which "
                 f"runs code in a container of its own, or turn code execution off (ENABLE_CODE_EXECUTION=false, "
                 f"ENABLE_CODE_INTERPRETER=false) if it is not needed ({GUIDE}#code-execution).", category="rce")

    # ---------------------------------------------------------------- LDAP and SSO
    def directory_and_sso(self) -> None:
        ldap = self.inv.get("ldap") or {}
        if ldap.get("enabled"):
            if on_this_machine(str(ldap.get("host") or "")):
                pass                            # the password does not leave the machine
            elif ldap.get("tls") is False:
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
        reached = [a for a in (self.inv.get("providers") or {}).get("addresses") or [] if isinstance(a, dict)]
        plain = [f"{a.get('url')} ({a.get('kind')})" for a in reached if crosses_a_network(str(a.get("url") or ""))]
        unchecked = [name for name in self.env.get("unchecked") or [] if name in CERTIFICATES]
        if not plain and not unchecked:
            return
        said = [f"over plain HTTP: {listed(plain)}"] if plain else []
        if unchecked:
            said.append("without a check of the certificate: " + ", ".join(f"{CERTIFICATES[n]} ({n})" for n in unchecked))
        self.add("open-webui-provider-not-checked", "What the server sends to a provider or a tool can be read or answered on the way",
                 Severity.MEDIUM if not plain and unchecked == ["REQUESTS_VERIFY"] else Severity.HIGH,
                 f"Reached {'; '.join(said)}. Whoever is on the way reads what is sent, prompts, documents and keys, and can write "
                 "the answers.",
                 f"Use an https:// address for each of them, and leave the checks on: for a certificate of your own authority, "
                 f"give its file in AIOHTTP_CLIENT_SESSION_SSL (a path is understood since 0.10.0; before, it turned the check "
                 f"off) ({GUIDE}#outbound-tls).", category="exposure")

    # ---------------------------------------------------------------- settings only in the environment (--env)
    def environment(self) -> None:
        e = self.env
        way = e.get("passthrough")
        if way in ("on", "always") and (self.inv.get("providers") or {}).get("key") is not False:
            self.add("open-webui-openai-passthrough", "Any account can use a provider's key on any path", Severity.HIGH,
                     ("ENABLE_OPENAI_API_PASSTHROUGH is on" if way == "on" else
                      "This version always passes requests on to the provider; it can be turned off since 0.9.0")
                     + ": an ordinary account reaches any path of the provider, including the ones Open WebUI does not handle "
                     "itself, with the administrator's key.",
                     (f"Keep it off (ENABLE_OPENAI_API_PASSTHROUGH=false), as it is by default ({GUIDE}#openai-api-passthrough)."
                      if way == "on" else f"Update to 0.9.0 or later, where it is off by default ({GUIDE}#openai-api-passthrough).")
                     + " Give the server a key of the provider that can do only what the chats need.")
        if e.get("local_web_fetch"):
            metadata = self.inv.get("metadata_blocked") is False
            self.add("open-webui-local-web-fetch", "The server fetches addresses on the inside of the network", Severity.HIGH,
                     "ENABLE_LOCAL_WEB_FETCH (ENABLE_RAG_LOCAL_WEB_FETCH before 0.10.0) is on: a user has the server read a page "
                     "on the inside of your network, or on the server itself."
                     + (" This version does not refuse the addresses of cloud metadata services either, where the keys of the "
                        "machine's role are read; 0.6.37 and later do." if metadata else
                        " The addresses of cloud metadata services stay refused."),
                     f"Keep it off, as it is by default ({GUIDE}#ssrf-prevention)."
                     + (" Update to 0.6.37 or later." if metadata else ""), category="ssrf")
        if e.get("bypass_model_access"):
            self.add("open-webui-bypass-model-access", "Every user sees every model", Severity.MEDIUM,
                     "BYPASS_MODEL_ACCESS_CONTROL is on: every account reaches every model the server has, whatever a model's "
                     "own sharing says.",
                     f"Keep it off (BYPASS_MODEL_ACCESS_CONTROL=false), as it is by default ({GUIDE}#access-control).")
        if "audit" in e and e["audit"] in ("", "NONE"):
            self.add("open-webui-audit-off", "The server keeps no audit log", Severity.LOW,
                     "AUDIT_LOG_LEVEL is NONE, or is not in the copy of the environment that was given, which is the same: the server "
                     "records no API activity, so a key that is used wrongly, or an account that is taken over, leaves no trace.",
                     f"Set AUDIT_LOG_LEVEL to METADATA and write it to a file (ENABLE_AUDIT_LOGS_FILE=true) ({GUIDE}#audit-logging).",
                     category="logging")
        if e.get("cookie_secure") is False and e.get("https"):
            self.add("open-webui-cookie-not-secure", "The session cookie is not marked Secure", Severity.LOW,
                     "The server is reached over https://, but WEBUI_SESSION_COOKIE_SECURE is off, or is not in the copy of the "
                     "environment that was given, which is the same: the browser also sends the session cookie over a plain "
                     "connection, where it can be read.",
                     f"Set WEBUI_SESSION_COOKIE_SECURE=true (and forward X-Forwarded-Proto from the proxy) ({GUIDE}#session-and-cookie-security).",
                     category="exposure")
