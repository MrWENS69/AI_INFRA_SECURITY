"""``aisec recon litellm`` inventory -> findings: what somebody without a key can use, a provider's key that can be sent
elsewhere, who becomes an administrator, keys that never end, and connections whose other end is not checked."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aisec.core.host_access import inside
from aisec.core.models import Finding, Severity
from aisec.core.package_indexes import listed

FORMAT = "aisec-litellm-posture"
SOURCE = "litellm-posture"
DOCS = "https://docs.litellm.ai/docs"
# the general settings that are read; the two last are not in what the gateway shows, only in its configuration file
SETTINGS = ("store_prompts_in_spend_logs", "maximum_spend_logs_retention_period", "maximum_spend_logs_size", "allow_client_side_credentials",
            "allow_requests_on_db_unavailable")
ADMIN, READER = "proxy_admin", "proxy_admin_viewer"
INSIDE = (".local", ".internal", ".localhost", ".svc", ".lan", ".home.arpa", ".intranet", ".corp")
SAID = {"user_email": "the e-mail addresses of the users", "client_ip": "the addresses they call from", "api_key_alias": "the names of the keys",
        "team_alias": "the names of the teams", "end_user": "the names of the customers"}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Gateway(inv).findings()


def crosses_a_network(address: str) -> bool:
    """Whether an http:// address leaves the network of the gateway: not a name without a dot (a container, a service of
    the same namespace), not a name kept for internal use, not a private address."""
    parts = urlsplit(address)
    host = parts.hostname or ""
    if parts.scheme != "http" or "." not in host and ":" not in host:
        return False
    try:
        return not inside(host)
    except ValueError:
        return not host.endswith(INSIDE)


class _Gateway:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        self.stranger, self.settings = inv.get("stranger") or {}, inv.get("settings") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, what: str = "", name: str = "",
            category: str = "iam") -> None:
        where = f"{self.server}/{what}s/{name}" if what else self.server
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"litellm {what} {name} on {self.server}" if what else f"litellm {self.server}", location=where, category=category,
            cloud="litellm", tags=["litellm", "ai"]))

    def part(self, key: str) -> list[dict]:
        return [i for i in self.inv.get(key) or [] if isinstance(i, dict)]

    def findings(self) -> list[Finding]:
        self.without_key()
        self.provider_keys()
        self.accounts()
        self.keys()
        self.connections()
        self.settings_of_the_file()
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("litellm-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked" + (" with this key" if self.inv.get("account") else ", no key was given") + f": {listed(missing, 40)}.",
                     (f"Use the key of an account whose role is {READER}: it reads everything and changes nothing. "
                      if self.inv.get("reader_reads_all", True) else
                      f"Before 1.84.0, the role {READER} is refused some of these parts: update the gateway rather than give aisec the key of "
                      "an administrator. ") + "Give a copy of the configuration file with --config.", category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def without_key(self) -> None:
        models, metrics = self.stranger.get("models"), self.stranger.get("metrics")
        if models is not None:
            self.add("litellm-no-key", "Anybody can use the gateway without a key", Severity.CRITICAL,
                     f"It lists its models to whoever reaches it ({listed(models) if models else 'none is set up yet'}): it has no master key. "
                     "A stranger calls them at your expense, and can make keys.",
                     "Set general_settings.master_key to os.environ/LITELLM_MASTER_KEY, with a long random value that starts with sk-, take "
                     f"dangerously_permit_weak_or_unset_master_key away, then give each application a key of its own ({DOCS}/proxy/virtual_keys).")
        if metrics is not None:
            said = [SAID[label] for label in metrics if label in SAID]
            self.add("litellm-metrics-open", "Anybody can read the metrics without a key", Severity.MEDIUM if said else Severity.LOW,
                     "They say which models are called, how much and by whom" + (f", with {listed(said)}" if said else "") + ".",
                     "Set litellm_settings.require_auth_for_metrics_endpoint to true, as it is from 1.84.0 on when nothing is said, and give "
                     "Prometheus a key "
                     f"({DOCS}/proxy/prometheus).", category="exposure")
        if self.stranger.get("docs"):
            self.add("litellm-docs-open", "The description of the API is open to anybody", Severity.LOW,
                     "Whoever reaches the gateway reads every request it takes, and its exact version.",
                     "Set NO_DOCS=True, NO_REDOC=True and NO_OPENAPI=True in the environment of the gateway "
                     f"({DOCS}/proxy/security_best_practices).", category="exposure")

    def provider_keys(self) -> None:
        for route in self.part("routes"):
            path, target = str(route.get("path")), str(route.get("target"))
            if not route.get("asks_for_a_key", True):
                key = route.get("sends_a_key")
                self.add("litellm-route-open", f"Anybody can use the route {path} without a key", Severity.HIGH if key else Severity.MEDIUM,
                         f"The gateway sends what a stranger writes there to {target}" + (", with your key for it: the calls are made in your name "
                         "and at your expense." if key else ". It adds no key of yours, but it answers from inside your network."),
                         "Take auth: false away from this route of general_settings.pass_through_endpoints. Before 1.84.0, a route asks for no key "
                         f"unless auth: true is written, which the free edition may refuse: update the gateway ({DOCS}/proxy/pass_through).",
                         "route", path.strip("/"))
        moved = [str(m.get("name")) for m in self.part("models") if m.get("caller_sets") == "address"]
        everywhere = bool(self.settings.get("allow_client_side_credentials"))
        if moved or everywhere:
            self.add("litellm-caller-sets-address", "Who calls a model can have the provider's key sent to an address of their choice", Severity.HIGH,
                     f"The gateway takes api_base from the request, for {'every model' if everywhere else listed(moved)}, and keeps its own key: "
                     "whoever holds any key of the gateway receives the provider's one on a server of theirs.",
                     ("Take general_settings.allow_client_side_credentials away. " if everywhere else "")
                     + "In configurable_clientside_auth_params, give the addresses that are accepted as a pattern (- api_base: "
                     f"'^https://…$'), or take api_base away ({DOCS}/proxy/clientside_auth).")
        hidden = [str(m.get("name")) for m in self.part("models") if m.get("caller_sets") == "something"]
        if hidden and not everywhere:
            self.add("litellm-caller-sets-something", f"Who calls {listed(hidden, 3)} can change how the provider is called", Severity.MEDIUM,
                     "The gateway does not show which parameters are taken from the request (configurable_clientside_auth_params). If api_base is "
                     "one of them, without a pattern, whoever holds a key of the gateway can have the provider's key sent to their own server.",
                     f"Look in the configuration, or give a copy of it with --config, and limit api_base to a pattern ({DOCS}/proxy/clientside_auth).")

    def accounts(self) -> None:
        role = str(self.inv.get("default_role") or "")
        if role in (ADMIN, READER):
            self.add("litellm-new-account-admin", "Every new account is an administrator" if role == ADMIN else
                     "Every new account reads all that an administrator reads", Severity.HIGH if role == ADMIN else Severity.MEDIUM,
                     f"An account made without a role, or at the first sign-in through SSO, gets {role}: "
                     + ("it makes keys, changes the models and reads what everybody spends." if role == ADMIN else
                        "the keys, the users, the settings and what everybody spends."),
                     "Set user_role to internal_user_viewer, or to internal_user, in litellm_settings.default_internal_user_params "
                     f"({DOCS}/proxy/self_serve).")
        if self.inv.get("database") is False:
            if self.stranger.get("models") is None:
                self.add("litellm-one-key", "The gateway has one key for everybody", Severity.MEDIUM,
                         "It has no database, so it makes no keys: unless it signs people in another way (custom_auth), each caller holds the "
                         "master key. It cannot be taken back from one of them, and nobody's calls can be told apart or limited.",
                         f"Give it a database (DATABASE_URL), then a key to each application ({DOCS}/proxy/virtual_keys).")
        elif self.inv.get("shared_login"):
            self.add("litellm-shared-login", "The administration page takes one password shared by all", Severity.MEDIUM,
                     "It accepts the user and the password of its environment, or the master key when there is no such password. LiteLLM calls "
                     "it a permanent, shared, cleartext admin credential.",
                     "Give each administrator an account of their own, check that they can sign in, "
                     + ("update the gateway to 1.102.0 or later (this version has no setting that refuses the shared password, not even with "
                        "SSO), " if self.inv.get("shared_login_stays") else "")
                     + f"then set general_settings.disable_env_credential_login to true ({DOCS}/proxy/security_best_practices).")

    def keys(self) -> None:
        keys = [k for k in self.part("keys") if not k.get("blocked")]
        endless = [k for k in keys if not k.get("ends")]
        admins = [str(k.get("name")) for k in endless if k.get("role") == ADMIN]
        others = [str(k.get("name")) for k in endless if k.get("role") != ADMIN]
        if admins:
            self.add("litellm-admin-key-without-end", "Keys of administrators that never end", Severity.MEDIUM,
                     f"{listed(admins)}: whoever finds one makes keys, changes the models and reads everything, until somebody deletes it.",
                     "Make keys that end (duration) for the administrators, change them where they are used, then delete the old ones.")
        if others:
            self.add("litellm-key-without-end", "Keys that never end", Severity.LOW,
                     f"{listed(others)}: whoever finds one of these keys can use it until somebody deletes it.",
                     f"Give the keys a duration, and renew them ({DOCS}/proxy/virtual_keys).")
        open_ended = [str(k.get("name")) for k in keys if not k.get("budget")]
        if open_ended:
            self.add("litellm-key-without-budget", "Keys that can spend without a limit", Severity.LOW,
                     f"{listed(open_ended)}: neither the key, nor its team or its user, has a budget. A key that leaks, or a loop in an "
                     "application, spends until somebody sees it.",
                     f"Set max_budget and budget_duration on the key, on its team or on its user ({DOCS}/proxy/users).", category="cost")

    def connections(self) -> None:
        plain = [f"{m.get('name')} ({m.get('address')})" for m in self.part("models") if crosses_a_network(str(m.get("address")))]
        plain += [f"route {r.get('path')} ({r.get('target')})" for r in self.part("routes") if crosses_a_network(str(r.get("target")))]
        plain += [f"tools {t.get('name')} ({t.get('address')})" for t in self.part("tools") if crosses_a_network(str(t.get("address")))]
        unchecked = [str(m.get("name")) for m in self.part("models") if not m.get("checked", True) and not str(m.get("address")).startswith("http://")]
        if plain or unchecked:
            said = [f"over plain HTTP: {listed(plain)}"] if plain else []
            said += [f"without a check of the certificate: {listed(unchecked)}"] if unchecked else []
            self.add("litellm-provider-not-checked", "What is sent to a provider can be read or answered on the way", Severity.HIGH,
                     f"Reached {'; '.join(said)}. Whoever is on the way reads the prompts and the provider's key, and can write the answers.",
                     "Use an https:// address, and take ssl_verify: false away: for an authority of your own, give its file in ssl_verify or in "
                     "SSL_CERT_FILE.", category="exposure")
        if self.inv.get("tools_for_every_key"):
            tools = [str(t.get("name")) for t in self.part("tools")]
            if tools:
                self.add("litellm-tools-open", "Every key can call every MCP server", Severity.MEDIUM,
                         f"{listed(tools)}: before 1.80.0, a key that was given no MCP server can call them all, also one that was made for a "
                         "single model. Whoever holds any key of the gateway reads and does what these tools read and do.",
                         "Update the gateway: from 1.80.0 on, a key calls the servers it was given, and no other. Then name the servers in the "
                         f"keys or the teams that need them ({DOCS}/mcp_control).")
            return
        shared = [str(t.get("name")) for t in self.part("tools") if t.get("for_every_key")]
        if shared:
            self.add("litellm-tools-for-every-key", "Tools that every key can call", Severity.LOW,
                     f"{listed(shared)}: allow_all_keys gives these MCP servers to each key of the gateway, also to those that were made for one "
                     "model.",
                     "Keep it for tools that read what everybody may read. For the others, take allow_all_keys away and name the server in the "
                     f"keys or the teams that need it ({DOCS}/mcp_control).")

    def settings_of_the_file(self) -> None:
        if self.settings.get("store_prompts_in_spend_logs") and not (self.settings.get("maximum_spend_logs_retention_period")
                                                                     or self.settings.get("maximum_spend_logs_size")):
            self.add("litellm-prompts-kept", "Prompts and answers are kept, without an end", Severity.LOW,
                     "store_prompts_in_spend_logs writes them in the database of the gateway, where its administrators read them, and nothing "
                     "deletes them.",
                     "Set general_settings.maximum_spend_logs_retention_period (30d), or take store_prompts_in_spend_logs away.",
                     category="data-exposure")
        if self.settings.get("allow_requests_on_db_unavailable"):
            self.add("litellm-open-without-database", "When its database does not answer, the gateway takes any key", Severity.MEDIUM,
                     "allow_requests_on_db_unavailable lets the requests through when the key cannot be looked up. LiteLLM says to use it only "
                     "where the gateway cannot be reached from the Internet.",
                     f"Take it away from general_settings, unless the gateway is on a closed network ({DOCS}/proxy/prod).")
        places = [str(p) for p in self.inv.get("written") or []]
        places += [f"{r.get('path')} ({h})" for r in self.part("routes") for h in r.get("written") or [] if not places]
        if places:
            self.add("litellm-key-written", "Keys are written in the configuration of the gateway", Severity.HIGH,
                     f"In {listed(places)}. Whoever reads the file or its history has them, and the key of a route is shown to those who read the "
                     "settings.",
                     "Change the keys at the provider, keep the new ones in a secret store, and name their variable in the configuration "
                     "(os.environ/OPENAI_API_KEY).", category="secrets")
