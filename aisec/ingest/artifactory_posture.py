"""``aisec recon artifactory`` inventory -> findings: what somebody without an account can take or put, tokens that never end,
and where a package of a stranger can take the place of one of yours."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from aisec.core.models import Finding, Severity
from aisec.core.package_indexes import HIGHEST_WINS, OPEN_INDEXES, listed

FORMAT = "aisec-artifactory-posture"
SOURCE = "artifactory-posture"
DOCS = "https://docs.jfrog.com"
CHANGES = frozenset({"write", "delete", "manage"})
OWN = ("local", "federated")
ANY_LOCAL = re.compile(r"\AANY(?:[ _]LOCAL)?\Z", re.IGNORECASE)        # the names that stand for every repository, later ones too
ADMIN = "applied-permissions/admin"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


class _Server:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        self.repositories = {str(r.get("name")): r for r in inv.get("repositories") or []}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, repository: str = "", at: str = "",
            category: str = "supply-chain") -> None:
        where = f"{self.server}/{repository}" if repository else self.server
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"artifactory repository {where}" if repository else f"artifactory {where}", location=f"{where} {at}".strip(),
            category=category, cloud="artifactory", tags=["artifactory"]))

    def findings(self) -> list[Finding]:
        self.nobody()
        self.tokens()
        self.wide_permissions()
        for repository in self.repositories.values():
            if repository.get("type") == "remote":
                self.remote(repository)
            elif repository.get("type") == "virtual":
                self.virtual(repository)
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("artifactory-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked with this token: " + listed(missing, 40) + ".",
                     "Use an administrator's token that ends within the hour. The free edition gives neither the settings of its "
                     "repositories nor its permissions: look at them in Administration > Repositories and > User Management.",
                     category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def nobody(self) -> None:
        """What a request without an account can do."""
        anonymous = self.inv.get("anonymous") or {}
        if not anonymous.get("enabled"):
            return
        page = "Administration > Security > General: untick Allow Anonymous Access"
        writes = sorted({f"{', '.join(p.get('targets') or [])} (permission {p.get('name')})" for p in self.inv.get("permissions") or []
                         if {str(a).lower() for a in (p.get("users") or {}).get("anonymous") or []} & CHANGES})
        if writes:
            self.add("artifactory-anonymous-write", "Anybody can change packages without an account", Severity.CRITICAL,
                     f"Requests without an account can add, replace or delete packages in {listed(writes)}. Whoever reaches the server "
                     "chooses what your builds install.",
                     f"{page}, or take every action but Read from the user anonymous in these permissions.")
        reads = [n for n in anonymous.get("reads") or []
                 if (self.repositories.get(n) or {}).get("type") in OWN and self.repositories[n].get("empty") is not True]
        if reads:
            self.add("artifactory-anonymous-read", "Anybody can download your packages without an account", Severity.MEDIUM,
                     f"Whoever reaches the server can take what is in {listed(reads)}: your own packages, images or models, with the "
                     "internal names and sometimes the keys they hold.",
                     f"{page}. If some repositories must stay open, give the user anonymous one permission that names them, with "
                     f"the action Read alone ({DOCS}/administration/docs/security-configuration).", category="exposure")
        if not writes and not reads:
            self.add("artifactory-anonymous-enabled", "Requests without an account are let in", Severity.LOW,
                     "Anonymous access is on. No package of yours is open to it today; a permission given to the user anonymous "
                     "later opens it to whoever reaches the server.", f"{page} if nothing needs it: JFrog advises against it "
                     f"({DOCS}/administration/docs/security-configuration).", category="exposure")

    def tokens(self) -> None:
        endless = [t for t in self.inv.get("tokens") or [] if not t.get("expiry")]
        limit = "Administration > Security > General > Max Token Expiration: a number above 0 forbids tokens without an end."
        for token in endless:
            if ADMIN in str(token.get("scope") or "").split():
                unused = " Nobody has used it yet, or the server does not say when." if not token.get("last_used") else ""
                self.add("artifactory-admin-token-no-expiry", f"An administrator's token of {token.get('user')} never ends", Severity.HIGH,
                         "It has every right on the server, and works until somebody revokes it. A copy left in a pipeline, a log or "
                         f"a laptop is enough to replace any package.{unused}",
                         f"Administration > User Management > Access Tokens: revoke {token.get('token_id')}, and make one with the "
                         f"rights of its job alone and an end. {limit}", at=f"token {token.get('token_id')}", category="iam")
        others = [f"{t.get('user')} ({t.get('token_id')})" for t in endless if ADMIN not in str(t.get("scope") or "").split()]
        if others:
            self.add("artifactory-token-no-expiry", f"{len(others)} access token(s) never end", Severity.LOW,
                     f"They work until somebody revokes them: {listed(others)}.",
                     f"Revoke those nobody needs, and give the others an end. {limit}", category="iam")

    def wide_permissions(self) -> None:
        found: dict[str, set[str]] = {}
        for permission in self.inv.get("permissions") or []:
            if not any(ANY_LOCAL.match(str(t)) for t in permission.get("targets") or []):
                continue
            for kind in ("user", "group"):
                for name, actions in (permission.get(f"{kind}s") or {}).items():
                    if name != "anonymous" and {str(a).lower() for a in actions or []} & CHANGES:
                        found.setdefault(f"{kind} {name}", set()).add(str(permission.get("name")))
        for who, permissions in sorted(found.items()):
            self.add("artifactory-account-all-repositories", f"The {who} can change every repository", Severity.MEDIUM,
                     f"Through {listed(sorted(permissions))}, it can add, replace or delete packages in all the local repositories, "
                     "those created later included. Whoever reads one of its tokens in a pipeline can put a package in the place of "
                     "any other.", "Name in the permission the repositories it publishes to, instead of Any Local Repository.",
                     at=who, category="iam")

    def remote(self, repository: dict) -> None:
        name, url, secret = str(repository.get("name")), str(repository.get("remote") or ""), repository.get("has_credential")
        page = f"Administration > Repositories > Remote > {name}"
        if url.startswith("http://"):
            self.add("artifactory-remote-http", f"Repository {name} fetches its packages over plain HTTP",
                     Severity.HIGH if secret else Severity.MEDIUM,
                     f"Whoever is on the way to {url} can replace a package" + (", and reads the account that is sent." if secret else "."),
                     f"{page}: use the https:// address" + (", and change the password of the account." if secret else "."),
                     name, category="network")
        if secret and repository.get("any_host"):
            self.add("artifactory-credential-any-host", f"The account of {name} is sent wherever the remote server points to", Severity.MEDIUM,
                     f"Lenient Host Authentication is on: when {url} redirects a download to another host, that host receives the "
                     "account too.", f"{page} > Advanced: untick Lenient Host Authentication, unless the remote server is yours and "
                     "needs it.", name, category="network")

    def members(self, repository: dict, seen: frozenset[str] = frozenset()) -> list[dict]:
        found = []
        for name in repository.get("members") or []:
            member = self.repositories.get(name)
            if member and name not in seen:
                found += self.members(member, seen | {name}) if member.get("type") == "virtual" else [member]
        return found

    def virtual(self, repository: dict) -> None:
        name, client = str(repository.get("name")), HIGHEST_WINS.get(str(repository.get("format")))
        if not client:
            return
        members = self.members(repository)
        own = sorted({str(m["name"]) for m in members if m.get("type") in OWN and not m.get("empty") and not m.get("priority")})
        world = sorted({str(m["name"]) for m in members if m.get("type") == "remote" and not m.get("filtered")
                        and urlsplit(str(m.get("remote") or "")).hostname in OPEN_INDEXES})
        if own and world:
            self.add("artifactory-dependency-confusion", f"A stranger's package can take the place of yours in {name}", Severity.MEDIUM,
                     f"The virtual repository serves your packages ({listed(own)}) and those of a public index ({listed(world)}) as one "
                     f"list, and {client} takes the highest version. Whoever publishes there a package that has the name of one of "
                     "yours, with a higher version, has it installed.",
                     f"Exclude Patterns on {listed(world)}: the paths of your packages, which are then never asked outside. Or tick "
                     f"Priority Resolution on {listed(own)}: the versions of a stranger leave the list, but are still served to who "
                     f"asks for one by its number ({DOCS}/artifactory/docs/remote-repositories).", name)
