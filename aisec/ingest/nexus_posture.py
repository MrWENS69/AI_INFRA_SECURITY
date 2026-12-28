"""``aisec recon nexus`` inventory -> findings: what somebody without an account can take or put, who can replace a package
that is already used, and where a package of a stranger can take the place of one of yours."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aisec.core.models import Finding, Severity

FORMAT = "aisec-nexus-posture"
SOURCE = "nexus-posture"
DOCS = "https://help.sonatype.com/en"
WRITES = frozenset({"add", "edit", "delete"})
EVERYTHING = WRITES | {"read", "browse"}
# the clients that take the highest version whichever member of the group holds it
HIGHEST_WINS = {"npm": "npm", "pypi": "pip"}
# where anybody can publish a package under a free name
OPEN_INDEXES = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "pypi.org", "pypi.python.org"}
HEADER_REALM = "rutauth-realm"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


def listed(names: list[str], most: int = 8) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


class Rights:
    """What the roles of an account let it do with the packages."""

    def __init__(self, roles: list[str], known: dict, privileges: dict):
        self.admin, self.views = False, []
        seen, todo = set(), list(roles)
        while todo:                         # a role can hold others, and two can hold each other
            role = todo.pop()
            if role in seen or role not in known:
                continue
            seen.add(role)
            todo += known[role].get("roles") or []
            for name in known[role].get("privileges") or []:
                self._add(privileges.get(name) or {})

    def _add(self, privilege: dict) -> None:
        kind = privilege.get("type")
        if kind == "wildcard":              # nexus:*, or nexus:repository-view:<format>:<repository>:<actions>
            parts = str(privilege.get("pattern") or "").split(":")
            if parts[0] not in ("nexus", "*"):
                return
            parts += ["*"] * (5 - len(parts))       # what a pattern leaves out, it allows
            if parts[1] == "*":
                self.admin = True
            elif parts[1] == "repository-view":
                self.views.append((parts[2], parts[3], self._actions(parts[4].split(",")), False))
        elif kind in ("repository-view", "repository-content-selector"):
            self.views.append((str(privilege.get("format")), str(privilege.get("repository")),
                               self._actions(privilege.get("actions") or []), kind != "repository-view"))

    @staticmethod
    def _actions(names: list[str]) -> frozenset[str]:
        lower = {str(n).lower() for n in names}
        return EVERYTHING if lower & {"all", "*"} else frozenset(lower & EVERYTHING)

    def on(self, repository: dict) -> frozenset[str]:
        name, kind = repository.get("name"), repository.get("format")
        found = EVERYTHING if self.admin else frozenset()
        for format_, target, actions, _ in self.views:
            if format_ in ("*", kind) and target in ("*", name, f"*-{kind}"):
                found |= actions
        return found

    def everywhere(self) -> frozenset[str]:
        return frozenset().union(*(a for format_, target, a, part in self.views if format_ == target == "*" and not part))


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
            resource=f"nexus repository {where}" if repository else f"nexus {where}", location=f"{where} {at}".strip(),
            category=category, cloud="nexus", tags=["nexus"]))

    def findings(self) -> list[Finding]:
        self.header()
        self.accounts()
        for repository in self.repositories.values():
            kind = repository.get("type")
            if kind == "hosted":
                self.hosted(repository)
            elif kind == "proxy":
                self.proxy(repository)
            elif kind == "group":
                self.group(repository)
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("nexus-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked with this account: " + listed(missing, 40) + ".",
                     "Give the account a role with the privileges nx-repository-admin-*-*-read, nx-repository-view-*-*-browse, "
                     "nx-settings-read, nx-users-read, nx-roles-read, nx-privileges-read and nx-capabilities-read: they only read.", category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def header(self) -> None:
        known = self.inv.get("header_sign_in")
        if HEADER_REALM in (self.inv.get("realms") or []) and known is not False:
            self.add("nexus-header-sign-in", "A header of the request says who is signing in", Severity.HIGH if known else Severity.MEDIUM,
                     "Nexus takes the name of the user from an HTTP header, without a password (Rut Auth). That is meant for a proxy "
                     "that signs people in. Whoever reaches Nexus without passing by it writes the header themselves, and is the "
                     "administrator." + ("" if known else " The realm is active; whether the Rut Auth capability, which it needs, is "
                                         "there could not be read."),
                     "Let only the proxy reach the port of Nexus, and have the proxy remove this header from what it receives. If no "
                     "proxy signs people in: Settings > System > Capabilities, delete Rut Auth.", category="iam")

    def rights(self, user: dict) -> Rights | None:
        roles, privileges = self.inv.get("roles"), self.inv.get("privileges")
        return None if roles is None or privileges is None else Rights(user.get("roles") or [], roles, privileges)

    def accounts(self) -> None:
        anonymous = self.inv.get("anonymous") or {}
        for user in self.inv.get("users") or []:
            rights = self.rights(user)
            if rights is None:
                return
            if user.get("id") == anonymous.get("user"):
                if anonymous.get("enabled"):
                    self.nobody(rights)
                continue
            if user.get("status") == "changepassword" and rights.admin:
                self.add("nexus-first-password", f"Account {user['id']} still has its first password", Severity.LOW,
                         "It is an administrator, and the server waits for its password to be changed. The one of a new server is "
                         "written in the file admin.password of its data folder.",
                         f"Sign in as {user['id']} and choose a password: the server then deletes the file.", at=f"account {user['id']}",
                         category="iam")
            elif user.get("status") == "active" and not rights.admin and rights.everywhere() & WRITES:
                can = sorted(rights.everywhere() & WRITES)
                self.add("nexus-account-all-repositories", f"Account {user['id']} can change every repository", Severity.MEDIUM,
                         f"It can {listed(can)} in all the repositories, those created later included. Whoever reads its password in "
                         "one pipeline can put a package in the place of any other.",
                         "Give each pipeline an account whose role names the repositories it publishes to "
                         f"({DOCS}/access-control.html).", at=f"account {user['id']}", category="iam")

    def nobody(self, rights: Rights) -> None:
        """What a request without an account can do."""
        page = "Settings > Security > Anonymous Access"
        hosted = [r for r in self.repositories.values() if r.get("type") == "hosted"]
        writable = sorted(str(r["name"]) for r in hosted if rights.on(r) & WRITES)
        if rights.admin or writable:
            self.add("nexus-anonymous-write", "Anybody can change packages without an account", Severity.CRITICAL,
                     ("Requests without an account have every right on the server." if rights.admin else
                      f"Requests without an account can add, replace or delete packages in {listed(writable)}.")
                     + " Whoever reaches the server chooses what your builds install.",
                     f"{page}: untick Allow anonymous users to access the server, or give the anonymous user the role nx-anonymous "
                     "alone.")
        readable = sorted(str(r["name"]) for r in hosted if "read" in rights.on(r) and r.get("empty") is not True)
        if readable:
            self.add("nexus-anonymous-read", "Anybody can download your packages without an account", Severity.MEDIUM,
                     f"Whoever reaches the server can take what is in {listed(readable)}: your own packages, images or models, with "
                     "the internal names and sometimes the keys they hold.",
                     f"{page}: untick Allow anonymous users to access the server. If the public packages must stay open, give the "
                     "anonymous user a role that reads the proxy repositories only.", category="exposure")

    def hosted(self, repository: dict) -> None:
        name = str(repository.get("name"))
        if repository.get("write_policy") != "ALLOW" or repository.get("empty") or repository.get("version_policy") == "SNAPSHOT":
            return
        self.add("nexus-redeploy-allowed", f"A package of {name} can be replaced under the same version", Severity.LOW,
                 "Whoever can publish can put another file under a version that is already used. What is installed is then no longer "
                 "what was tested.", f"Settings > Repositories > {name} > Deployment policy: Disable redeploy.", name)

    def proxy(self, repository: dict) -> None:
        name, url = str(repository.get("name")), str(repository.get("remote") or "")
        if not url.startswith("http://"):
            return
        secret = repository.get("has_credential")
        self.add("nexus-proxy-http", f"Repository {name} fetches its packages over plain HTTP", Severity.HIGH if secret else Severity.MEDIUM,
                 f"Whoever is on the way to {url} can replace a package" + (", and reads the account that is sent." if secret else "."),
                 f"Settings > Repositories > {name} > Remote storage: use the https:// address"
                 + (", and change the password of the account." if secret else "."), name, category="network")

    def members(self, repository: dict, seen: frozenset[str] = frozenset()) -> list[dict]:
        found = []
        for name in repository.get("members") or []:
            member = self.repositories.get(name)
            if member and name not in seen:
                found += self.members(member, seen | {name}) if member.get("type") == "group" else [member]
        return found

    def group(self, repository: dict) -> None:
        name, client = str(repository.get("name")), HIGHEST_WINS.get(str(repository.get("format")))
        if not client:
            return
        members = self.members(repository)
        own = sorted({str(m["name"]) for m in members if m.get("type") == "hosted" and not m.get("empty")})
        world = sorted({str(m["name"]) for m in members if m.get("type") == "proxy" and not m.get("routing_rule")
                        and urlsplit(str(m.get("remote") or "")).hostname in OPEN_INDEXES})
        if own and world:
            self.add("nexus-dependency-confusion", f"A stranger's package can take the place of yours in {name}", Severity.MEDIUM,
                     f"The group serves your packages ({listed(own)}) and those of a public index ({listed(world)}) as one list, whatever "
                     f"the order of its members, and {client} takes the highest version. Whoever publishes there a package that has the "
                     "name of one of yours, with a higher version, has it installed.",
                     f"Settings > Routing rules: block the names of your packages, and set the rule on {listed(world)} "
                     f"({DOCS}/routing-rules.html). Then invalidate the cache of {name}: it goes on serving the list it has. Or give "
                     "your packages a scope or a prefix that you own on the public index.", name)
