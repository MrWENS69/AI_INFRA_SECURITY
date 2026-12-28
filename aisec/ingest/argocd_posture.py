"""``aisec recon argocd`` inventory -> findings: what somebody without an account can see or deploy, projects that hold
nothing back, tokens that never end, and connections whose other end is not checked."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aisec.core.models import Finding, Severity
from aisec.core.package_indexes import listed

FORMAT = "aisec-argocd-posture"
SOURCE = "argocd-posture"
DOCS = "https://argo-cd.readthedocs.io/en/stable"
# with one of these, one chooses what runs on the clusters; the others start again or remove what is there
CHOOSES = ("applications/create", "applications/update", "applications/override", "applicationsets/create", "exec/create",
           "projects/create", "projects/update", "repositories/create", "clusters/create", "accounts/update")
ANY_SOURCE, ANY = ("*", "**"), "*"
ITS_OWN_CLUSTER = ("https://kubernetes.default.svc", "in-cluster")


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


def _rights(changes: list[str]) -> str:
    """``applications/create in web`` and the like, by right: "applications/create (2 projects), clusters/create"."""
    where: dict[str, list[str]] = {}
    for change in changes:
        right, _, project = change.partition(" in ")
        where.setdefault(right, []).append(project)
    return listed([f"{right} (project {listed(projects, 3)})" if projects[0] else right for right, projects in where.items()], 12)


class _Server:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        self.stranger = inv.get("stranger") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, what: str = "", name: str = "",
            category: str = "iam") -> None:
        where = f"{self.server}/{what}s/{name}" if what else self.server
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"argocd {what} {name} on {self.server}" if what else f"argocd {self.server}", location=where, category=category,
            cloud="argocd", tags=["argocd"]))

    def findings(self) -> list[Finding]:
        self.without_account()
        self.accounts()
        for project in self.inv.get("projects") or []:
            self.project(project)
        self.connections()
        for app in self.inv.get("applications") or []:
            keys = app.get("keys_in") or []
            if keys:
                self.add("argocd-application-key", f"A key is written in the application {app.get('name')}", Severity.HIGH,
                         f"In {listed(keys)}. Whoever may see the application reads it, in Argo CD and in the cluster, and it stays "
                         "in the copies of its definition.",
                         "Change the key where it is used. Keep the new one in a Kubernetes Secret that Argo CD does not write "
                         f"(External Secrets, Sealed Secrets), and name this Secret in the values ({DOCS}/operator-manual/secret-management/).",
                         "application", str(app.get("name")), category="secrets")
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("argocd-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked" + (" with this account" if self.inv.get("account") else ", no account was given") + ": "
                     + listed(missing, 40) + ".",
                     "Give the account role:readonly, in policy.csv of the ConfigMap argocd-rbac-cm.", category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def without_account(self) -> None:
        if not self.stranger.get("signed_in"):
            return
        off = "Set users.anonymous.enabled to \"false\" in the ConfigMap argocd-cm."
        changes, apps = self.stranger.get("changes") or [], self.stranger.get("applications") or []
        if changes:
            chooses = any(c.partition(" in ")[0] in CHOOSES for c in changes)
            self.add("argocd-anonymous-change", "Anybody can deploy without an account" if chooses else
                     "Anybody can act on the applications without an account", Severity.CRITICAL if chooses else Severity.HIGH,
                     f"The server says yes to whoever reaches it for: {_rights(changes)}."
                     + (" With this, one chooses what runs on the clusters." if chooses else ""),
                     f"{off} The rights of a stranger are those of policy.default, in argocd-rbac-cm: every signed-in person has them "
                     "too, so lower it as well.")
        if apps or self.stranger.get("logs"):
            self.add("argocd-anonymous-read", "Anybody can read the applications without an account", Severity.MEDIUM,
                     f"Whoever reaches the server sees {listed(apps) if apps else 'the applications'}: where their source is, the values "
                     "they are given, what runs on the cluster." + (" The logs of their pods too." if self.stranger.get("logs") else ""),
                     f"{off} If this is wanted, make a role with fewer rights and name it in policy.default ({DOCS}/operator-manual/rbac/).",
                     category="exposure")

    def accounts(self) -> None:
        changes = self.inv.get("account_changes") or []
        if changes and not self.stranger.get("changes"):
            self.add("argocd-default-rights", "The account that only has to read can change things", Severity.MEDIUM,
                     f"The server says yes to it for: {_rights(changes)}. When nobody gave it these rights, they come from "
                     "policy.default, and every signed-in person has them.",
                     "In the ConfigMap argocd-rbac-cm, set policy.default to role:readonly, or to a role with fewer rights, and give "
                     f"the others by name in policy.csv ({DOCS}/operator-manual/rbac/).")
        accounts = [a for a in self.inv.get("accounts") or [] if a.get("enabled")]
        endless = [f"account {a.get('name')}" for a in accounts if any(not t.get("ends") for t in a.get("tokens") or [])]
        endless += [f"role {role} of the project {p.get('name')}" for p in self.inv.get("projects") or []
                    for role in dict.fromkeys(t.get("role") for t in p.get("tokens") or [] if not t.get("ends"))]
        if endless:
            self.add("argocd-token-without-end", "Tokens that never end", Severity.MEDIUM,
                     f"{listed(endless)}: whoever finds one of these tokens can use it until somebody deletes it.",
                     "Make tokens that end (argocd account generate-token --expires-in, argocd proj role create-token --expires-in), "
                     "change them where they are used, then delete the old ones.")
        others = [a for a in accounts if a.get("name") != "admin"]
        if others and any(a.get("name") == "admin" for a in accounts):
            self.add("argocd-admin-enabled", "The admin account still signs in", Severity.LOW,
                     "It has every right, one password, and nobody's name in what it does. Argo CD advises to use it for the first "
                     "settings only.",
                     f"Give the rights to accounts with a name, then set admin.enabled to \"false\" in argocd-cm ({DOCS}/operator-manual/user-management/).")
        if self.inv.get("terminal"):
            self.add("argocd-web-terminal", "The web terminal is on", Severity.LOW,
                     "Whoever has the right exec/create opens a shell in the pods of the applications, with the rights of their "
                     "service accounts. It is off when Argo CD is installed.",
                     f"Set exec.enabled to \"false\" in argocd-cm, unless it is used ({DOCS}/operator-manual/web_based_terminal/).",
                     category="exposure")

    def project(self, project: dict) -> None:
        name, own = str(project.get("name")), str(project.get("namespace") or "argocd")
        sources = [str(s) for s in project.get("sources") or []]
        places = [d for d in project.get("destinations") or [] if isinstance(d, dict)]
        refused = [str(d.get("namespace")) for d in places if str(d.get("namespace")).startswith("!")]
        everywhere = [d for d in places if d.get("namespace") == ANY and not str(d.get("server") or d.get("name")).startswith("!")]
        used = [str(a.get("name")) for a in self.inv.get("applications") or [] if a.get("project") == name]
        if any(s in ANY_SOURCE for s in sources) and everywhere:
            cluster = "*/*" in (project.get("cluster_resources") or [])
            self.add("argocd-project-open", f"The project {name} holds nothing back", Severity.MEDIUM,
                     f"It takes any repository, and deploys to any namespace{f' but {listed(refused)}' if refused else ''}"
                     + (", with any resource of the cluster" if cluster else "") + ". Whoever may create or change one of its "
                     "applications decides what runs there. " + (f"Used by {listed(used)}." if used else "No application was seen in it."),
                     ("Argo CD creates the project default this way. " if name == "default" else "")
                     + "Make a project for each team, with its repositories and its namespaces, move the applications there, then "
                     f"take the sources and the destinations from this one ({DOCS}/user-guide/projects/).", "project", name)
            return
        here = [d for d in places if str(d.get("server") or d.get("name")) in (ANY, *ITS_OWN_CLUSTER) and d.get("namespace") in (ANY, own)]
        if here and not {f"!{own}", "!*"} & set(refused):
            self.add("argocd-project-reaches-argocd", f"The project {name} can write where Argo CD keeps its settings", Severity.MEDIUM,
                     f"Its destinations hold the namespace {own}: whoever may write in one of its repositories can change there who is "
                     "an administrator of Argo CD.",
                     f"Name the namespaces of the project one by one, or add the destination !{own}. If only the administrators of "
                     f"Argo CD write in its repositories, accept this finding ({DOCS}/operator-manual/app-any-namespace/).", "project", name)

    def connections(self) -> None:
        for cluster in self.inv.get("clusters") or []:
            if cluster.get("insecure"):
                name = str(cluster.get("name") or urlsplit(str(cluster.get("server"))).netloc)
                self.add("argocd-cluster-not-checked", f"Argo CD does not check that {name} is the right cluster", Severity.HIGH,
                         f"The certificate of {cluster.get('server')} is not verified: whoever is on the way answers in its place, and "
                         "is sent the token Argo CD deploys with.",
                         "Put the authority of the cluster in caData of its Secret, and set insecure to false "
                         f"({DOCS}/operator-manual/declarative-setup/#clusters).", "cluster", name, category="exposure")
        known = {str(r.get("url")): bool(r.get("insecure")) for r in self.inv.get("repositories") or []}
        for app in self.inv.get("applications") or []:
            for url in app.get("repositories") or []:
                known.setdefault(str(url), False)
        plain = sorted(u for u in known if u.startswith("http://"))
        unchecked = sorted(u for u, insecure in known.items() if insecure and u not in plain)
        if plain or unchecked:
            said = [f"over plain HTTP: {listed(plain)}"] if plain else []
            said += [f"without a check of the certificate or of the host key: {listed(unchecked)}"] if unchecked else []
            self.add("argocd-source-not-checked", "What is deployed can be replaced on the way", Severity.HIGH,
                     f"Read {'; '.join(said)}. Whoever is between the repository and Argo CD chooses what is deployed.",
                     "Use an https:// or ssh:// address, and add the authority or the host key in Settings > Repository certificates and "
                     "known hosts instead of skipping the check.", category="supply-chain")
