"""GCP project graph: service accounts and their keys, IAM bindings (project, service account, bucket, secret),
firewall rules, instances and the service account they run as, and with a cluster inventory the pod -> service
account moves of GKE (Workload Identity, the node service account through the metadata server).

Permissions come from the role definitions the collector read (``roles``: role -> the permissions this module
looks at). ``KNOWN_ROLES`` is the fallback for a role whose definition could not be read; it only holds what
Google's role reference states.

Left out rather than guessed: bindings with an IAM condition, deny policies, roles inherited from the folder or
the organization, hierarchical and network firewall policies, VPC Service Controls. An access scope narrower than
``cloud-platform`` limits a token from the metadata server: only its Cloud Storage reads are modelled.
"""
from __future__ import annotations

import re

from aisec.paths import netpol
from aisec.paths.aws import STALE_KEY_DAYS
from aisec.paths.graph import ADMIN, INTERNET, OPEN_CIDRS, AttackGraph

SET_PROJECT_IAM = "resourcemanager.projects.setIamPolicy"
GET_TOKEN = "iam.serviceAccounts.getAccessToken"
CREATE_KEY = "iam.serviceAccountKeys.create"
SET_SA_IAM = "iam.serviceAccounts.setIamPolicy"
ACT_AS = "iam.serviceAccounts.actAs"
READ_OBJECTS = "storage.objects.get"
READ_SECRET = "secretmanager.versions.access"
LAUNCH = ("compute.instances.create", "cloudfunctions.functions.create", "run.services.create", "run.jobs.create")
# the permissions the graph reads: the collector keeps only these from a role definition
WATCHED = frozenset({SET_PROJECT_IAM, GET_TOKEN, CREATE_KEY, SET_SA_IAM, ACT_AS, READ_OBJECTS, READ_SECRET, *LAUNCH})

# Fallback when a role definition could not be read (iam.roles.get refused). Each entry is stated by Google's
# IAM documentation (roles reference, "Roles for service account authentication", basic roles); nothing more.
KNOWN_ROLES: dict[str, frozenset[str]] = {
    "roles/owner": frozenset({SET_PROJECT_IAM}),
    "roles/editor": frozenset({CREATE_KEY}),
    "roles/iam.securityAdmin": frozenset({SET_PROJECT_IAM, SET_SA_IAM}),
    "roles/resourcemanager.projectIamAdmin": frozenset({SET_PROJECT_IAM}),
    "roles/iam.serviceAccountAdmin": frozenset({SET_SA_IAM}),
    "roles/iam.serviceAccountKeyAdmin": frozenset({CREATE_KEY}),
    "roles/iam.serviceAccountTokenCreator": frozenset({GET_TOKEN}),
    "roles/iam.workloadIdentityUser": frozenset({GET_TOKEN}),
    "roles/iam.serviceAccountUser": frozenset({ACT_AS}),
    "roles/storage.admin": frozenset({READ_OBJECTS}),
    "roles/storage.objectAdmin": frozenset({READ_OBJECTS}),
    "roles/storage.objectUser": frozenset({READ_OBJECTS}),
    "roles/storage.objectViewer": frozenset({READ_OBJECTS}),
    "roles/storage.legacyObjectReader": frozenset({READ_OBJECTS}),
    "roles/secretmanager.admin": frozenset({READ_SECRET}),
    "roles/secretmanager.secretAccessor": frozenset({READ_SECRET}),
}
BASIC_ROLES = ("roles/owner", "roles/editor")

CLOUD_PLATFORM = "https://www.googleapis.com/auth/cloud-platform"
STORAGE_SCOPES = frozenset(f"https://www.googleapis.com/auth/devstorage.{s}"
                           for s in ("read_only", "read_write", "full_control"))
PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
DEFAULT_COMPUTE_SA = "-compute@developer.gserviceaccount.com"
GKE_METADATA = "GKE_METADATA"
STOPPED = ("TERMINATED", "STOPPED", "SUSPENDED")

PROJECT = ("project", "")
_KSA_MEMBER = re.compile(r"^serviceAccount:[^\[\]@]+\.svc\.id\.goog\[([^/\]]+)/([^\]]+)\]$")
_KSA_PRINCIPAL = re.compile(r"^principal://iam\.googleapis\.com/projects/[^/]+/locations/global/workloadIdentityPools/"
                            r"[^/]+\.svc\.id\.goog/subject/ns/([^/]+)/sa/([^/]+)$")
# service agents Google creates and manages: not an attacker's way in
_GOOGLE_MANAGED = re.compile(r"^(service-\d+@|\d+@cloudservices\.gserviceaccount\.com$)")


def is_default_compute_sa(email: str) -> bool:
    return email.endswith(DEFAULT_COMPUTE_SA)


class Project:
    """Who holds which watched permission, on the project or on one resource. Building it changes no graph."""

    def __init__(self, inv: dict):
        self.inv = inv
        self.name = inv.get("project", "")
        self.sas = {s["email"]: s for s in inv.get("service_accounts", [])}
        self.roles = inv.get("roles") or {}
        self.nodes: dict[str, tuple[str, str, list[str]]] = {}   # principal node -> (kind, label, keys)
        self.external: set[str] = set()                           # service accounts of another project
        self.grants: dict[str, list[tuple[tuple[str, str], str, frozenset[str]]]] = {}
        self.conditional = 0
        for b in inv.get("bindings", []):
            self._grant(b, PROJECT)
        for kind, items, key in (("sa", inv.get("service_accounts", []), "email"),
                                 ("bucket", inv.get("buckets", []), "name"),
                                 ("secret", inv.get("secrets", []), "name")):
            for item in items:
                for b in item.get("bindings", []):
                    self._grant(b, (kind, item[key]))

    def permissions(self, role: str) -> frozenset[str]:
        if role in self.roles:
            return frozenset(self.roles[role])
        return KNOWN_ROLES.get(role, frozenset())

    def principal(self, member: str) -> str | None:
        """The graph node of an IAM member, or None for one that is not an attacker's way in."""
        if member in PUBLIC_MEMBERS:
            return INTERNET
        ksa = _KSA_MEMBER.match(member) or _KSA_PRINCIPAL.match(member)
        if ksa:
            ns, name = ksa.groups()
            self.nodes.setdefault(f"sa:{ns}/{name}", ("service-account", f"service account {ns}/{name}",
                                                      [f"k8s:{ns}/{name}"]))
            return f"sa:{ns}/{name}"
        kind, _, value = member.partition(":")
        if not value or kind == "deleted":
            return None
        if kind == "serviceAccount":
            if value in self.sas:
                return f"gsa:{value}"
            if _GOOGLE_MANAGED.match(value):
                return None
            self.external.add(value)
            self.nodes.setdefault(f"gsa:{value}", ("external", f"service account {value} (another project)", [value]))
            return f"gsa:{value}"
        if kind in ("user", "group", "domain"):
            label = f"everyone in {value}" if kind == "domain" else f"{kind} {value}"
            self.nodes.setdefault(f"{kind}:{value}", ("user" if kind == "user" else "group", label, [value]))
            return f"{kind}:{value}"
        return None

    def _grant(self, binding: dict, scope: tuple[str, str]) -> None:
        if binding.get("conditional"):
            self.conditional += 1
            return
        perms = self.permissions(binding.get("role", ""))
        for member in binding.get("members", []) if perms else []:
            node = self.principal(member)
            if node:
                self.grants.setdefault(node, []).append((scope, binding["role"], perms))

    def why(self, node: str, perm: str, scope: tuple[str, str] = PROJECT) -> tuple[str, bool] | None:
        """(role, granted on the project?) that gives the permission on the resource, the resource's own first."""
        hits = [(role, s == PROJECT) for s, role, perms in self.grants.get(node, [])
                if perm in perms and s in (PROJECT, scope)]
        return min(hits, key=lambda h: h[1]) if hits else None

    def can(self, node: str, perm: str, scope: tuple[str, str] = PROJECT) -> bool:
        return self.why(node, perm, scope) is not None

    def usable(self, email: str) -> bool:
        return email in self.sas and not self.sas[email].get("disabled")


def _network(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def _applies(rule: dict, inst: dict) -> bool:
    """Does the firewall rule apply to the instance? Its network, then target tags or target service accounts
    (no target = every instance of the network)."""
    if _network(rule.get("network", "")) not in inst.get("networks", []):
        return False
    if rule.get("target_tags"):
        return bool(set(rule["target_tags"]) & set(inst.get("tags", [])))
    if rule.get("target_service_accounts"):
        return inst.get("service_account", "") in rule["target_service_accounts"]
    return True


def _denied(deny: dict, protocol: str, port: str) -> bool:
    return deny.get("protocol") in ("all", protocol) and (not deny.get("ports") or port in deny["ports"])


def open_ports(inv: dict, inst: dict) -> list[tuple[str, str]]:
    """(port, firewall rule) the internet reaches on the instance: enabled ingress rules from 0.0.0.0/0 that apply
    to it. A deny rule from the internet with a higher or equal priority (lower or equal number) removes the ports
    it names exactly; overlapping port ranges are not split."""
    rules = [r for r in inv.get("firewalls", [])
             if r.get("direction", "INGRESS") == "INGRESS" and not r.get("disabled")
             and OPEN_CIDRS & set(r.get("source_ranges", [])) and _applies(r, inst)]
    out = []
    for rule in sorted(rules, key=lambda r: (r.get("priority", 1000), r.get("name", ""))):
        for allow in rule.get("allowed", []):
            protocol = allow.get("protocol", "")
            if protocol not in ("all", "tcp", "udp", "sctp"):
                continue
            for port in allow.get("ports") or ["all"]:
                blocked = any(_denied(d, protocol, port) for r in rules
                              if r.get("priority", 1000) <= rule.get("priority", 1000) for d in r.get("denied", []))
                if not blocked:
                    out.append((port, rule.get("name", "")))
    return out


def _token_moves(g: AttackGraph, p: Project, src: str, email: str, scopes: list[str], how: str, cost: int,
                 fix: str) -> None:
    """A token read from the metadata server: with the cloud-platform scope it is the service account; with
    narrower access scopes only the Cloud Storage reads are modelled."""
    target = f"gsa:{email}"
    if target not in g.nodes or not p.usable(email):
        return
    if CLOUD_PLATFORM in scopes:
        g.add_edge(src, target, how, cost, fix)
    elif STORAGE_SCOPES & set(scopes):
        for b in p.inv.get("buckets", []):
            if p.can(target, READ_OBJECTS, ("bucket", b["name"])) and f"bucket:{b['name']}" in g.nodes:
                g.add_edge(src, f"bucket:{b['name']}", f"{how}; its access scopes limit the token to Cloud Storage",
                           cost, fix)


def _sa_move(p: Project, node: str, email: str, who: str) -> tuple[str, int, str] | None:
    """How the principal becomes the service account, cheapest first, with the fix."""
    scope = ("sa", email)

    def where(on_project: bool) -> str:
        return "the project" if on_project else "this service account"

    hit = p.why(node, GET_TOKEN, scope)
    if hit:
        role, on_project = hit
        if node.startswith("sa:"):
            return (f"Workload Identity: the Kubernetes service account token is exchanged for a token of {email} "
                    f"({role} on {where(on_project)})", 0,
                    f"Reduce the permissions of {email} and keep its {role} binding to the workloads that need it")
        return (f"impersonate {email} ({GET_TOKEN} from {role} on {where(on_project)})", 1,
                f"Remove {role} of {who} on {where(on_project)}")
    hit = p.why(node, CREATE_KEY, scope)
    if hit:
        return (f"create a key for {email} ({CREATE_KEY} from {hit[0]} on {where(hit[1])})", 1,
                f"Remove {hit[0]} of {who} on {where(hit[1])} (constraint iam.disableServiceAccountKeyCreation)")
    hit = p.why(node, SET_SA_IAM, scope)
    if hit:
        return (f"grant itself Token Creator on {email} ({SET_SA_IAM} from {hit[0]} on {where(hit[1])})", 1,
                f"Remove {hit[0]} of {who} on {where(hit[1])}")
    hit = p.why(node, ACT_AS, scope)
    launch = next((perm for perm in LAUNCH if p.can(node, perm)), None)
    if hit and launch:
        return (f"attach {email} to a new VM, function or job and run code as it ({ACT_AS} from {hit[0]} on "
                f"{where(hit[1])}, with {launch})", 2, f"Scope {hit[0]} of {who} to the service accounts it deploys")
    return None


def _build_gcp(inv: dict, g: AttackGraph) -> AttackGraph:
    p = Project(inv)
    g.add_node(ADMIN, "admin", f"project owner ({p.name})" if p.name else "project owner")

    for email, sa in p.sas.items():
        nid = f"gsa:{email}"
        g.add_node(nid, "gcp-service-account", f"service account {email}", [email, sa.get("name", "")])
        stale = [k["age_days"] for k in sa.get("keys", [])
                 if k.get("age_days", 0) >= STALE_KEY_DAYS and not k.get("expired") and not k.get("disabled")]
        if stale and not sa.get("disabled"):
            g.add_edge(INTERNET, nid, f"long-lived service account key ({max(stale)} days old): one leak from a "
                       "laptop, a repository or CI logs is enough", 3,
                       f"Delete the user-managed keys of {email}; use an attached service account or workload "
                       "identity federation instead")
    for b in inv.get("buckets", []):
        g.add_node(f"bucket:{b['name']}", "bucket", f"bucket {b['name']}", [b["name"], f"gs://{b['name']}"])
    for s in inv.get("secrets", []):
        g.add_node(f"secret:{s['name']}", "secret", f"secret {s['name']}", [s["name"]])
    for nid, (kind, label, keys) in p.nodes.items():
        g.add_node(nid, kind, label, keys)
    for email in sorted(p.external):
        g.add_edge(INTERNET, f"gsa:{email}", "compromise of another project (its service account is trusted here)", 3,
                   f"Review what {email} needs in this project")

    for inst in inv.get("instances", []):
        nid = f"instance:{inst['zone']}/{inst['name']}"
        g.add_node(nid, "instance", f"instance {inst['name']}", [inst["name"], *inst.get("tags", [])])
        ports = open_ports(inv, inst)
        if ports and inst.get("public_ips") and inst.get("status") not in STOPPED:
            shown = ", ".join(sorted({port for port, _ in ports}))
            rules = ", ".join(sorted({rule for _, rule in ports}))
            g.add_edge(INTERNET, nid, f"exposed service (port {shown} open to the internet by firewall rule {rules})",
                       1, f"Restrict the source ranges of firewall rule {rules} or remove the external IP of "
                       f"{inst['name']}")
        if inst.get("service_account"):
            _token_moves(g, p, nid, inst["service_account"], inst.get("scopes", []),
                         f"token of {inst['service_account']} from the metadata server (it needs the "
                         "Metadata-Flavor header: code execution, or an SSRF that sets headers)", 2,
                         f"Give {inst['name']} a dedicated service account with the roles it needs"
                         + (" (it runs as the Compute Engine default one)"
                            if is_default_compute_sa(inst["service_account"]) else ""))
        kinds = inst.get("metadata_secrets") or []
        if kinds:
            sid = f"secret:metadata/{inst['zone']}/{inst['name']}"
            g.add_node(sid, "secret", f"credentials in the metadata of {inst['name']} ({', '.join(kinds)})",
                       [inst["name"]])
            g.add_edge(nid, sid, "credentials in the instance metadata (startup script or custom keys), served by "
                       "the metadata server", 2,
                       f"Remove the credentials from the metadata of {inst['name']} (Secret Manager at boot), rotate them")

    for node in sorted(p.grants):
        who = "anyone" if node == INTERNET else g.nodes[node]["label"]
        public = "public binding (allUsers / allAuthenticatedUsers): " if node == INTERNET else ""
        admin = p.why(node, SET_PROJECT_IAM)
        if admin:
            if admin[0] == "roles/owner":
                g.add_edge(node, ADMIN, f"{public}project owner (roles/owner)", 0,
                           f"Replace roles/owner of {who} with the roles it needs")
            else:
                g.add_edge(node, ADMIN, f"{public}grants itself any role ({SET_PROJECT_IAM} from {admin[0]})", 1,
                           f"Remove {admin[0]} of {who} on the project")
            continue
        for email in p.sas:
            move = _sa_move(p, node, email, who) if node != f"gsa:{email}" and p.usable(email) else None
            if move:
                g.add_edge(node, f"gsa:{email}", public + move[0], move[1], move[2])
        for b in inv.get("buckets", []):
            hit = p.why(node, READ_OBJECTS, ("bucket", b["name"]))
            if hit and node == INTERNET:
                g.add_edge(node, f"bucket:{b['name']}", f"public bucket: {hit[0]} for allUsers / allAuthenticatedUsers", 1,
                           f"Remove allUsers / allAuthenticatedUsers from the policy of {b['name']} and enforce "
                           "public access prevention")
            elif hit:
                g.add_edge(node, f"bucket:{b['name']}", f"reads the objects ({hit[0]} on "
                           f"{'the project' if hit[1] else 'the bucket'})", 1,
                           f"Scope the Cloud Storage roles of {who} to the buckets it needs")
        for s in inv.get("secrets", []):
            hit = p.why(node, READ_SECRET, ("secret", s["name"]))
            if hit:
                g.add_edge(node, f"secret:{s['name']}", f"{public}reads the secret ({hit[0]} on "
                           f"{'the project' if hit[1] else 'the secret'})", 1,
                           f"Scope {hit[0]} of {who} to the secrets it needs")
    return g


def _node_instance(node: dict, instances: list[dict]) -> dict | None:
    """The Compute Engine instance behind a Kubernetes node: providerID (gce://project/zone/name), else the node
    name, else a private address."""
    pid = node.get("provider_id", "")
    name = pid.rsplit("/", 1)[-1] if pid.startswith("gce://") else node.get("name", "")
    addresses = set(node.get("addresses", []))
    return next((i for i in instances if i["name"] == name), None) or \
        next((i for i in instances if i.get("private_ip") and i["private_ip"] in addresses), None)


def _cluster(gcp: dict, k8s: dict) -> dict | None:
    """The GKE cluster the Kubernetes inventory was read from: by API endpoint, else the only cluster."""
    clusters = gcp.get("gke_clusters", [])
    host = (k8s.get("cluster") or "").rsplit(":", 1)[0]
    match = [c for c in clusters if host and host in (c.get("endpoint"), c.get("private_endpoint"))]
    return match[0] if match else (clusters[0] if len(clusters) == 1 else None)


def _bridge_k8s_gcp(gcp: dict, k8s: dict, g: AttackGraph) -> None:
    """Nodes are Compute Engine instances: root on a node, or a pod that reaches the Compute Engine metadata
    server, gets the node's service account. (Workload Identity bindings are ordinary IAM members: _build_gcp.)"""
    p = Project(gcp)
    cluster = _cluster(gcp, k8s)
    pools = {pool["name"]: pool for pool in (cluster or {}).get("node_pools", [])}
    for node in k8s.get("nodes", []):
        inst = _node_instance(node, gcp.get("instances", []))
        if not inst or not inst.get("service_account"):
            continue
        email, scopes = inst["service_account"], inst.get("scopes", [])
        fix = f"Give the nodes a service account with the minimum roles (node {node['name']} runs as {email})"
        _token_moves(g, p, "node:cluster", email, scopes, f"root on node {node['name']} reads the token of {email} "
                     "from the metadata server", 0, fix)
        pool = pools.get(node.get("pool", ""))
        if pool:
            exposed = pool.get("metadata_mode") != GKE_METADATA
        else:  # unknown pool: only a cluster without a workload pool is sure to have no GKE metadata server
            exposed = bool(cluster) and not cluster.get("workload_pool")
        for pod in k8s.get("pods", []):
            if pod.get("node") != node["name"]:
                continue
            pid = f"pod:{pod['namespace']}/{pod['name']}"
            if pid not in g.nodes:
                continue
            if pod.get("host_network"):
                _token_moves(g, p, pid, email, scopes, "the pod uses the host network: its metadata requests go to "
                             f"the Compute Engine metadata server of node {node['name']} (token of {email})", 1,
                             f"Remove hostNetwork from {pod['namespace']}/{pod['name']}")
            elif exposed and netpol.egress_to(k8s, pod)[0]:
                _token_moves(g, p, pid, email, scopes, f"the pod reads the token of node service account {email} from "
                             "the Compute Engine metadata server (no GKE metadata server on this node pool)", 1,
                             "Enable Workload Identity Federation for GKE and set workloadMetadataConfig.mode to "
                             f"GKE_METADATA on node pool {node.get('pool') or 'of ' + node['name']}")
