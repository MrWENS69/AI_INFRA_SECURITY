"""GCP project graph: service accounts and their keys, IAM bindings (project, service account, bucket, secret),
firewall rules, instances and the service account they run as, and with a cluster inventory the pod -> service
account moves of GKE (Workload Identity, the node service account through the metadata server).

Permissions come from the role definitions the collector read (``roles``: role -> the permissions this module
looks at). ``KNOWN_ROLES`` is the fallback for a role whose definition could not be read; it only holds what
Google's role reference states.

What applies from above is evaluated when the collector could read it: the role bindings of the folders and the
organization are the project's too (allow policies add up down the hierarchy), and a deny policy attached to the
project or above removes the permissions it names from the principals it names, whatever grants them.

IAM conditions: one that only bounds the time (``request.time < timestamp("...")``) is decided at collection time,
so an expired grant is not a move. One on a resource's name, type or service is decided for each bucket and each
secret of the inventory (gcp_conditions.py): the binding counts for the resources its condition holds for, and
the move says when that is a part of them only. Any other condition, and what such a binding gives on other
kinds of resources, is left out and listed (``Project.unevaluated``).

Deny rules that cannot be decided here are not applied, so the graph stays an upper bound there, and are listed
(``Project.deny_unevaluated``): a rule with a condition (it holds for the resources that carry a tag, which the
inventory does not read), and a rule whose exceptions name a set whose members are not known (a group, a
workforce pool). A principal that is denied only as a member of a group is not known to be denied either.

Left out rather than guessed: hierarchical and network firewall policies, VPC Service Controls, principal access
boundary policies. An access scope narrower than ``cloud-platform`` limits a token from the metadata server: only
its Cloud Storage reads are modelled.
"""
from __future__ import annotations

import re
from datetime import datetime

from aisec.paths import gcp_conditions as cel
from aisec.paths import netpol
from aisec.paths.aws import STALE_KEY_DAYS
from aisec.paths.graph import ADMIN, INTERNET, OPEN_CIDRS, AttackGraph, subtract

SET_PROJECT_IAM = "resourcemanager.projects.setIamPolicy"
GET_TOKEN = "iam.serviceAccounts.getAccessToken"
CREATE_KEY = "iam.serviceAccountKeys.create"
SET_SA_IAM = "iam.serviceAccounts.setIamPolicy"
ACT_AS = "iam.serviceAccounts.actAs"
READ_OBJECTS = "storage.objects.get"
READ_SECRET = "secretmanager.versions.access"
READ_IMAGE = "artifactregistry.repositories.downloadArtifacts"
WRITE_IMAGE = "artifactregistry.repositories.uploadArtifacts"
LAUNCH = ("compute.instances.create", "cloudfunctions.functions.create", "run.services.create", "run.jobs.create")
# the permissions the graph reads: the collector keeps only these from a role definition
WATCHED = frozenset({SET_PROJECT_IAM, GET_TOKEN, CREATE_KEY, SET_SA_IAM, ACT_AS, READ_OBJECTS, READ_SECRET, READ_IMAGE,
                     WRITE_IMAGE, *LAUNCH})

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
    "roles/artifactregistry.reader": frozenset({READ_IMAGE}),
    "roles/artifactregistry.viewer": frozenset({READ_IMAGE}),
    "roles/artifactregistry.writer": frozenset({READ_IMAGE, WRITE_IMAGE}),
    "roles/artifactregistry.editor": frozenset({READ_IMAGE, WRITE_IMAGE}),
    "roles/artifactregistry.repoAdmin": frozenset({READ_IMAGE, WRITE_IMAGE}),
    "roles/artifactregistry.admin": frozenset({READ_IMAGE, WRITE_IMAGE}),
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


# ---------------------------------------------------------------- IAM conditions
ACTIVE, EXPIRED, NOT_STARTED, NOT_EVALUATED = "active", "expired", "not-started", "not-evaluated"
_TIME_BOUND = re.compile(r"""^\s*request\.time\s*(<=|<|>=|>)\s*timestamp\(\s*(["'])([^"']+)\2\s*\)\s*$""")


def condition_state(expression: str, now: datetime) -> str:
    """What a condition comes to at ``now`` when it only bounds the time: one comparison of ``request.time`` with a
    ``timestamp("...")``, or several joined by ``&&``. Anything else is not evaluated."""
    state = ACTIVE
    for part in expression.split("&&"):
        m = _TIME_BOUND.match(part)
        if not m:
            return NOT_EVALUATED
        try:
            bound = datetime.fromisoformat(m.group(3).replace("Z", "+00:00"))
            if bound.tzinfo is None:
                return NOT_EVALUATED
            op = m.group(1)
            if op.startswith("<") and not (now < bound or (op == "<=" and now == bound)):
                state = EXPIRED
            elif op.startswith(">") and not (now > bound or (op == ">=" and now == bound)) and state == ACTIVE:
                state = NOT_STARTED
        except ValueError:
            return NOT_EVALUATED
    return state


def applies(binding: dict) -> bool:
    """Does this role binding count? One without a condition, or with a time bound that held when it was read."""
    if not binding.get("conditional"):
        return True
    return (binding.get("condition") or {}).get("state") == ACTIVE


# ---------------------------------------------------------------- deny policies
# service part of a permission -> the service name deny policies use ({service_fqdn}/{resource}.{verb})
_DENY_SERVICE = {"resourcemanager": "cloudresourcemanager.googleapis.com"}
_SA_PRINCIPAL = "principal://iam.googleapis.com/projects/-/serviceAccounts/"
_EVERYONE = "principalSet://goog/public:all"
_ALL_SAS = re.compile(r"^principalSet://cloudresourcemanager\.googleapis\.com/(projects|folders|organizations)/([^/]+)"
                      r"/type/ServiceAccount$")


def deny_form(permission: str) -> str:
    """``iam.serviceAccountKeys.create`` as deny policies write it: ``iam.googleapis.com/serviceAccountKeys.create``."""
    service, _, rest = permission.partition(".")
    return f"{_DENY_SERVICE.get(service, service + '.googleapis.com')}/{rest}"


def _names_permission(entries: list[str], permission: str) -> bool:
    """Is the permission named by one of these entries of a deny rule? Exactly, or by one of the three permission
    groups Google documents: ``FQDN/RESOURCE.*``, ``FQDN/*.VERB`` and ``FQDN/*.*``."""
    wanted = deny_form(permission)
    service, _, rest = wanted.partition("/")
    resource, _, verb = rest.rpartition(".")
    for entry in entries:
        if entry == wanted:
            return True
        e_service, _, e_rest = entry.partition("/")
        e_resource, _, e_verb = e_rest.rpartition(".")
        if e_service == service and "*" in (e_resource, e_verb) \
                and e_resource in ("*", resource) and e_verb in ("*", verb):
            return True
    return False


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
        self.conditional = 0                       # bindings left out: a condition that is not evaluated
        self.expired = 0                           # bindings left out: a time bound that has passed (or not begun)
        self.unevaluated: list[dict] = []          # those conditions: role, title, expression
        # bindings with a condition on the resource, decided per bucket and per secret:
        # principal node -> [(scope of the binding, role, permissions, title, {resource scope: all | some})]
        self.narrowed: dict[str, list[tuple[tuple[str, str], str, frozenset[str], str, dict]]] = {}
        self.number = str(inv.get("project_number") or "")
        self.above = [(a["type"], str(a["id"])) for a in inv.get("ancestors") or []]   # nearest first
        # who is in the groups the bindings name (their direct members): group address -> its members' nodes
        self.groups: dict[str, dict] = inv.get("groups") or {}
        self.memberships: list[tuple[str, str]] = []      # (member node, group address)
        self.nested: list[tuple[str, str]] = []           # (group that is a member, group it is in): not followed
        self.deny_rules = [{**rule, "policy": d.get("name", ""), "attached_to": d.get("attached_to", "")}
                           for d in inv.get("deny_policies") or [] for rule in d.get("rules") or []]
        self.deny_unevaluated: list[str] = []      # deny rules that were not applied, and why
        self.denied: set[tuple[str, str, str]] = set()   # (principal node, permission, policy) that a rule removed
        for email, group in sorted(self.groups.items()):
            for member in group.get("members") or []:
                if member.startswith("group:"):
                    self.nested.append((member.partition(":")[2], email))
                    continue
                node = self.principal(member)
                if node:
                    self.memberships.append((node, email))
        for rule in self.deny_rules:
            why = ""
            if rule.get("condition"):
                why = "it has a condition on resource tags"
            elif any(self._is("", e) is None for e in rule.get("exception_principals") or []):
                why = "its exceptions name a group or a pool, whose members are not known"
            rule["skipped"] = why
            if why:
                self.deny_unevaluated.append(f"{rule['policy']} ({rule['attached_to']}): {why}")
        for b in inv.get("bindings", []):
            self._grant(b, PROJECT)
        for a in inv.get("ancestors") or []:       # set on a folder or the organization: the project inherits them
            for b in a.get("bindings") or []:
                self._grant(b, (a["type"], str(a["id"])))
        for kind, items, key in (("sa", inv.get("service_accounts", []), "email"),
                                 ("bucket", inv.get("buckets", []), "name"),
                                 ("secret", inv.get("secrets", []), "name"),
                                 ("repository", inv.get("repositories", []), "name")):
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
        if not applies(binding):
            condition = binding.get("condition") or {}
            if condition.get("state") in (EXPIRED, NOT_STARTED):
                self.expired += 1
            elif not self._narrowed(binding, scope):
                self.conditional += 1
                self.unevaluated.append({"role": binding.get("role", ""), "title": condition.get("title", ""),
                                         "expression": condition.get("expression", ""),
                                         "on": " ".join(scope).strip()})
            return
        perms = self.permissions(binding.get("role", ""))
        for member in binding.get("members", []) if perms else []:
            node = self.principal(member)
            if node:
                self.grants.setdefault(node, []).append((scope, binding["role"], perms))

    def _narrowed(self, binding: dict, scope: tuple[str, str]) -> bool:
        """A binding whose condition is on the resource: decided for the buckets and the secrets it may be about.
        False when something of it stays undecided (the caller then lists it): an expression that is not read
        here, a resource it could not be decided for, or permissions on other kinds of resources."""
        tree = cel.parse((binding.get("condition") or {}).get("expression", ""))
        perms = self.permissions(binding.get("role", ""))
        reads = perms & {READ_OBJECTS, READ_SECRET}
        if tree is None or not reads:
            return False
        about = [(kind, item[key]) for kind, items, key, perm in (
            ("bucket", self.inv.get("buckets", []), "name", READ_OBJECTS),
            ("secret", self.inv.get("secrets", []), "name", READ_SECRET))
            for item in items if perm in reads and (scope == (kind, item[key]) or scope[0] not in ("bucket", "secret", "sa"))]
        verdicts = {r: cel.evaluate(tree, cel.Family(r[0], r[1], self.number)) for r in about}
        holds = {r: v for r, v in verdicts.items() if v in (cel.ALL, cel.SOME)}
        title = (binding.get("condition") or {}).get("title", "")
        for member in binding.get("members", []) if holds else []:
            node = self.principal(member)
            if node:
                self.narrowed.setdefault(node, []).append((scope, binding["role"], reads, title, holds))
        return cel.UNDECIDED not in verdicts.values() and perms == reads

    def _is(self, node: str, principal: str) -> bool | None:
        """Is the graph node this principal of a deny rule? None when it cannot be known (a group's members)."""
        if principal == _EVERYONE:
            return True
        kind, _, value = node.partition(":")
        if principal.startswith(_SA_PRINCIPAL):
            return kind == "gsa" and value == principal[len(_SA_PRINCIPAL):]
        if principal.startswith("principal://goog/subject/"):
            return kind == "user" and value == principal.rsplit("/", 1)[-1]
        if principal.startswith("principalSet://goog/group/"):
            # the group itself when a binding names it, and its direct members when they were read. Otherwise, and
            # for a group with a nested group or read in part, whether the node is one of its members is not known
            email = principal.rsplit("/", 1)[-1]
            if (kind, value) == ("group", email) or (node, email) in self.memberships:
                return True
            known = self.groups.get(email) or {}
            whole = "members" in known and not known.get("members_truncated") and not any(
                m.startswith("group:") for m in known["members"])
            return False if whole else None
        every = _ALL_SAS.match(principal)
        if every:
            level, ident = every.groups()
            ours = (level == "projects" and ident in (self.number, self.name)) or (level[:-1], ident) in self.above
            return kind == "gsa" and value in self.sas and ours
        ksa = _KSA_PRINCIPAL.match(principal)
        if ksa:
            return node == "sa:{}/{}".format(*ksa.groups())
        return None   # workforce and workload pools, customer ids, deleted principals: members not known

    def denies(self, node: str, perm: str) -> str:
        """The deny policy that takes this permission from the principal, or ''. Deny wins over any allow, on the
        project and everything in it."""
        for rule in self.deny_rules:
            if rule["skipped"] or not _names_permission(rule.get("denied_permissions") or [], perm) \
                    or _names_permission(rule.get("exception_permissions") or [], perm):
                continue
            if any(self._is(node, d) is True for d in rule.get("denied_principals") or []) \
                    and not any(self._is(node, e) is True for e in rule.get("exception_principals") or []):
                self.denied.add((node, perm, rule["policy"]))
                return rule["policy"]
        return ""

    def blocked(self) -> list[tuple[str, str, str]]:
        """(principal node, permission, deny policy) for every watched permission a role gives and a deny policy
        takes away: what the deny policies are worth in this project."""
        out = []
        for node in sorted(self.grants):
            for perm in sorted({perm for _, _, perms in self.grants[node] for perm in perms}):
                policy = self.denies(node, perm)
                if policy:
                    out.append((node, perm, policy))
        return out

    def why(self, node: str, perm: str, scope: tuple[str, str] = PROJECT) -> tuple[str, bool, str] | None:
        """(role, granted above the resource?, where) that gives the permission on the resource: the resource's own
        binding first, then the project's, then the nearest ancestor's. None when no binding gives it, or when a
        deny policy takes it away."""
        order = {PROJECT: 1, **{level: n for n, level in enumerate(self.above, 2)}}
        hits = [(0 if s == scope and s != PROJECT else order[s], role, s) for s, role, perms in self.grants.get(node, [])
                if perm in perms and (s == scope or s in order)]
        for s, role, perms, title, holds in self.narrowed.get(node, []):   # after a grant without condition
            if perm in perms and scope in holds and (s == scope or s in order):
                label = f'{role} with condition "{title}"' if title else f"{role} with a condition"
                part = ", which holds for a part of them only," if holds[scope] == cel.SOME else ""
                hits.append(((0 if s == scope else order[s]) + 0.5, label + part, s))
        if not hits or self.denies(node, perm):
            return None
        rank, role, level = min(hits, key=lambda h: h[0])
        return role, rank > 0, "the project" if level == PROJECT else (f"{level[0]} {level[1]}" if rank > 1 else "")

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


ALL_PORTS = (0, 65535)
PROTOCOLS = ("tcp", "udp", "sctp")


def _spans(entry: dict) -> list[tuple[int, int]]:
    """The port ranges of an allowed / denied entry of a firewall rule: none listed is every port. A port that is
    not a number or a range (the API accepts nothing else) is left out."""
    out = []
    for spec in entry.get("ports") or ["0-65535"]:
        lo, _, hi = str(spec).partition("-")
        try:
            out.append((int(lo), int(hi or lo)))
        except ValueError:
            continue
    return out


def _show(lo: int, hi: int) -> str:
    return "all" if (lo, hi) == ALL_PORTS else (str(lo) if lo == hi else f"{lo}-{hi}")


def _vpc_allowed(inv: dict, inst: dict) -> list[tuple[tuple[int, int], str, str]]:
    """(port range, protocol, firewall rule) the VPC firewall rules let in from the internet: enabled ingress rules
    from 0.0.0.0/0 that apply to the instance. A deny rule from the internet with a higher or equal priority (lower
    or equal number) takes its ports out of what the rule allows, splitting a range it covers in part."""
    rules = _vpc_rules(inv, inst)
    out = []
    for rule in sorted(rules, key=lambda r: (r.get("priority", 1000), r.get("name", ""))):
        for allow in rule.get("allowed", []):
            protocol = allow.get("protocol", "")
            if protocol not in ("all", *PROTOCOLS):
                continue
            denied = [span for r in rules if r.get("priority", 1000) <= rule.get("priority", 1000)
                      for d in r.get("denied", []) if d.get("protocol") in ("all", protocol) for span in _spans(d)]
            for span in _spans(allow):
                out += [(piece, protocol, rule.get("name", "")) for piece in subtract(span, denied)]
    return out


def _vpc_rules(inv: dict, inst: dict) -> list[dict]:
    return [r for r in inv.get("firewalls", [])
            if r.get("direction", "INGRESS") == "INGRESS" and not r.get("disabled")
            and OPEN_CIDRS & set(r.get("source_ranges", [])) and _applies(r, inst)]


def _common(span: tuple[int, int], spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    return [(max(span[0], lo), min(span[1], hi)) for lo, hi in spans if max(span[0], lo) <= min(span[1], hi)]


def _policy_rule(rule: dict, inst: dict, network: str, policy: str = "") -> bool | str:
    """Does a firewall policy rule decide for the internet on this instance? False when it is not about it; a
    sentence when that cannot be said from the inventory (the rule is then left aside and listed). ``policy``: the
    name of its policy, to tell whether a rule with secure tag targets came back for the instance."""
    if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled"):
        return False
    if rule.get("target_networks") and network not in rule["target_networks"]:
        return False
    if rule.get("target_service_accounts") and inst.get("service_account", "") not in rule["target_service_accounts"]:
        return False
    ranges = set(rule.get("source_ranges") or [])
    if not (OPEN_CIDRS & ranges or (not ranges and rule.get("source_type") == "INTERNET")):
        return False      # from named sources: it neither opens a port to everyone nor closes it for everyone
    if rule.get("target_secure_tags"):
        if "tag_rules" not in inst:
            return ("it targets secure tags, and the rules that apply to this instance could not be read"
                    if inst.get("tag_rules_not_read") else "it targets secure tags, which are not read on the instances")
        if [policy, rule.get("priority", 0)] not in inst["tag_rules"]:
            return False      # Google did not return it for this instance: its tags are not the rule's targets
    if rule.get("other_sources"):
        return f"it combines the internet with other source parameters ({', '.join(rule['other_sources'])})"
    if rule.get("destination_ranges"):
        return "it names destination ranges"
    if rule.get("action") not in ("allow", "deny", "goto_next"):
        return f"its action is {rule.get('action') or 'not given'}"
    return True if rule.get("layer4") else "it names no protocol"


def _by_node(inv: dict, hierarchical: list[dict]) -> tuple[list[dict], str]:
    """(the hierarchical firewall policies in Google's order of evaluation, "") or ([], why they cannot be ordered).
    Google: the policy of the organization first, then the "folder ancestors, from the top-level folder down to the
    folder that contains the target resource's project". A policy is tied to its node by its short name, which an
    effective policy and an association both give, and which "should be unique in the organization"."""
    nodes = list(reversed(inv.get("ancestors") or []))      # the inventory has them nearest first
    rank: dict[str, int] = {}
    for i, node in enumerate(nodes):
        names = node.get("firewall_policies")
        if names is None:
            return [], f"the firewall policy associated to {node.get('type', '')} {node.get('id', '')} was not read"
        for name in names:
            if name in rank:
                return [], f"firewall policy {name} is associated to several nodes above the project"
            rank[name] = i
    for pol in hierarchical:
        name = pol.get("short_name") or ""
        if not name:
            return [], f"hierarchical firewall policy {pol.get('name', '')} has no short name"
        if name not in rank:
            return [], f"firewall policy {name} is associated to none of the nodes read above the project"
    if len({pol["short_name"] for pol in hierarchical}) < len(hierarchical):
        return [], "two hierarchical firewall policies have the same short name"
    return sorted(hierarchical, key=lambda pol: rank[pol["short_name"]]), ""


def _layers(inv: dict, inst: dict) -> tuple[list[tuple[tuple[int, int], str]], list[str]] | None:
    """(what the internet reaches, what was left aside) once the firewall policies of the instance's network are
    taken into account, or None when there is none to apply. Google's numbered order of evaluation: the
    hierarchical policies, the regional system policies, then the VPC firewall rules, the global network policies
    and the regional network policies (the VPC rules last of those three when the network says
    BEFORE_CLASSIC_FIREWALL), then the implied deny. In a policy the first rule that matches decides: allow, deny,
    or goto_next, which hands the traffic to the next step, as no match does.

    The policies are the ones read for the instance's region when there are any (they include the global and the
    hierarchical ones); else the ones read for the network, and the regional ones are said to be missing."""
    networks = inst.get("networks") or []
    setting = next((s for s in inv.get("firewall_policies") or [] if s.get("network") in networks), None)
    regional = ((setting or {}).get("regional") or {}).get(inst.get("region") or "")
    if not setting or not (setting.get("policies") or (regional or {}).get("policies")):
        return None
    if len(networks) > 1:
        return [(span, name) for span, _protocol, name in _vpc_allowed(inv, inst)], [
            f"instance {inst.get('name', '')} is in several networks: their firewall policies are not applied to it"]
    network, notes = networks[0], []
    if regional and "policies" in regional:
        policies = regional["policies"]
    else:
        policies = setting["policies"]
        if "regional" in setting:     # not in an inventory written before the regional policies were read
            notes.append(f"the regional firewall policies of network {network} in region {inst['region']} could not "
                         "be read: they are not applied" if inst.get("region") else
                         f"the region of instance {inst.get('name', '')} is not known: the regional firewall policies "
                         f"of network {network} are not applied to it")
    by_priority = lambda pol: pol.get("priority") or 0   # noqa: E731
    first = [pol for pol in policies if pol.get("type") in ("HIERARCHY", "SYSTEM")]
    first += [pol for pol in policies if pol.get("type") == "SYSTEM_REGIONAL"]
    after = sorted((pol for pol in policies if pol.get("type") == "NETWORK"), key=by_priority)
    after += sorted((pol for pol in policies if pol.get("type") == "NETWORK_REGIONAL"), key=by_priority)
    placed = ("HIERARCHY", "SYSTEM", "SYSTEM_REGIONAL", "NETWORK", "NETWORK_REGIONAL")
    notes += [f"firewall policy {pol.get('short_name') or pol.get('name', '')} of network {network} has a type "
              f"Google's order of evaluation does not place ({pol.get('type') or 'none'}): left aside"
              for pol in policies if pol.get("type") not in placed]
    hierarchical = [pol for pol in first if pol.get("type") == "HIERARCHY"]
    if len(hierarchical) > 1:
        ordered, why = _by_node(inv, hierarchical)
        if ordered:      # in place: the system policies keep where the API put them
            turn = iter(ordered)
            first = [next(turn) if pol.get("type") == "HIERARCHY" else pol for pol in first]
        else:
            notes.append(f"several hierarchical firewall policies apply to network {network}: they are taken in the "
                         f"order the API returned them, which Google does not document as the order of evaluation ({why})")
    steps = [*first, *([None, *after] if setting.get("order") != "BEFORE_CLASSIC_FIREWALL" else [*after, None])]
    vpc, matched = _vpc_allowed(inv, inst), _vpc_rules(inv, inst)
    found: list[tuple[tuple[int, int], str]] = []
    for protocol in PROTOCOLS:
        entering = [ALL_PORTS]
        for policy in steps:
            if policy is None:      # the VPC firewall rules: what they allow, and what none of them matches goes on
                found += [(piece, name) for span, label, name in vpc if label in ("all", protocol)
                          for piece in _common(span, entering)]
                taken = [span for r in matched for e in [*r.get("allowed", []), *r.get("denied", [])]
                         if e.get("protocol") in ("all", protocol) for span in _spans(e)]
                entering = [piece for e in entering for piece in subtract(e, taken)]
                continue
            label = policy.get("short_name") or policy.get("name", "")
            onward: list[tuple[int, int]] = []
            for rule in sorted(policy.get("rules", []), key=lambda r: r.get("priority", 0)):
                decides = _policy_rule(rule, inst, network, policy.get("name", ""))
                spans = [span for l4 in rule.get("layer4") or [] if l4.get("protocol") in ("all", protocol)
                         for span in ([ALL_PORTS] if l4.get("protocol") == "all" else _spans(l4))]
                hit = [piece for span in spans for piece in _common(span, entering)]
                if decides is False or not hit:
                    continue
                name = f"rule {rule.get('name') or rule.get('priority')} of firewall policy {label}"
                if decides is not True:
                    notes.append(f"{name} was left aside: {decides}")
                    continue
                entering = [piece for e in entering for piece in subtract(e, hit)]
                if rule["action"] == "allow":
                    found += [(piece, name) for piece in hit]
                elif rule["action"] == "goto_next":
                    onward += hit
            entering += onward      # no match in a policy is an implied goto_next
    return found, list(dict.fromkeys(notes))


def open_ports(inv: dict, inst: dict) -> list[tuple[str, str]]:
    """(port, firewall rule) the internet reaches on the instance. Without firewall policies: what the VPC firewall
    rules let in (``_vpc_allowed``). With them (``firewall_policies`` of the inventory): Google's order of
    evaluation (``_layers``)."""
    layered = _layers(inv, inst)
    if layered is None:
        return [(_show(*span), name) for span, _protocol, name in _vpc_allowed(inv, inst)]
    return [(_show(*span), name) for span, name in sorted(set(layered[0]))]


def group_notes(inv: dict) -> list[str]:
    """What is not known of the groups the bindings name: members that could not be read, a group read in part, a
    group that is a member of another (its members are not given the other group's roles)."""
    groups = inv.get("groups") or {}
    notes = [f"the members of group {email} were not read" for email, g in sorted(groups.items()) if g.get("members_not_read")]
    notes += [f"group {email} has more members than were read" for email, g in sorted(groups.items()) if g.get("members_truncated")]
    notes += [f"group {member.partition(':')[2]} is a member of group {email}: nested groups are not followed"
              for email, g in sorted(groups.items()) for member in g.get("members") or [] if member.startswith("group:")]
    return notes


def firewall_policy_notes(inv: dict) -> list[str]:
    """What was left aside when the firewall policies were applied, and what could not be read."""
    notes = [f"the effective firewalls of network {s.get('network', '')} could not be read: its firewall policies "
             "are not applied" for s in inv.get("firewall_policies") or [] if s.get("not_read")]
    for inst in inv.get("instances", []):
        if not inst.get("public_ips"):      # no public address: no rule changes what the internet reaches on it
            continue
        layered = _layers(inv, inst)
        notes += layered[1] if layered else []
    return list(dict.fromkeys(notes))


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

    def where(hit: tuple[str, bool, str]) -> str:
        return hit[2] or "this service account"

    hit = p.why(node, GET_TOKEN, scope)
    if hit:
        role = hit[0]
        if node.startswith("sa:"):
            return (f"Workload Identity: the Kubernetes service account token is exchanged for a token of {email} "
                    f"({role} on {where(hit)})", 0,
                    f"Reduce the permissions of {email} and keep its {role} binding to the workloads that need it")
        return (f"impersonate {email} ({GET_TOKEN} from {role} on {where(hit)})", 1,
                f"Remove {role} of {who} on {where(hit)}")
    hit = p.why(node, CREATE_KEY, scope)
    if hit:
        return (f"create a key for {email} ({CREATE_KEY} from {hit[0]} on {where(hit)})", 1,
                f"Remove {hit[0]} of {who} on {where(hit)} (constraint iam.disableServiceAccountKeyCreation)")
    hit = p.why(node, SET_SA_IAM, scope)
    if hit:
        return (f"grant itself Token Creator on {email} ({SET_SA_IAM} from {hit[0]} on {where(hit)})", 1,
                f"Remove {hit[0]} of {who} on {where(hit)}")
    hit = p.why(node, ACT_AS, scope)
    launch = next((perm for perm in LAUNCH if p.can(node, perm)), None)
    if hit and launch:
        return (f"attach {email} to a new VM, function or job and run code as it ({ACT_AS} from {hit[0]} on "
                f"{where(hit)}, with {launch})", 2, f"Scope {hit[0]} of {who} to the service accounts it deploys")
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
    for member, email in p.memberships:      # what a group holds, each of its members holds
        if f"group:{email}" in g.nodes and member in g.nodes:
            g.add_edge(member, f"group:{email}", f"member of group {email}: what the group holds, each member holds", 0,
                       f"Remove {g.nodes[member]['label']} from {email}, or give the group only what every member may hold")
    for email in sorted(p.external):
        g.add_edge(INTERNET, f"gsa:{email}", "compromise of another project (its service account is trusted here)", 3,
                   f"Review what {email} needs in this project")

    for inst in inv.get("instances", []):
        nid = f"instance:{inst['zone']}/{inst['name']}"
        g.add_node(nid, "instance", f"instance {inst['name']}", [inst["name"], *inst.get("tags", [])])
        ports = open_ports(inv, inst)
        reached = bool(inst.get("public_ips")) and inst.get("status") not in STOPPED
        g.nodes[nid]["open_ports"] = sorted({port for port, _ in ports}) if reached else []
        g.nodes[nid]["names"] = [inst["name"], f"{inst['zone']}/{inst['name']}"]     # a name is unique in its zone
        if ports and reached:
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

    for node in sorted({*p.grants, *p.narrowed}):   # a grant, with or without a condition on the resource
        who = "anyone" if node == INTERNET else g.nodes[node]["label"]
        public = "public binding (allUsers / allAuthenticatedUsers): " if node == INTERNET else ""
        admin = p.why(node, SET_PROJECT_IAM)
        if admin:
            inherited = "" if admin[2] == "the project" else f", inherited from {admin[2]}"
            if admin[0] == "roles/owner":
                g.add_edge(node, ADMIN, f"{public}project owner (roles/owner{inherited})", 0,
                           f"Replace roles/owner of {who} with the roles it needs" + (f" on {admin[2]}" if inherited else ""))
            else:
                g.add_edge(node, ADMIN, f"{public}grants itself any role ({SET_PROJECT_IAM} from {admin[0]}{inherited})",
                           1, f"Remove {admin[0]} of {who} on {admin[2]}")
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
                           f"{hit[2] or 'the bucket'})", 1,
                           f"Scope the Cloud Storage roles of {who} to the buckets it needs")
        for s in inv.get("secrets", []):
            hit = p.why(node, READ_SECRET, ("secret", s["name"]))
            if hit:
                g.add_edge(node, f"secret:{s['name']}", f"{public}reads the secret ({hit[0]} on "
                           f"{hit[2] or 'the secret'})", 1,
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
