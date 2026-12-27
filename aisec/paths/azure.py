"""Azure subscription graph: role assignments evaluated against the role definitions (actions, notActions and
their data-plane counterparts, wildcards, scope inheritance), network security groups, virtual machines and their
managed identities, federated credentials, storage accounts, key vaults, and with a cluster inventory the pod ->
managed identity moves of AKS.

Scale sets: in Uniform orchestration a scale set is one node (its instances share the network profile and the
identities, and are not virtual machines of their own); in Flexible orchestration the instances are ordinary
virtual machines. A scale set that does not state its mode is read as Uniform.

Network rules: a rule whose destination is an application security group applies to the interfaces that are
members of it; one whose source is such a group is about its members, not the internet. A deny rule takes its
ports out of the allow rules that come after it, splitting a range it covers in part.

Resource firewalls: a storage account or a key vault closed to public networks (public network access disabled,
or a firewall that denies by default) is still a target, at a higher cost: the credential has to be used from a
network it lets in, and the move says which ones (subnets of its virtual network rules, address ranges, approved
private endpoints). A machine that is in one of them, and carries an identity with access, reaches the resource
at the cost of an open one: its subnet is named by a virtual network rule, or a private endpoint of the resource
is in its virtual network. A resource that lets no network in is not a target. Not followed: peered virtual
networks and on-premises links towards a private endpoint, the trusted services exception, and address ranges
(Microsoft: they have no effect on requests from the region of the resource, so they do not let a machine of
the subscription in).

Microsoft Entra ID, when the inventory has it (read through Microsoft Graph): an application's client secret
older than 90 days is a way in, as an old access key is; the owners of an application, and the Application
Administrators, can add a secret to it and sign in as it; a Global Administrator can elevate access to assign
roles on every subscription, and a Privileged Role Administrator can make itself one. Principals are then named.
A user the graph names who has no multifactor method it may use (the authentication methods report) is a way in,
as an AWS console user without MFA is, unless Conditional Access closes its sign-in (conditional_access.py).
Where it closes it on Azure management alone, the account is a way in through Microsoft Graph and to the data of
resources, not through Azure Resource Manager: a second node carries those moves (Subscription._password_sessions).
The members of the groups the graph names (nested groups flattened) hold what the group holds.
A workload that holds one of the application permissions on Microsoft Graph that Microsoft puts a caution on
reaches the directory, the other applications or a group without any role (_graph_permission_moves).

An eligible role assignment the user activates without an approval is one more step (Subscription._eligible).

Left out rather than guessed: role assignments with a condition, deny assignments, eligible group membership,
the Conditional Access policies that are not decided, the users the graph does not name, the groups a principal is in when no role names them, directory roles
scoped to an administrative unit, the delegated permissions of an application, Front Door, Azure
Firewall and other network appliances in front of a machine (public load balancers and application gateways are
followed: open_ports, published).
"""
from __future__ import annotations

import functools
import ipaddress
import re

from aisec.paths import netpol
from aisec.paths.aws import STALE_KEY_DAYS
from aisec.paths.conditional_access import ARM, GRAPH, SignIn, sign_in
from aisec.paths.graph import ADMIN, INTERNET, K8S_ADMIN, AttackGraph, subtract

ASSIGN_ROLES = "Microsoft.Authorization/roleAssignments/write"
# Run Command: the action form and the managed form ("requires the ... runCommands/write permission")
RUN_COMMAND = ("Microsoft.Compute/virtualMachines/runCommand/action", "Microsoft.Compute/virtualMachines/runCommands/write")
VM_WRITE = "Microsoft.Compute/virtualMachines/write"
VMSS_WRITE = "Microsoft.Compute/virtualMachineScaleSets/write"
VMSS_RUN_COMMAND = ("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action",
                    "Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write")
ASSIGN_IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"
ADD_FEDERATED = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write"
LIST_KEYS = "Microsoft.Storage/storageAccounts/listkeys/action"
READ_BLOBS = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"       # data action
VAULT_WRITE = "Microsoft.KeyVault/vaults/write"
READ_SECRET = "Microsoft.KeyVault/vaults/secrets/getSecret/action"                         # data action
AKS_ADMIN = "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action"

OWNER = "Owner"
# Microsoft Entra directory roles the graph reads, by template id (Microsoft's built-in roles reference)
# application permissions on Microsoft Graph, as Microsoft's permissions reference names them
GRAPH_ROLES, GRAPH_GRANTS, GRAPH_APPS = ("RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
                                         "Application.ReadWrite.All")
GRAPH_GROUPS = ("GroupMember.ReadWrite.All", "Group.ReadWrite.All")
# the three Microsoft's permissions reference puts a caution on, with what it says of each
GRAPH_ESCALATION = {
    GRAPH_ROLES: f"{GRAPH_ROLES} adds and removes members of Microsoft Entra roles: Microsoft warns that it lets an "
                 "application grant additional privileges to itself, other applications or any user.",
    GRAPH_GRANTS: f"{GRAPH_GRANTS} grants application permissions on any API, Microsoft Graph included: Microsoft "
                  "warns that it lets an application grant additional privileges to itself, other applications or "
                  "any user.",
    GRAPH_APPS: f"{GRAPH_APPS} manages every application and service principal: Microsoft warns that managing "
                "credentials lets an application act as other entities and use the privileges they were granted.",
}
ELIGIBLE = "+eligible"      # suffix of the node of a user once its eligible roles are activated
# suffix of the node of an account signed in with its password alone where Conditional Access asks for more on
# Azure Resource Manager only: what it does through Microsoft Graph and on the data of resources, and nothing that
# goes through Azure Resource Manager. The groups it is in get such a node too.
PASSWORD = "+password"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
ROLE_ADMIN = "e8611ab8-c189-46e8-94e1-60213ab1f814"            # Privileged Role Administrator
APP_ADMINS = ("9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",          # Application Administrator
              "158c047a-c907-4556-b7ef-446551a6b5f7")          # Cloud Application Administrator
# The roles that change a Conditional Access policy, a request to Microsoft Graph (PATCH
# /identity/conditionalAccess/policies/{id}). Its reference names "Security Administrator" and "Conditional Access
# Administrator" as the least privileged ones; Global Administrator "can manage all aspects of Microsoft Entra ID"
# (Microsoft Entra built-in roles, where the three template ids are read).
POLICY_ADMINS = {"194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
                 "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
                 GLOBAL_ADMIN: "Global Administrator"}
ANY_SOURCE = {"*", "any", "internet", "0.0.0.0/0", "::/0"}   # every address, or the Internet service tag
ALL_PORTS = (0, 65535)
PUBLIC_CONTAINER = ("Blob", "Container")
AKS_SUBJECT = re.compile(r"^system:serviceaccount:([^:]+):([^:]+)$")


@functools.lru_cache(maxsize=4096)
def _pattern(action: str) -> re.Pattern:
    """An action pattern of a role definition: case-insensitive, ``*`` matches anything. A ``/*/`` also matches a
    single ``/``: Managed Identity Operator lists ``userAssignedIdentities/*/assign/action`` for the action
    ``userAssignedIdentities/assign/action``."""
    parts = [".*".join(re.escape(x) for x in piece.split("*")) for piece in action.split("/*/")]
    return re.compile("^" + "/(?:.*/)?".join(parts) + "$", re.IGNORECASE)


def grants(role: dict, action: str, data: bool = False) -> bool:
    """Does the role definition allow the action? Per permission block: actions minus notActions (control plane),
    dataActions minus notDataActions (data plane)."""
    allow, deny = ("data_actions", "not_data_actions") if data else ("actions", "not_actions")
    return any(any(_pattern(a).match(action) for a in block.get(allow, []))
               and not any(_pattern(a).match(action) for a in block.get(deny, []))
               for block in role.get("permissions", []))


def in_scope(scope: str, resource: str) -> bool:
    """A role assignment applies at its scope and below; one made above the subscription (root, management group)
    applies to all of it."""
    s, r = scope.rstrip("/").lower(), resource.rstrip("/").lower()
    return not s or s.startswith("/providers/microsoft.management/managementgroups/") or r == s or r.startswith(s + "/")


def _name(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1]


def _group(resource_id: str) -> str:
    m = re.search(r"/resourcegroups/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else ""


class Subscription:
    """Who holds which permission, on which scope. Building it changes no graph."""

    def __init__(self, inv: dict):
        self.inv = inv
        self.id = inv.get("subscription", "")
        self.scope = f"/subscriptions/{self.id}"
        self.roles = inv.get("role_definitions") or {}
        self.nodes: dict[str, tuple[str, str, list[str]]] = {}    # principal object id -> (node, kind, label)
        self.identities: dict[str, dict] = {}                      # node -> user-assigned identity
        for mi in inv.get("identities", []):
            node = f"mi:{_group(mi['id'])}/{mi['name']}".lower()
            self.identities[node] = mi
            self._principal(mi.get("principal_id", ""), node, "managed-identity", f"managed identity {mi['name']}")
        for vm in inv.get("vms", []):
            self._principal(vm.get("system_identity", ""), f"mi:vm/{vm['name']}".lower(), "managed-identity",
                            f"system-assigned identity of {vm['name']}")
        for ss in inv.get("scale_sets", []):
            self._principal(ss.get("system_identity", ""), f"mi:vmss/{ss['name']}".lower(), "managed-identity",
                            f"system-assigned identity of scale set {ss['name']}")
        for c in inv.get("aks_clusters", []):
            self._principal(c.get("identity", ""), f"mi:aks/{c['name']}".lower(), "managed-identity",
                            f"identity of AKS cluster {c['name']}")
        # Microsoft Entra ID, when Microsoft Graph could be read: names, applications, owners, directory roles
        self.entra = inv.get("entra") or {}
        self.apps = {sp["id"]: sp for sp in self.entra.get("service_principals", [])}   # by object id
        self.assignments: dict[str, list[dict]] = {}
        self.conditional = 0
        for a in inv.get("role_assignments", []):
            if a.get("conditional"):
                self.conditional += 1
                continue
            self._directory_principal(a["principal_id"], a.get("principal_type", ""))
            self.assignments.setdefault(a["principal_id"], []).append(a)
        for role in self.entra.get("directory_roles", []):
            self._directory_principal(role["principal_id"])
        for app in [*self.entra.get("applications", []), *self.entra.get("service_principals", [])]:
            for owner in app.get("owners", []):
                self._directory_principal(owner)
        for sp in self.entra.get("service_principals", []):
            if (sp.get("client_keys") or sp.get("owners") or sp.get("graph_permissions")
                    or any(a.get("app_id") == sp.get("app_id") for a in self.entra.get("applications", []))):
                self._directory_principal(sp["id"], "ServicePrincipal")
        for group in (self.entra.get("groups") or {}).values():
            for member in group.get("members", []):
                if member["kind"] != "group":   # nested groups are flattened: their members are listed themselves
                    self._directory_principal(member["id"], "User" if member["kind"] == "user" else "ServicePrincipal")
        for kv in inv.get("key_vaults", []):
            for policy in kv.get("access_policies", []):
                self._principal(policy["object_id"], f"sp:{policy['object_id']}", "service-principal",
                                f"principal {policy['object_id']}")
        self._eligible(inv)
        self._password_sessions()

    def _password_sessions(self) -> None:
        """The accounts without a second factor, and what Conditional Access does to their sign-in for each
        audience (``sign_ins``: object id -> (Azure Resource Manager, Microsoft Graph); None when Conditional Access
        was not read). Where a policy on Azure management alone closes the first and not the second, the account
        and the groups it is in get a second node (``PASSWORD``) that holds what they hold, without what goes
        through Azure Resource Manager (``no_arm``)."""
        self.sign_ins: dict[str, tuple[SignIn | None, SignIn | None]] = {}
        self.no_arm: set[str] = set()
        self.password_activations: dict[str, list[dict]] = {}    # user object id -> directory roles it activates so
        for oid, user in sorted((self.entra.get("users") or {}).items()):
            if oid not in self.nodes or not user.get("enabled", True) or user.get("mfa_capable") is not False:
                continue
            arm, graph = sign_in(self.entra, oid, ARM), sign_in(self.entra, oid, GRAPH)
            self.sign_ins[oid] = (arm, graph)
            if not (arm and arm.closed and graph and not graph.closed):
                continue
            mine = [gid for gid, group in sorted((self.entra.get("groups") or {}).items())
                    if gid in self.nodes and any(m["id"] == oid for m in group.get("members", []))]
            for held in [oid, *mine]:
                node, kind, label = self.nodes[held]
                if held == oid:
                    label += ", signed in with its password alone (Azure Resource Manager asks it for more)"
                else:
                    label += ", for a member signed in with its password alone"
                self._principal(held + PASSWORD, node + PASSWORD, kind, label)
                self.assignments[held + PASSWORD] = list(self.assignments.get(held, []))
                self.no_arm.add(held + PASSWORD)
            self._password_activations(oid)

    def _password_activations(self, oid: str) -> None:
        """The eligible directory roles a password-only session activates. Activating a directory role is a request
        to Microsoft Graph (``POST /roleManagement/directory/roleAssignmentScheduleRequests``, action
        ``selfActivate``), which that session reaches; activating an Azure role is one to Azure Resource Manager
        (``PUT .../providers/Microsoft.Authorization/roleAssignmentScheduleRequests/...``), which it does not: an
        eligible Azure role is never followed from it.

        What activation asks for decides. Microsoft: "You can require users who are eligible for a role to prove
        who they are by using the multifactor authentication feature in Microsoft Entra ID before they can
        activate": the account has no second factor, so such a role is not activated. With an authentication
        context, a Conditional Access policy decides, or multifactor authentication is required when no policy
        targets the context: not evaluated, so not followed, and said. Rules that were not read: the same."""
        mine = [item for item in self.activations.get(oid, []) if item.get("directory")]
        alone = []
        for item in mine:
            asked = item.get("activation")
            what = f"{item['role']} on {item['where']}"
            if asked is None:
                self.eligible_aside.append(f"{what}: what activation asks for was not read, so it is not followed "
                                           f"from the password-only session of {self.nodes[oid][2]}")
            elif asked.get("context"):
                self.eligible_aside.append(f"{what}: activation asks for an authentication context, which is not "
                                           f"evaluated, so it is not followed from the password-only session of "
                                           f"{self.nodes[oid][2]}")
            elif "MultiFactorAuthentication" not in (asked.get("asks") or []):
                alone.append(item)
        if alone:
            node, kind, label = self.nodes[oid]
            self.password_activations[oid] = alone
            self._principal(oid + ELIGIBLE + PASSWORD, node + ELIGIBLE + PASSWORD, kind,
                            f"{label}, signed in with its password alone, with its eligible directory roles activated")
            self.no_arm.add(oid + ELIGIBLE + PASSWORD)

    def real(self, object_id: str) -> str:
        """The object id behind a node of this graph (a node of activated roles or of a password-only session is
        the same principal)."""
        return object_id.removesuffix(PASSWORD).removesuffix(ELIGIBLE)

    def _eligible(self, inv: dict) -> None:
        """Eligible role assignments (Privileged Identity Management). Microsoft: "If users are eligible for a role,
        then they must activate the role assignment before using the role", and activation "might include
        performing a multifactor authentication (MFA) check" or "requesting approval from designated approvers".

        A user who can activate by themselves gets a second node, the same user with those roles active: one more
        step, which says what activation asks for. An approval puts another person in the way: no move. What is
        not decided is listed (``eligible_aside``): an eligibility held by a group or a workload (how those
        activate is not read), or one with a condition."""
        self.activations: dict[str, list[dict]] = {}     # user object id -> the eligibilities it activates alone
        self.eligible_aside: list[str] = []
        self.eligible_approval = 0
        for e in inv.get("eligible_assignments", []):
            role = (self.roles.get(e["role_id"]) or {}).get("name") or e["role_id"]
            where = _name(e["scope"]) if e["scope"].lower() != self.scope.lower() else "the subscription"
            if e.get("conditional"):
                self.eligible_aside.append(f"the eligible assignment of {role} on {where} has a condition")
            elif e.get("principal_type") != "User":
                self.eligible_aside.append(f"{role} on {where} is an eligible assignment of a "
                                           f"{(e.get('principal_type') or 'principal').lower()}: how it is activated is not read")
            elif (e.get("activation") or {}).get("approval"):
                self.eligible_approval += 1
            else:
                self.activations.setdefault(e["principal_id"], []).append({**e, "role": role, "where": where})
        # directory roles (Microsoft Entra ID): the same rule. What a principal is comes from the users and groups
        # Microsoft Graph named
        users, groups = self.entra.get("users") or {}, self.entra.get("groups") or {}
        for e in self.entra.get("eligible_directory_roles") or []:
            where = "the directory" if e.get("scope", "/") == "/" else f"directory object {str(e['scope']).strip('/')}"
            if e["principal_id"] not in users:
                kind = "group" if e["principal_id"] in groups else "principal that is not a user"
                self.eligible_aside.append(f"{e['role']} on {where} is an eligible assignment of a {kind}: how it "
                                           "is activated is not read")
            elif (e.get("activation") or {}).get("approval"):
                self.eligible_approval += 1
            else:
                self.activations.setdefault(e["principal_id"], []).append({**e, "where": where, "directory": True})
        for oid, items in self.activations.items():
            self._directory_principal(oid, "User")
            node, kind, label = self.nodes[oid]
            self._principal(oid + ELIGIBLE, node + ELIGIBLE, kind, f"{label} with its eligible roles activated")
            self.assignments[oid + ELIGIBLE] = [*self.assignments.get(oid, []), *(i for i in items if not i.get("directory"))]

    def _principal(self, object_id: str, node: str, kind: str, label: str) -> None:
        if object_id:
            self.nodes.setdefault(object_id, (node, kind, label))

    def _directory_principal(self, object_id: str, principal_type: str = "") -> None:
        """A user, a group or a service principal, named when Microsoft Graph gave its display name (else by its
        object id). A managed identity already has its node."""
        users, groups = self.entra.get("users") or {}, self.entra.get("groups") or {}
        if principal_type == "User" or object_id in users:
            kind, name = "user", (users.get(object_id) or {}).get("name")
        elif principal_type == "Group" or object_id in groups:
            kind, name = "group", (groups.get(object_id) or {}).get("name")
        else:
            kind, name = "service-principal", (self.apps.get(object_id) or {}).get("name")
        what = "application" if kind == "service-principal" and name else kind.replace("-", " ")
        self._principal(object_id, f"{'sp' if kind == 'service-principal' else kind}:{object_id}", kind,
                        f"{what} {name}" if name else f"{what} {object_id}")

    def service_principal(self, application: dict) -> str | None:
        """The object id of the service principal of an application of this tenant (matched by appId)."""
        return next((sp["id"] for sp in self.entra.get("service_principals", [])
                     if sp.get("app_id") and sp.get("app_id") == application.get("app_id")), None)

    def node(self, object_id: str) -> str | None:
        return self.nodes[object_id][0] if object_id in self.nodes else None

    def can(self, object_id: str, action: str, resource: str, data: bool = False) -> str | None:
        """The name of a role that gives the principal the action on the resource, or None. A session that Azure
        Resource Manager is closed to (``no_arm``) only has the data actions: those are requests to the resource
        itself, with a token for it."""
        if object_id in self.no_arm and not data:
            return None
        for a in self.assignments.get(object_id, []):
            role = self.roles.get(a["role_id"])
            if role and in_scope(a["scope"], resource) and grants(role, action, data):
                return role.get("name") or a["role_id"]
        return None

    def cluster(self, k8s: dict | None) -> dict | None:
        """The AKS cluster a Kubernetes inventory was read from: by OIDC issuer, API host, else the only one."""
        clusters = self.inv.get("aks_clusters", [])
        if not k8s:
            return None
        issuer, host = (k8s.get("oidc_issuer") or "").rstrip("/"), (k8s.get("cluster") or "").rsplit(":", 1)[0]
        match = [c for c in clusters if (issuer and c.get("oidc_issuer", "").rstrip("/") == issuer)
                 or (host and host in (c.get("fqdn"), c.get("private_fqdn")))]
        return match[0] if match else (clusters[0] if len(clusters) == 1 else None)


def _ranges(specs: list[str]) -> list[tuple[int, int]]:
    out = []
    for spec in specs:
        if spec.strip() in ("*", ""):
            out.append(ALL_PORTS)
            continue
        lo, _, hi = spec.partition("-")
        try:
            out.append((int(lo), int(hi or lo)))
        except ValueError:
            continue
    return out


def _from_internet(rule: dict) -> bool:
    return bool({s.lower() for s in rule.get("sources", [])} & ANY_SOURCE)


def _to(rule: dict, address: str) -> bool:
    """Does the rule's destination cover this private address? Any, the VirtualNetwork tag or the address itself;
    a prefix that is not one of these is not interpreted (the rule is then left out)."""
    dests = {d.lower() for d in rule.get("destinations", [])}
    return bool(dests & {"*", "any", "virtualnetwork", "0.0.0.0/0"}) or address in dests or f"{address}/32" in dests


def _applies(rule: dict, address: str, asgs: frozenset[str]) -> bool:
    """Is this inbound rule about traffic from the internet to this interface? A rule whose source is an
    application security group is about its members, not the internet. A rule whose destination is one applies to
    the interfaces that are members of it. An inventory that only says a rule uses such groups (written before
    they were read) leaves the rule out."""
    if rule.get("source_asgs") or (rule.get("asg") and "destination_asgs" not in rule):
        return False
    if rule.get("destination_asgs"):
        return bool(set(rule["destination_asgs"]) & asgs)
    return not address or _to(rule, address)


def allowed_from_internet(nsg: dict, address: str = "", asgs: frozenset[str] = frozenset()) -> list[tuple[tuple[int, int], str]]:
    """(port range, rule) a network security group lets in from the internet: inbound rules in priority order, the
    first match decides, so a deny rule with a lower priority number takes its ports out of the allow rules after
    it (a range it covers in part is split). ``asgs``: the application security groups of the interface."""
    rules = sorted((r for r in nsg.get("rules", [])
                    if r.get("direction") == "Inbound" and _from_internet(r) and _applies(r, address, asgs)
                    and str(r.get("protocol", "*")).lower() in ("*", "tcp", "udp")),
                   key=lambda r: r.get("priority", 65500))
    out = []
    for i, rule in enumerate(rules):
        if rule.get("access") != "Allow":
            continue
        denied = [span for d in rules[:i] if d.get("access") == "Deny"
                  and str(d.get("protocol", "*")).lower() in ("*", str(rule.get("protocol", "*")).lower())
                  for span in _ranges(d.get("ports", []))]
        for span in _ranges(rule.get("ports", [])):
            out += [(piece, rule.get("name", "")) for piece in subtract(span, denied)]
    return out


def _both(first: list[tuple[tuple[int, int], str]], second: list[tuple[tuple[int, int], str]]) -> list:
    """Ranges two security groups both let in (subnet, then network interface)."""
    out = []
    for (alo, ahi), arule in first:
        for (blo, bhi), brule in second:
            lo, hi = max(alo, blo), min(ahi, bhi)
            if lo <= hi:
                out.append(((lo, hi), arule if arule == brule else f"{arule} + {brule}"))
    return out


def _port(lo: int, hi: int) -> str:
    return "all" if (lo, hi) == ALL_PORTS else (str(lo) if lo == hi else f"{lo}-{hi}")


def _behind(inv: dict, vm: dict, nic: dict) -> list[dict]:
    """The rules of public load balancers that send traffic to this interface: a load-balancing rule of a backend
    pool it is in, an inbound NAT rule that points at it (or at its pool), an inbound NAT pool its scale set is in."""
    pools = set(nic.get("lb_pools") or []) | set(vm.get("lb_pools") or [])
    nats, nat_pools = set(nic.get("lb_nat_rules") or []), set(vm.get("lb_nat_pools") or [])
    out = []
    for lb in inv.get("load_balancers") or []:
        for r in lb.get("rules", []):
            to_it = {"rule": r["pool"] in pools, "nat": r["id"] in nats or (bool(r["pool"]) and r["pool"] in pools),
                     "nat-pool": r["id"] in nat_pools}.get(r["kind"], False)
            if to_it and str(r.get("protocol") or "").lower() in ("tcp", "udp", "all") and r.get("backend_port") is not None:
                out.append({**r, "lb": lb["name"], "sku": lb.get("sku", "")})
    return out


def open_ports(inv: dict, vm: dict) -> list[tuple[str, str]]:
    """(port, rule) the internet reaches on the virtual machine, per network interface with a public address:
    the subnet's security group, then the interface's; both must allow when both exist. Without any security
    group a Standard public address lets nothing in; a Basic one (retired in 2025) lets everything in.

    An interface behind a public load balancer is reached the same way, on the backend port of each rule that
    sends traffic to it: the security groups see the internet as the source and the machine as the destination
    (Microsoft: "from the originating computer, not the load balancer"), and a Standard load balancer is closed
    unless a security group lets the traffic in. With floating IP the destination they see is the frontend's."""
    nsgs = inv.get("nsgs") or {}
    found: list[tuple[tuple[int, int], str]] = []

    def let_in(nic: dict, address: str) -> list[tuple[tuple[int, int], str]] | None:
        levels = [allowed_from_internet(nsgs[i], address, frozenset(nic.get("asgs") or []))
                  for i in (nic.get("subnet_nsg"), nic.get("nsg")) if i and i in nsgs]
        return None if not levels else levels[0] if len(levels) == 1 else _both(levels[0], levels[1])

    for nic in vm.get("nics", []):
        if nic.get("public_ip"):
            allowed = let_in(nic, nic.get("private_ip", ""))
            if allowed is None:
                found += [(ALL_PORTS, "no network security group")] if nic.get("public_ip_sku") == "Basic" else []
            else:
                found += allowed
        for rule in _behind(inv, vm, nic):
            first, last = rule["frontend_ports"]
            shown = f"{rule['frontend']}:" + ("any port" if (first, last) == (0, 0) else str(first) if first == last else f"{first}-{last}")
            # floating IP: the machine answers on the frontend's address and port, and that is what the groups see
            port = first if rule["floating"] else rule["backend_port"]
            span = ALL_PORTS if not port else (port, port)       # 0: every port (Microsoft: "Any Port")
            allowed = let_in(nic, rule["frontend"] if rule["floating"] else nic.get("private_ip", ""))
            if allowed is None:
                allowed = [(ALL_PORTS, "no network security group")] if rule["sku"] == "Basic" else []
            for (lo, hi), name in allowed:
                if max(lo, span[0]) <= min(hi, span[1]):
                    found.append(((max(lo, span[0]), min(hi, span[1])), f"{name} behind load balancer {rule['lb']} ({shown})"))
    return sorted({(_port(lo, hi), rule) for (lo, hi), rule in found})


def _source_match(rule: dict, prefix: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool | None:
    """Is a rule about traffic that comes from this subnet of the virtual network? True for any source, the
    VirtualNetwork tag or a range that holds the whole subnet; None when a range holds a part of it only (some
    of its addresses, not all); False otherwise (the internet, another tag, another range, a group of interfaces)."""
    if rule.get("source_asgs"):
        return False
    part = False
    for source in rule.get("sources", []):
        low = str(source).lower()
        if low in ("*", "any", "virtualnetwork"):
            return True
        try:
            net = ipaddress.ip_network(low, strict=False)
        except ValueError:
            continue                                # another service tag
        if net.version == prefix.version and prefix.subnet_of(net):
            return True
        part = part or (net.version == prefix.version and net.overlaps(prefix))
    return None if part else False


def lets_gateway_in(inv: dict, vm: dict, prefix: str, port: int | None) -> str | None:
    """What the machine's security groups do with a connection of an application gateway, which comes from the
    gateway's subnet ("The backend server sees the IP address of the application gateway"): "" when they let it
    in, the name of the rule that denies it, None when that is not decided (no address prefix for the subnet, no
    backend port, a rule about a part of the subnet only).

    Microsoft's order: the group of the subnet, then the one of the interface; in a group the first rule that
    matches decides; without one, the default rule AllowVNetInBound lets the virtual network in. Read from that
    order, not a sentence of Microsoft's: a deny rule that matches the gateway's subnet first stops the gateway."""
    if not prefix or port is None:
        return None
    try:
        subnet = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return None
    nsgs = inv.get("nsgs") or {}
    verdicts = []
    for nic in vm.get("nics", []) or [{}]:
        verdict: str | None = ""
        for group in (nsgs.get(nic.get("subnet_nsg") or ""), nsgs.get(nic.get("nsg") or "")):
            for rule in sorted((r for r in (group or {}).get("rules", []) if r.get("direction") == "Inbound"
                                and str(r.get("protocol", "*")).lower() in ("*", "tcp")),
                               key=lambda r: r.get("priority", 65500)):
                if not any(lo <= port <= hi for lo, hi in _ranges(rule.get("ports", []))):
                    continue
                if rule.get("destination_asgs"):
                    if not set(rule["destination_asgs"]) & frozenset(nic.get("asgs") or []):
                        continue
                elif rule.get("asg") or not _to(rule, nic.get("private_ip", "")):
                    continue
                match = _source_match(rule, subnet)
                if match is False:
                    continue
                if match is None:
                    verdict = None                  # about some addresses of the subnet: the gateway's are not known
                elif rule.get("access") == "Deny":
                    verdict = rule.get("name", "") or "a deny rule"
                break
            if verdict != "":
                break
        verdicts.append(verdict)
    if "" in verdicts:                              # one interface lets it in: that is enough
        return ""
    return None if None in verdicts else verdicts[0]


def published(inv: dict, vm: dict) -> list[dict]:
    """The web applications of the machine that an application gateway publishes to the internet: a listener on a
    public frontend, a rule towards a backend pool the machine is in (by its interface, by its address, or by the
    model of its scale set), and the security group of the GATEWAY's subnet letting the internet reach the
    listener port (Microsoft presents that group as optional: without one, an internet-facing gateway routes
    client requests from the internet). The gateway opens its own connection to the backend, which "sees the IP
    address of the application gateway": the machine's own security groups are not what filters the clients, and
    only the application on the backend port is reached. Those groups are read for the gateway itself
    (``lets_gateway_in``): a route they deny is not published; ``backend_checked`` says whether they decided."""
    nsgs = inv.get("nsgs") or {}
    pools = set(vm.get("agw_pools") or []) | {pool for nic in vm.get("nics", []) for pool in nic.get("agw_pools") or []}
    addresses = {nic.get("private_ip") for nic in vm.get("nics", []) if nic.get("private_ip")}
    out = []
    for gw in inv.get("application_gateways") or []:
        group = nsgs.get(gw.get("subnet_nsg") or "")
        let_in = allowed_from_internet(group) if group else None
        for route in gw.get("routes", []):
            port = route.get("port")
            if route["pool"] not in pools and not addresses & set(route.get("addresses") or []):
                continue
            if port is None or (let_in is not None and not any(lo <= port <= hi for (lo, hi), _ in let_in)):
                continue
            rule = "no security group on the gateway's subnet" if let_in is None else next(
                name for (lo, hi), name in let_in if lo <= port <= hi)
            # the gateway's own connection to the machine: stopped by a deny rule for its subnet, when one decides
            backend = lets_gateway_in(inv, vm, gw.get("subnet_prefix") or "", route.get("backend_port"))
            if backend:
                continue
            out.append({"gateway": gw["name"], "frontend": route["frontend"], "port": port, "rule": rule,
                        "backend_port": route.get("backend_port"), "waf": bool(gw.get("waf")),
                        "backend_checked": backend == ""})
    return out


def closed(resource: dict) -> str:
    """How a storage account or a key vault is closed to public networks, or '' when it answers every network:
    public network access disabled (private endpoints only), or a firewall whose default action is Deny (the
    networks and addresses it lists only). A token or a key stolen from a workload is then refused from outside."""
    if str(resource.get("public_network_access") or "").lower() == "disabled":
        return "public network access is disabled: private endpoints only"
    if str(resource.get("default_action") or "").lower() == "deny":
        return "its firewall denies by default: the networks it lists only"
    return ""


def _disabled(resource: dict) -> bool:
    return str(resource.get("public_network_access") or "").lower() == "disabled"


def lets_in(resource: dict) -> str | None:
    """What a closed resource lets in, for a sentence ("1 subnet, 2 address ranges"); "" when it lets no network in
    at all; None when the inventory does not say (written before the rules were read). With public network access
    disabled, the virtual network rules and the address ranges do not apply: private endpoints only."""
    if "allowed_subnets" not in resource:
        return None
    counts = [(0 if _disabled(resource) else len(resource["allowed_subnets"]), "subnet"),
              (0 if _disabled(resource) else len(resource.get("allowed_addresses") or []), "address range"),
              (len(resource.get("private_endpoints") or []), "private endpoint")]
    return ", ".join(f"{n} {what}{'s' if n > 1 else ''}" for n, what in counts if n)


def inside(resource: dict, machine: dict, peerings: list[dict] | None = None) -> str:
    """How a machine is in a network a closed resource lets in, or '': one of its subnets is named by a virtual
    network rule, or an approved private endpoint of the resource is in its virtual network, or in a virtual
    network peered with its own. Microsoft: a private endpoint is reached from the "Virtual network", "Regionally
    peered virtual networks" and "Globally peered virtual networks"; a peering "isn't successfully established
    until the peering status for both virtual network peerings is Connected", which each side then shows; and
    "Peerings by themselves aren't transitive", so one hop only. ``peerings``: the ones of the inventory."""
    subnets = {n.get("subnet") for n in machine.get("nics", []) if n.get("subnet")}
    if not subnets or "allowed_subnets" not in resource:
        return ""
    named = sorted(subnets & set(resource["allowed_subnets"]))
    if named and not _disabled(resource):
        return f"its subnet {_name(named[0])} is let in by a virtual network rule"
    networks = {subnet.rsplit("/subnets/", 1)[0] for subnet in subnets}
    endpoints = [(endpoint, (endpoint.get("subnet") or "").rsplit("/subnets/", 1)[0])
                 for endpoint in resource.get("private_endpoints") or []]
    for endpoint, network in endpoints:
        if network and network in networks:
            return f"private endpoint {_name(endpoint['id'])} is in its virtual network {_name(network)}"
    # as the machine's network sees the peering: connected, and access to the peered network allowed
    peered = {(p.get("network"), p.get("remote")): p for p in peerings or []
              if p.get("state") == "Connected" and p.get("access", True)}
    for endpoint, network in endpoints:
        mine = next((own for own in sorted(networks) if (own, network) in peered), None)
        if network and mine:
            return (f"private endpoint {_name(endpoint['id'])} is in virtual network {_name(network)}, peered with "
                    f"its own ({_name(mine)}, peering {peered[(mine, network)].get('name') or 'unnamed'})")
    return ""


def _account_access(s: Subscription, oid: str, who: str, account: dict) -> tuple[str, str] | None:
    """(what a principal does to the data of a storage account, how to stop it), or None."""
    role = s.can(oid, LIST_KEYS, account["id"]) if account.get("shared_key") else None
    if role:
        return (f"lists the account keys: full access to the data ({role})",
                f"Disable Shared Key authorization on {account['name']} (allowSharedKeyAccess false)")
    role = s.can(oid, READ_BLOBS, account["id"], data=True)
    return (f"reads the blobs ({role})", f"Scope {role} of {who} to the containers it needs") if role else None


def _vault_access(s: Subscription, oid: str, who: str, kv: dict) -> tuple[str, str] | None:
    """(how a principal reads the secrets of a key vault, how to stop it), or None."""
    if kv.get("rbac"):
        role = s.can(oid, READ_SECRET, kv["id"], data=True)
        return (f"reads the secrets ({role})", f"Scope {role} of {who} to the secrets it needs") if role else None
    if any(p["object_id"] == s.real(oid) and {x.lower() for x in p.get("secrets", [])} & {"get", "all"}
           for p in kv.get("access_policies", [])):
        return ("reads the secrets (vault access policy)",
                f"Remove the secret permissions of {who} from the access policy of {kv['name']}")
    role = s.can(oid, VAULT_WRITE, kv["id"])
    if role:
        return (f"gives itself an access policy and reads the secrets ({VAULT_WRITE} from {role}; the vault uses "
                "access policies)", f"Switch {kv['name']} to Azure RBAC authorization (enableRbacAuthorization)")
    return None


def _public_containers(account: dict) -> list[str]:
    if account.get("allow_blob_public_access") is not True:   # "the default interpretation is false"
        return []
    return [c["name"] for c in account.get("containers", []) if c.get("public_access") in PUBLIC_CONTAINER]


def _machines(inv: dict) -> list[tuple[str, str, dict]]:
    """(graph node, label, entry) of what runs code with an identity: virtual machines, and scale sets in Uniform
    orchestration as one node each (their instances share the network profile and the identities; in Flexible
    orchestration the instances are virtual machines of their own)."""
    out = [(f"vm:{vm['name']}".lower(), f"virtual machine {vm['name']}", vm) for vm in inv.get("vms", [])]
    for ss in inv.get("scale_sets", []):
        if ss.get("orchestration") != "Flexible":
            count = ss.get("capacity") or len(ss.get("nics", []))
            out.append((f"vmss:{ss['name']}".lower(),
                        f"scale set {ss['name']}" + (f" ({count} instance{'s' if count != 1 else ''})" if count else ""), ss))
    return out


def _build_azure(inv: dict, g: AttackGraph, k8s: dict | None = None) -> AttackGraph:
    s = Subscription(inv)
    g.add_node(ADMIN, "admin", f"subscription owner ({s.id})" if s.id else "subscription owner")
    for _oid, (node, kind, label) in s.nodes.items():
        g.add_node(node, kind, label, [_oid])
    ours = s.cluster(k8s)
    issuers = {c["oidc_issuer"].rstrip("/"): c for c in inv.get("aks_clusters", []) if c.get("oidc_issuer")}

    for node, mi in s.identities.items():
        for fc in mi.get("federated", []):
            subject, issuer = fc.get("subject", ""), fc.get("issuer", "").rstrip("/")
            ksa = AKS_SUBJECT.match(subject)
            if ksa and issuer in issuers:
                src = f"sa:{ksa.group(1)}/{ksa.group(2)}"
                g.add_node(src, "service-account", f"service account {ksa.group(1)}/{ksa.group(2)}",
                           [f"k8s:{ksa.group(1)}/{ksa.group(2)}"])
                g.add_edge(src, node, f"workload identity: the service account token is exchanged for a token of "
                           f"{mi['name']} (federated credential {fc.get('name', '')})", 0,
                           f"Reduce the roles of {mi['name']} and keep its federated credential to this service account")
            else:
                src = f"oidc:{issuer}|{subject}"
                g.add_node(src, "external", f"external workload {subject} ({issuer})", [subject])
                g.add_edge(INTERNET, src, "compromise of the external workload a federated credential trusts "
                           "(another cluster, a CI pipeline)", 3, "")
                g.add_edge(src, node, f"federated credential {fc.get('name', '')}: its token is exchanged for a "
                           f"token of {mi['name']}", 0,
                           f"Review the federated credential {fc.get('name', '')} of {mi['name']}: issuer and subject")

    for nid, label, vm in _machines(inv):
        scale_set = nid.startswith("vmss:")
        g.add_node(nid, "instance", label, [vm["name"], vm.get("id", "")])
        ports = open_ports(inv, vm)
        g.nodes[nid]["open_ports"] = sorted({port for port, _ in ports})
        g.nodes[nid]["names"] = [n for n in (vm["name"], vm.get("id")) if n]
        if ports:
            shown = ", ".join(sorted({port for port, _ in ports}))
            rules = ", ".join(sorted({rule for _, rule in ports}))
            g.add_edge(INTERNET, nid, f"exposed service (port {shown} open to the internet: {rules})"
                       + (" on at least one instance" if scale_set else ""), 1,
                       f"Restrict the source of {rules} or remove the public address"
                       f"{'es of the instances' if scale_set else ''} of {vm['name']}")
        apps = [] if ports else published(inv, vm)      # a machine that is exposed itself is already a way in
        if apps:
            shown = "; ".join(sorted({f"{a['frontend']}:{a['port']} to port {a['backend_port']} ({a['rule']})" for a in apps}))
            names = ", ".join(sorted({a["gateway"] for a in apps}))
            g.add_edge(INTERNET, nid, f"web application published by application gateway {names} ({shown})"
                       + (", behind its web application firewall" if all(a["waf"] for a in apps) else "")
                       + ": the gateway opens its own connection to the machine, so this application is what is "
                       "reached, not its other ports; "
                       + ("the machine's security groups let the gateway's subnet in"
                          if all(a.get("backend_checked") for a in apps) else
                          "whether the machine's security groups let the gateway's subnet in is not checked"), 1,
                       f"Restrict the clients of {names} with the security group of its subnet"
                       + ("" if all(a["waf"] for a in apps) else ", and put a web application firewall policy on it"))
        held = ([f"mi:{'vmss' if scale_set else 'vm'}/{vm['name']}".lower()] if vm.get("system_identity") else []) + \
            [f"mi:{_group(i)}/{_name(i)}".lower() for i in vm.get("user_identities", [])]
        for mi in held:
            if mi in g.nodes:
                g.add_edge(nid, mi, f"token of {g.nodes[mi]['label']} from the instance metadata service (it needs "
                           "the `Metadata: true` header: code execution, or an SSRF that sets headers)", 2,
                           f"Reduce the roles of {g.nodes[mi]['label']}")

    for account in inv.get("storage_accounts", []):
        nid = f"bucket:{account['name']}"
        g.add_node(nid, "bucket", f"storage account {account['name']}", [account["name"], account.get("id", "")])
        public = _public_containers(account)
        if public and not closed(account):   # behind its firewall an anonymous request from the internet is refused
            g.add_edge(INTERNET, nid, f"public container {', '.join(public)}: anonymous read", 1,
                       f"Set allowBlobPublicAccess to false on {account['name']} (or the container's access to private)")
    for kv in inv.get("key_vaults", []):
        g.add_node(f"secret:kv/{kv['name']}", "secret", f"secrets of key vault {kv['name']}", [kv["name"], kv.get("id", "")])
    admins = {}
    for c in inv.get("aks_clusters", []):
        admins[c["name"]] = K8S_ADMIN if ours is c else f"aks-admin:{c['name']}"
        if admins[c["name"]] not in g.nodes:
            g.add_node(admins[c["name"]], "admin", f"cluster admin (AKS {c['name']})", [c["name"], c.get("id", "")])

    _entra_moves(s, g)

    for oid, (node, _kind, who) in s.nodes.items():
        role = s.can(oid, ASSIGN_ROLES, s.scope)
        if role:
            if role == OWNER:
                g.add_edge(node, ADMIN, "Owner of the subscription", 0, f"Replace the Owner role of {who} with the roles it needs")
            else:
                g.add_edge(node, ADMIN, f"assigns itself any role on the subscription ({ASSIGN_ROLES} from {role})", 1,
                           f"Remove {role} of {who} on the subscription, or constrain it with a condition")
            continue
        for target, mi in s.identities.items():
            if target == node:
                continue
            role = s.can(oid, ADD_FEDERATED, mi["id"])
            if role:
                g.add_edge(node, target, f"adds a federated credential to {mi['name']} and exchanges its own token for "
                           f"a token of it ({role})", 1, f"Remove {role} of {who} on {mi['name']}")
                continue
            role = s.can(oid, ASSIGN_IDENTITY, mi["id"])
            host = next((vm for vm in inv.get("vms", []) if role and s.can(oid, VM_WRITE, vm["id"])), None)
            fleet = next((ss for ss in inv.get("scale_sets", []) if role and not host
                          and s.can(oid, VMSS_WRITE, ss["id"])), None)
            if host or fleet:
                where = f"virtual machine {host['name']}" if host else f"scale set {fleet['name']}"
                g.add_edge(node, target, f"attaches {mi['name']} to {where} it can change and "
                           f"reads the token there ({role})", 2, f"Scope {role} of {who} to the identities it deploys")
        for vm in inv.get("vms", []):
            role = next((r for r in (s.can(oid, a, vm["id"]) for a in RUN_COMMAND) if r), None)
            if role and f"mi:vm/{vm['name']}".lower() != node:
                g.add_edge(node, f"vm:{vm['name']}".lower(), f"Run Command on {vm['name']}: a script as root / System "
                           f"({role})", 1, f"Scope {role} of {who} to the machines it operates")
        for ss in inv.get("scale_sets", []):
            role = next((r for r in (s.can(oid, a, ss["id"]) for a in VMSS_RUN_COMMAND) if r), None)
            target = f"vmss:{ss['name']}".lower()
            if role and target in g.nodes and f"mi:vmss/{ss['name']}".lower() != node:
                g.add_edge(node, target, f"Run Command on an instance of {ss['name']}: a script as root / System "
                           f"({role})", 1, f"Scope {role} of {who} to the machines it operates")
        for resource, target, token, access in (
                [(a, f"bucket:{a['name']}", "credential", _account_access(s, oid, who, a)) for a in inv.get("storage_accounts", [])]
                + [(kv, f"secret:kv/{kv['name']}", "token", _vault_access(s, oid, who, kv)) for kv in inv.get("key_vaults", [])]):
            if not access:
                continue
            wall, let = closed(resource), lets_in(resource)
            if wall and let == "":
                continue      # closed to every network: nothing gets to its data, whatever the roles say
            inside_note = f"; {wall}, so the {token} has to be used from an allowed network" + (f" ({let})" if let else "")
            g.add_edge(node, target, access[0] + (inside_note if wall else ""), 1 + 2 * bool(wall), access[1])
        for c in inv.get("aks_clusters", []):
            role = None if c.get("local_accounts_disabled") else s.can(oid, AKS_ADMIN, c["id"])
            if role:
                g.add_edge(node, admins[c["name"]], f"downloads the cluster-admin credentials of {c['name']} ({role})", 1,
                           f"Disable local accounts on {c['name']} (disableLocalAccounts) and remove {role} of {who}")
    # a machine that is in a network a closed resource lets in, and carries an identity with access to it: the token
    # is used where it is taken. The cost of an open resource (2 for the token, 1 for the access)
    principal = {node: oid for oid, (node, _kind, _who) in s.nodes.items()}
    for nid, _label, vm in _machines(inv):
        held = ([f"mi:{'vmss' if nid.startswith('vmss:') else 'vm'}/{vm['name']}".lower()] if vm.get("system_identity") else []) + \
            [f"mi:{_group(i)}/{_name(i)}".lower() for i in vm.get("user_identities", [])]
        for resource, target, access_of in (
                [(a, f"bucket:{a['name']}", _account_access) for a in inv.get("storage_accounts", [])]
                + [(kv, f"secret:kv/{kv['name']}", _vault_access) for kv in inv.get("key_vaults", [])]):
            how = inside(resource, vm, inv.get("peerings")) if closed(resource) else ""
            for mi in held if how else []:
                access = access_of(s, principal[mi], g.nodes[mi]["label"], resource) if mi in principal and mi in g.nodes else None
                if access:
                    g.add_edge(nid, target, f"token of {g.nodes[mi]['label']} from the instance metadata service, used "
                               f"where it is taken: {how} ({access[0]})", 3, access[1])
    _activation_moves(s, g)
    return g


def _entra_moves(s: Subscription, g: AttackGraph) -> None:
    """Moves that come from Microsoft Entra ID: an application's long-lived client secret as a way in, its owners
    and the application administrators who can add one, and the directory roles that reach every subscription."""
    entra = s.entra
    if not entra:
        return
    targets: dict[str, str] = {}   # service principal object id -> name, for the applications of this tenant
    for sp in entra.get("service_principals", []):
        node = s.node(sp["id"])
        if not node or not node.startswith("sp:") or not sp.get("enabled", True):
            continue
        name = sp.get("name") or sp["id"]
        targets[sp["id"]] = name
        registered = [a for a in entra.get("applications", []) if a.get("app_id") and a.get("app_id") == sp.get("app_id")]
        ages = [k.get("age_days", 0) for holder in [sp, *registered] for k in holder.get("client_keys", [])
                if not k.get("expired") and k.get("age_days", 0) >= STALE_KEY_DAYS]
        if ages:
            g.add_edge(INTERNET, node, f"long-lived client secret of application {name} ({max(ages)} days old): one "
                       "leak from a repository, a pipeline variable or a laptop is enough to sign in as it", 3,
                       f"Remove the client secrets of {name}: use a federated credential (workload identity "
                       "federation), a managed identity or a certificate")
        for owner in sorted({o for holder in [sp, *registered] for o in holder.get("owners", [])}):
            # adding a credential is a request to Microsoft Graph: a password-only session has it too
            for src in (s.node(owner), s.node(owner + PASSWORD)):
                if src and src != node:
                    g.add_edge(src, node, f"owner of application {name}: adds a client secret to it and signs in as it", 1,
                               f"Remove {s.nodes[owner][2]} from the owners of {name}, or keep its roles to what an "
                               "owner may hold")
    for oid, group in sorted((entra.get("groups") or {}).items()):
        dst = s.node(oid)
        name = group.get("name") or oid
        for member in group.get("members", []) if dst else []:
            src = s.node(member["id"])
            if src and src != dst and member["kind"] != "group":
                g.add_edge(src, dst, f"member of group {name}: what the group holds, each member holds", 0,
                           f"Remove {s.nodes[member['id']][2]} from group {name}, or give the group only what every "
                           "member may hold")
            alone, group_alone = s.node(member["id"] + PASSWORD), s.node(oid + PASSWORD)
            if alone and group_alone and member["kind"] != "group":
                g.add_edge(alone, group_alone, f"member of group {name}: what the group holds, each member holds "
                           "(without what goes through Azure Resource Manager)", 0,
                           f"Remove {s.nodes[member['id']][2]} from group {name}, or give the group only what every "
                           "member may hold")
    for oid, user in sorted((entra.get("users") or {}).items()):
        node = s.node(oid)
        # an enabled account whose registered methods give it no second factor it may use: the password is all
        if node and user.get("enabled", True) and user.get("mfa_capable") is False:
            name = user.get("name") or oid
            verdict, graph = s.sign_ins.get(oid) or (sign_in(entra, oid, ARM), sign_in(entra, oid, GRAPH))
            if graph and graph.closed:
                continue      # Conditional Access asks for what a password alone does not give
            alone = s.node(oid + PASSWORD)
            if verdict and verdict.closed and alone:
                # closed on Azure Resource Manager by a policy on Azure management alone, open on Microsoft Graph
                g.add_edge(INTERNET, alone, f"password only: user {name} has no multifactor method it may use (password "
                           "spraying / credential stuffing). Conditional Access asks for more on Azure management "
                           f"only ({', '.join(verdict.by)}): the password does not sign in to Azure Resource Manager, "
                           "and it does to Microsoft Graph, which that policy does not apply to. The data of storage "
                           "accounts and key vaults is read with a token for another resource, which Microsoft does "
                           f"not list under that policy either; for Microsoft Graph, {graph.why}"
                           + (f"; not decided: {graph.note()}" if graph.undecided else ""), 2,
                           f"Have {name} register a phishing-resistant method, and require multifactor "
                           "authentication for all resources with Conditional Access, not for Azure management alone")
                continue
            if verdict and verdict.closed:
                continue
            if verdict is None:
                detail = "a Conditional Access policy may still ask for one at sign-in: not read"
            else:
                detail = verdict.why + (f"; not decided: {verdict.note()}" if verdict.undecided else "")
            g.add_edge(INTERNET, node, f"password only: user {name} has no multifactor method it may use (password "
                       f"spraying / credential stuffing; {detail})", 2,
                       f"Have {name} register a phishing-resistant method, require multifactor authentication with "
                       "Conditional Access and protect the user action Register security information with an "
                       "enforced policy")
    _graph_permission_moves(s, g, targets)
    # the directory roles a principal holds, and the ones a user holds once it has activated what it is eligible for
    held = [(s.node(role["principal_id"]), role) for role in entra.get("directory_roles", [])]
    held += [(s.node(oid + ELIGIBLE), item) for oid, items in sorted(s.activations.items())
             for item in items if item.get("directory")]
    _password_activation_moves(s, g, targets)
    for src, role in held:
        scope = str(role.get("scope") or "/")
        if not src:
            continue
        who = s.nodes[role["principal_id"]][2]
        if role.get("template_id") == GLOBAL_ADMIN and scope == "/":
            g.add_edge(src, ADMIN, "Global Administrator: elevates access (User Access Administrator at the root "
                       "scope, so it assigns roles on every subscription of the tenant)", 1,
                       f"Keep Global Administrator to the few accounts that need it; remove it from {who}")
        elif role.get("template_id") == ROLE_ADMIN and scope == "/":
            g.add_edge(src, ADMIN, "Privileged Role Administrator: manages role assignments in Microsoft Entra ID, so "
                       "it assigns itself Global Administrator, then elevates access", 2,
                       f"Remove Privileged Role Administrator from {who}")
        elif role.get("template_id") in APP_ADMINS:
            # on the whole directory, or scoped to one application (its object id, or its service principal's)
            scoped = scope.strip("/")
            hit = [oid for oid in targets if scope == "/" or scoped == oid or scoped in
                   {a["id"] for a in entra.get("applications", []) if s.service_principal(a) == oid}]
            for oid in hit:
                # a request to Microsoft Graph: a password-only session of the holder has it too
                for holder in (src, s.node(role["principal_id"] + PASSWORD) if src == s.node(role["principal_id"]) else None):
                    if holder and s.node(oid) != holder:
                        g.add_edge(holder, s.node(oid), f"{role.get('role')}: adds a credential to application "
                                   f"{targets[oid]} and signs in as it", 1, f"Remove {role.get('role')} from {who}, or "
                                   "scope it to the applications it manages")
        # a session that Azure Resource Manager is closed to, of a holder that manages Conditional Access: the
        # policies are changed through Microsoft Graph, which that session reaches
        alone = s.node(role["principal_id"] + PASSWORD) if src == s.node(role["principal_id"]) else None
        if alone and scope == "/" and role.get("template_id") in POLICY_ADMINS:
            g.add_edge(alone, src, f"{POLICY_ADMINS[role['template_id']]}: changes, through Microsoft Graph, the "
                       "Conditional Access policy that asks for more on Azure management, then signs in to Azure "
                       "Resource Manager with the password", 1,
                       f"Require multifactor authentication for all resources for {who}, not for Azure management alone")
        elif alone and scope == "/" and role.get("template_id") == ROLE_ADMIN:
            g.add_edge(alone, src, "Privileged Role Administrator: assigns itself a role that manages Conditional "
                       "Access (a request to Microsoft Graph), changes the policy that asks for more on Azure "
                       "management, then signs in to Azure Resource Manager with the password", 2,
                       f"Require multifactor authentication for all resources for {who}, not for Azure management alone")


def _password_activation_moves(s: Subscription, g: AttackGraph, targets: dict[str, str]) -> None:
    """From a password-only session: activating the eligible directory roles it can (a request to Microsoft Graph),
    then what those roles do through Microsoft Graph. Nothing that goes through Azure Resource Manager: elevating
    access is such a request, so a Global Administrator activated this way first changes the Conditional Access
    policy that stops it there."""
    entra = s.entra
    for oid, items in sorted(s.password_activations.items()):
        src, dst, user = s.node(oid + PASSWORD), s.node(oid + ELIGIBLE + PASSWORD), s.node(oid)
        who = s.nodes[oid][2]
        before = len(g.edges)
        for role in items:
            scope = str(role.get("scope") or "/")
            if scope == "/" and role.get("template_id") in POLICY_ADMINS:
                g.add_edge(dst, user, f"{POLICY_ADMINS[role['template_id']]}: changes, through Microsoft Graph, the "
                           "Conditional Access policy that asks for more on Azure management, then signs in to Azure "
                           "Resource Manager with the password", 1,
                           f"Require multifactor authentication for all resources for {who}, not for Azure management alone")
            elif scope == "/" and role.get("template_id") == ROLE_ADMIN:
                g.add_edge(dst, user, "Privileged Role Administrator: assigns itself a role that manages Conditional "
                           "Access (a request to Microsoft Graph), changes the policy that asks for more on Azure "
                           "management, then signs in to Azure Resource Manager with the password", 2,
                           f"Require multifactor authentication for all resources for {who}, not for Azure management alone")
            elif role.get("template_id") in APP_ADMINS:
                scoped = scope.strip("/")
                for app in [a for a in targets if scope == "/" or scoped == a or scoped in
                            {x["id"] for x in entra.get("applications", []) if s.service_principal(x) == a}]:
                    if s.node(app) not in (dst, user):
                        g.add_edge(dst, s.node(app), f"{role.get('role')}: adds a credential to application "
                                   f"{targets[app]} and signs in as it", 1,
                                   f"Remove the eligibility of {who} for {role.get('role')}, or scope it to the "
                                   "applications it manages")
        if len(g.edges) == before:
            g.nodes.pop(dst, None)      # the roles it activates give that session no move of the graph
            continue
        roles = "; ".join(sorted({f"{i['role']} on {i['where']} ({activation_asks(i)})" for i in items}))
        names = ", ".join(sorted({i["role"] for i in items}))
        g.add_edge(src, dst, f"activates its eligible directory role with a request to Microsoft Graph, which its "
                   f"password signs in to: {roles}", 1,
                   f"Require multifactor authentication or an approval to activate {names}, and require multifactor "
                   f"authentication for all resources for {who}, not for Azure management alone")


def activation_asks(item: dict) -> str:
    """What activating an eligible assignment asks of the user, as a few words."""
    asked = item.get("activation")
    if asked is None:
        return "what activation asks for was not read"
    words = {"MultiFactorAuthentication": "multifactor authentication", "Justification": "a justification",
             "Ticketing": "a ticket number"}
    parts = [words.get(a, a) for a in asked.get("asks") or []]
    if asked.get("context"):
        parts.append("an authentication context, which is not evaluated")
    return f"activation asks for {', '.join(parts)}" if parts else "activation asks for nothing"


def _activation_moves(s: Subscription, g: AttackGraph) -> None:
    """A user -> the same user with its eligible roles active; what that node does that the user already did is
    not shown twice."""
    for oid, items in sorted(s.activations.items()):
        src, dst = s.node(oid), s.node(oid + ELIGIBLE)
        mine = {(e.dst, e.technique) for e in g.edges if e.src == src}
        g.edges[:] = [e for e in g.edges if not (e.src == dst and (e.dst, e.technique) in mine)]
        if not any(e.src == dst for e in g.edges):
            g.nodes.pop(dst, None)      # the roles it would activate give it no move of the graph
            continue
        roles = "; ".join(sorted({f"{i['role']} on {i['where']} ({activation_asks(i)})" for i in items}))
        g.add_edge(src, dst, f"activates its eligible role assignment: {roles}", 1,
                   f"Require an approval to activate {', '.join(sorted({i['role'] for i in items}))}, or remove the "
                   f"eligibility of {s.nodes[oid][2]}")


def _graph_permission_moves(s: Subscription, g: AttackGraph, targets: dict[str, str]) -> None:
    """What an application permission on Microsoft Graph gives the workload that holds it, where Microsoft's
    permissions reference says it: no directory role is needed for any of these.

    - RoleManagement.ReadWrite.Directory and AppRoleAssignment.ReadWrite.All "allow an application to grant
      additional privileges to itself, other applications, or any user": the first adds members to Microsoft Entra
      roles, the second grants application permissions "to any API (including Microsoft Graph)";
    - Application.ReadWrite.All "allow[s] an application to act as other entities": the other applications, not
      the application permissions of Microsoft Graph, which its description leaves out;
    - a group: adding a service principal as a member takes GroupMember.ReadWrite.All and
      Application.ReadWrite.All together (Microsoft's permissions table for that request), and a role-assignable
      group takes RoleManagement.ReadWrite.Directory ("The Group.ReadWrite.All permission won't work").
    That Global Administrator is one of the roles the first permission may assign is this module's reading of
    "adding and removing members to and from Microsoft Entra roles": Microsoft names no role."""
    entra = s.entra
    for sp in entra.get("service_principals", []):
        src, held = s.node(sp["id"]), set(sp.get("graph_permissions") or [])
        if not src or not held or not sp.get("enabled", True):
            continue
        who = s.nodes[sp["id"]][2]
        if GRAPH_ROLES in held:
            g.add_edge(src, ADMIN, f"{GRAPH_ROLES} on Microsoft Graph: adds members to Microsoft Entra roles, so it "
                       "makes itself Global Administrator, then elevates access", 2,
                       f"Remove the application permission {GRAPH_ROLES} from {who}")
        elif GRAPH_GRANTS in held:
            g.add_edge(src, ADMIN, f"{GRAPH_GRANTS} on Microsoft Graph: grants application permissions on any API, "
                       f"Microsoft Graph included, so it grants itself {GRAPH_ROLES}, then makes itself Global "
                       "Administrator", 3, f"Remove the application permission {GRAPH_GRANTS} from {who}")
        if GRAPH_APPS not in held:
            continue
        for oid, name in sorted(targets.items()):
            if s.node(oid) != src:
                g.add_edge(src, s.node(oid), f"{GRAPH_APPS} on Microsoft Graph: adds a credential to application "
                           f"{name} and signs in as it", 1,
                           f"Remove the application permission {GRAPH_APPS} from {who} (Application.ReadWrite.OwnedBy "
                           "for a workload that manages its own applications)")
        through = next((p for p in GRAPH_GROUPS if p in held), None)
        for oid, group in sorted((entra.get("groups") or {}).items()) if through else []:
            dst = s.node(oid)
            # a role-assignable group is out of reach of a group permission; one whose flag was not read is left out
            if dst and dst != src and group.get("assignable_to_role") is False:
                g.add_edge(src, dst, f"{through} with {GRAPH_APPS} on Microsoft Graph: adds itself to group "
                           f"{group.get('name') or oid}, and holds what the group holds", 1,
                           f"Remove the application permission {through} from {who}, or give the roles of group "
                           f"{group.get('name') or oid} to a role-assignable group")


def _bridge_k8s_azure(az: dict, k8s: dict, g: AttackGraph) -> None:
    """Pods reach the instance metadata service by default: they get the kubelet identity, as root on a node does."""
    s = Subscription(az)
    cluster = s.cluster(k8s)
    kubelet = s.node((cluster or {}).get("kubelet_identity", ""))
    if not kubelet or kubelet not in g.nodes:
        return
    name = g.nodes[kubelet]["label"]
    g.add_edge("node:cluster", kubelet, f"root on a node reads the token of the {name} (kubelet identity) from the "
               "instance metadata service", 0, f"Keep the kubelet identity of {cluster['name']} to AcrPull")
    for pod in k8s.get("pods", []):
        pid = f"pod:{pod['namespace']}/{pod['name']}"
        if pid in g.nodes and (pod.get("host_network") or netpol.egress_to(k8s, pod)[0]):
            g.add_edge(pid, kubelet, f"the pod reads the token of the {name} (kubelet identity) from the instance "
                       "metadata service, which pods reach by default", 1,
                       "Block 169.254.169.254 for pods with a network policy (or AKS IMDS restriction) and keep the "
                       f"kubelet identity of {cluster['name']} to AcrPull")
