"""Single-step exposures of an Azure subscription from an ``aisec recon azure`` inventory: what is wrong on its
own, before any chaining (the multi-step attack paths come from ``aisec.paths``).

One finding per resource: security rules open to the internet on administration or database ports, public
addresses with no security group, identities that can assign roles on the whole subscription, public blob
containers, storage accounts that accept their account keys, key vaults on access policies, and the AKS settings
that leave the API server or the cluster-admin credentials open.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths.aws import STALE_KEY_DAYS
from aisec.paths.azure import (
    ALL_PORTS,
    ASSIGN_ROLES,
    GLOBAL_ADMIN,
    GRAPH_ESCALATION,
    OWNER,
    ROLE_ADMIN,
    Subscription,
    _machines,
    _name,
    _public_containers,
    activation_asks,
    allowed_from_internet,
    closed,
    grants,
)
from aisec.paths.conditional_access import ARM, GRAPH, sign_in

# ports that should not answer the whole internet: remote administration, databases, cluster and model APIs
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 23: "telnet", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
               27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2379: "etcd", 10250: "kubelet",
               2375: "Docker API", 8888: "Jupyter", 11434: "Ollama"}


def _azure(inv: dict) -> dict | None:
    if inv.get("cloud") == "azure":
        return inv
    return next((i for i in inv.get("parts", []) if i.get("cloud") == "azure"), None)


def parse(inv: dict) -> list[Finding]:
    az = _azure(inv)
    if not az:
        return []
    s = Subscription(az)
    out: list[Finding] = []

    def add(rule, sev, title, text, res, fix, category="iam", public=False):
        out.append(Finding(source="recon-azure", rule_id=rule, title=title, severity=sev, resource=res, location=s.id,
                           category=category, description=text, remediation=fix, cloud="azure", public=public,
                           account=s.id, tags=["azure"]))

    machines = [m for _, _, m in _machines(az)]
    # application security groups that have a member: a rule to an empty group opens nothing
    members = frozenset(g for m in machines for nic in m.get("nics", []) for g in nic.get("asgs") or [])
    for nsg in (az.get("nsgs") or {}).values():
        rules = {r.get("name", ""): r for r in nsg.get("rules", [])}
        effective: dict[str, list[tuple[int, int]]] = {}   # what each rule really lets in, deny rules applied
        for ports, name in allowed_from_internet(nsg, asgs=members):
            effective.setdefault(name, []).append(ports)
        for name, ranges in effective.items():
            rule = rules[name]
            if str(rule.get("protocol", "*")).lower() not in ("*", "tcp"):
                continue
            everything = ALL_PORTS in ranges
            named = sorted(f"{port} ({what})" for port, what in ADMIN_PORTS.items()
                           if any(lo <= port <= hi for lo, hi in ranges))
            if everything or named:
                add("azure-nsg-open-to-internet", Severity.HIGH,
                    f"Security rule {nsg['name']}/{name} opens {'every port' if everything else ', '.join(named)} "
                    "to the internet",
                    f"Inbound allow from {', '.join(rule.get('sources', []))} at priority {rule.get('priority')}"
                    + (f", to the members of application security group {', '.join(_name(g) for g in rule['destination_asgs'])}"
                       if rule.get("destination_asgs") else "")
                    + ". Whether a machine is reached also depends on its public address, or on a public load "
                    "balancer in front of it, and on the other security group (subnet or network interface).",
                    f"network security group {nsg['name']}", "Restrict the source to known addresses, or use Azure "
                    "Bastion / just-in-time access for administration.", category="network", public=True)

    for _node, label, vm in _machines(az):   # once per machine, or per scale set whatever its number of instances
        bare = [n for n in vm.get("nics", []) if n.get("public_ip") and not n.get("nsg") and not n.get("subnet_nsg")]
        if bare:
            basic = any(n.get("public_ip_sku") == "Basic" for n in bare)
            add("azure-public-ip-without-nsg", Severity.HIGH if basic else Severity.LOW,
                f"{label[:1].upper() + label[1:]} has a public address and no network security group",
                "A Basic public address is open by default: every port of the machine answers the internet."
                if basic else "A Standard public address lets nothing in without a security group, so the address "
                "is unused or the filtering is done elsewhere: check which.", label,
                "Associate a network security group with the subnet or the network interface"
                + (" and replace the Basic address (retired) with a Standard one." if basic else "."),
                category="network", public=basic)

    for oid, (_node, kind, who) in s.nodes.items():
        role = s.can(oid, ASSIGN_ROLES, s.scope) if kind in ("managed-identity", "service-principal") else None
        if role:
            add("azure-identity-can-assign-roles", Severity.HIGH,
                f"{who[:1].upper() + who[1:]} can assign roles on the whole subscription ({role})",
                "A workload identity with " + ("the Owner role" if role == OWNER else f"{ASSIGN_ROLES}")
                + " controls the subscription: whoever runs code as it, or gets its token, can give itself any role.",
                who, "Give the identity the roles its workload needs, at the narrowest scope; for a pipeline that "
                "must assign roles, add a condition that limits which roles and to whom.")

    for oid, items in sorted(s.activations.items()):
        who = s.nodes[oid][2]
        # the roles that assign roles on their scope: the ones an eligibility is usually there to protect
        wide = [i for i in items if (i["template_id"] in (GLOBAL_ADMIN, ROLE_ADMIN) if i.get("directory")
                                     else grants(s.roles.get(i["role_id"]) or {}, ASSIGN_ROLES))]
        if not wide:
            continue
        alone = [i for i in wide if "MultiFactorAuthentication" not in ((i.get("activation") or {}).get("asks") or [])]
        add("azure-eligible-role-self-activated", Severity.MEDIUM if alone else Severity.LOW,
            f"{who[:1].upper() + who[1:]} activates {', '.join(sorted({i['role'] for i in wide}))} without an approval",
            "; ".join(sorted({f"{i['role']} on {i['where']}: {activation_asks(i)}" for i in wide})) + ". An eligible "
            "role is one step away for whoever holds the account: no other person stands in the way"
            + (", and activation does not ask for multifactor authentication." if alone else "."), who,
            "Require an approval to activate these roles (role settings of Privileged Identity Management), and "
            "multifactor authentication on activation.", category="iam")
    if s.eligible_aside:
        add("azure-eligible-role-not-decided", Severity.LOW,
            f"{len(s.eligible_aside)} eligible role assignment(s) are not in the attack paths",
            "; ".join(s.eligible_aside[:8]) + ("; ..." if len(s.eligible_aside) > 8 else "") + ". They are left out "
            "of the graph, not counted as harmless.", f"subscription {s.id}",
            "Check by hand who can activate these roles and what activation asks for.", category="iam")
    if az.get("eligible_not_read"):
        add("azure-eligible-roles-not-read", Severity.LOW, "The eligible role assignments were not read",
            "Privileged Identity Management did not give the eligible role assignments of the subscription (no "
            "permission, or the tenant does not use it). A user who is eligible for a role and activates it by "
            "themselves is therefore not in the attack paths.", f"subscription {s.id}",
            "Run the inventory with an account that may read role eligibility schedules (Reader is enough where "
            "Privileged Identity Management is in use).", category="iam")

    if (az.get("entra") or {}).get("eligible_directory_roles_not_read"):
        add("azure-eligible-directory-roles-not-read", Severity.LOW, "The eligible directory roles were not read",
            "Microsoft Graph did not give the eligible assignments of directory roles. A user who is eligible for "
            "Global Administrator and activates it by themselves is therefore not in the attack paths.",
            f"subscription {s.id}", "Run the inventory with a Microsoft Graph token that has "
            "RoleEligibilitySchedule.Read.Directory and RoleManagementPolicy.Read.Directory.", category="iam")

    entra = az.get("entra")
    if entra is None and "entra_not_read" in az and az["entra_not_read"] != "not asked for":
        add("azure-entra-not-read", Severity.LOW, "Microsoft Entra ID was not read",
            f"{az['entra_not_read']}. Applications' client secrets, their owners and the directory roles (Global "
            "Administrator reaches every subscription) are therefore not in the attack paths, and principals are "
            "shown by object id.", f"subscription {s.id}",
            "Run the inventory with a Microsoft Graph token that has Application.Read.All and "
            "RoleManagement.Read.Directory (az login is enough for an account that may read the directory).")
    for sp in (entra or {}).get("service_principals", []):
        if sp.get("type") == "ManagedIdentity" or not sp.get("enabled", True):
            continue
        name, oid = sp.get("name") or sp["id"], sp["id"]
        registered = [a for a in entra.get("applications", []) if a.get("app_id") and a.get("app_id") == sp.get("app_id")]
        ages = [k.get("age_days", 0) for holder in [sp, *registered] for k in holder.get("client_keys", [])
                if not k.get("expired")]
        old = [a for a in ages if a >= STALE_KEY_DAYS]
        held = sorted({s.roles.get(a["role_id"], {}).get("name") or a["role_id"] for a in s.assignments.get(oid, [])})
        directory = sorted({r["role"] for r in entra.get("directory_roles", []) if r["principal_id"] == oid})
        if old:
            add("azure-app-client-secret-old", Severity.HIGH if held or directory else Severity.MEDIUM,
                f"Application {name} signs in with a client secret {max(old)} days old",
                "A client secret is a password for the application: it does not expire by itself before its end "
                "date, lives outside Azure (a pipeline variable, a configuration file, a laptop) and a leak is "
                "enough to sign in as the application"
                + (f", which holds {', '.join(held + directory)}." if held or directory else "."),
                f"application {name}", "Replace the secret with a federated credential (workload identity "
                "federation), a managed identity or a certificate, then remove it.")
        if directory:
            add("azure-directory-role-on-application", Severity.HIGH,
                f"Application {name} holds the directory role {', '.join(directory)}",
                "A workload with a directory-wide role controls the tenant: whoever signs in as it, owns it or can "
                "add a credential to it gets that role. " + ("Global Administrator can also elevate its access to "
                                                           "every Azure subscription. " if "Global Administrator" in directory else "")
                + "Only the role names and who holds them are read.", f"application {name}",
                "Give the application the Microsoft Graph permissions it needs instead of a directory role.")

    ours = {a.get("app_id") for a in (entra or {}).get("applications", [])}
    for sp in (entra or {}).get("service_principals", []):
        held = set(sp.get("graph_permissions") or [])
        if not held or not sp.get("enabled", True):
            continue
        name = sp.get("name") or sp["id"]
        who = s.nodes[sp["id"]][2] if sp["id"] in s.nodes else f"application {name}"
        # an application registered here has its credentials here; a managed identity has none to leak
        elsewhere = ("" if sp.get("type") == "ManagedIdentity" or sp.get("app_id") in ours else
                     " It is not one of the applications registered in this tenant: its credentials are not "
                     "managed here.")
        escalating = sorted(held & set(GRAPH_ESCALATION))
        if escalating:
            add("azure-graph-permission-escalation", Severity.HIGH,
                f"{who[:1].upper() + who[1:]} holds {', '.join(escalating)} on Microsoft Graph",
                " ".join(GRAPH_ESCALATION[p] for p in escalating) + " An application permission is used without a "
                "signed-in user and needs no directory role: whoever signs in as the workload, owns it or can add "
                "a credential to it gets it." + elsewhere, who,
                "Remove the permission, or replace it with the narrowest one the workload needs "
                "(Application.ReadWrite.OwnedBy for a workload that manages its own applications), and review who "
                "owns the application.")
        broad = sorted(held - set(GRAPH_ESCALATION))
        if broad:
            add("azure-graph-permission-broad", Severity.MEDIUM,
                f"{who[:1].upper() + who[1:]} holds {', '.join(broad)} on Microsoft Graph",
                "Write access to the whole directory without a signed-in user: Microsoft counts these among the "
                "permissions to look at first after an incident. A group permission adds any user to a group that "
                "is not role-assignable, so to the Azure roles that group holds; adding the workload itself also "
                "takes Application.ReadWrite.All. No move is drawn from these permissions alone." + elsewhere, who,
                "Replace the permission with the narrowest one the workload needs, scoped to the objects it "
                "manages where Microsoft Graph allows it.")
    # the same permissions in their delegated form, granted by an administrator for every user of the tenant. Not a
    # move: what the application can do depends on who signs in to it, and that is not read
    for sp in (entra or {}).get("service_principals", []):
        delegated = sorted(sp.get("graph_delegated") or [])
        if not delegated or not sp.get("enabled", True):
            continue
        name = sp.get("name") or sp["id"]
        who = s.nodes[sp["id"]][2] if sp["id"] in s.nodes else f"application {name}"
        caution = sorted(set(delegated) & set(GRAPH_ESCALATION))
        add("azure-graph-delegated-permission-tenant-wide", Severity.MEDIUM if caution else Severity.LOW,
            f"{who[:1].upper() + who[1:]} may use {', '.join(delegated)} on Microsoft Graph on behalf of any user",
            "An administrator consented to these delegated permissions for the whole tenant (consent type "
            "AllPrincipals: Microsoft, \"authorization to impersonate all users\"). The application then acts as "
            "whoever signs in to it, within these permissions: Microsoft, \"the application can't access anything "
            "the signed-in user couldn't access\". With an ordinary user it does little; with an administrator "
            "signed in, it can use that administrator's rights"
            + (f". {', '.join(caution)}: among the permissions Microsoft puts a caution on (granting privileges, "
               "managing credentials)" if caution else "")
            + ". No move is drawn from it: who signs in to the application is not read."
            + (" It is not one of the applications registered in this tenant: its credentials are not managed here."
               if sp.get("type") != "ManagedIdentity" and sp.get("app_id") not in ours else ""), who,
            "If the application does not need these permissions for every user, remove the tenant-wide grant and "
            "consent for the users who need it, require an assignment to sign in to the application, and prefer "
            "the narrowest permission that does the job.")
    if entra and (entra.get("graph_delegated_not_read") or entra.get("graph_delegated_truncated")):
        part = "only in part" if entra.get("graph_delegated_truncated") else "not"
        add("azure-graph-delegated-permissions-not-read", Severity.LOW,
            f"The delegated permissions on Microsoft Graph were {part} read",
            f"Which applications were granted a delegated permission on Microsoft Graph was {part} read"
            + ("" if entra.get("graph_delegated_truncated") else
               " (the Microsoft Graph service principal was not in the list, or the request was refused)")
            + ". An application that may act on the directory on behalf of every user who signs in to it is "
            "therefore not reported.", f"subscription {s.id}",
            "Run the inventory with a Microsoft Graph token that has Directory.Read.All (the least privileged "
            "permission Microsoft gives for listing delegated permission grants).")
    if entra and (entra.get("graph_permissions_not_read") or entra.get("graph_permissions_truncated")):
        part = "only in part" if entra.get("graph_permissions_truncated") else "not"
        add("azure-graph-permissions-not-read", Severity.LOW,
            f"The application permissions on Microsoft Graph were {part} read",
            "Which applications and managed identities hold an application permission on Microsoft Graph was "
            f"{part} read" + ("" if entra.get("graph_permissions_truncated") else
                              " (the Microsoft Graph service principal was not in the list, or the request was "
                              "refused)")
            + ". A workload that can make itself an administrator of the directory through such a permission is "
            "therefore not in the attack paths.", f"subscription {s.id}",
            "Run the inventory with a Microsoft Graph token that has Application.Read.All.")

    not_decided: dict[str, str] = {}      # Conditional Access policy -> what was not read or not decided
    for oid, user in sorted(((entra or {}).get("users") or {}).items()):
        if not user.get("enabled", True) or user.get("mfa_capable") is not False:
            continue
        name = user.get("name") or oid
        # per audience: a policy on Azure management alone counts for Azure Resource Manager, not for Microsoft Graph
        verdict, graph = sign_in(entra, oid, ARM), sign_in(entra, oid, GRAPH)
        not_decided.update(dict(verdict.undecided) if verdict else {})
        # what the account holds itself, and through the groups it is a member of
        through = {gid: g.get("name") or gid for gid, g in (entra.get("groups") or {}).items()
                   if any(m["id"] == oid for m in g.get("members", []))}
        holders = [oid, *through]
        held = sorted({s.roles.get(a["role_id"], {}).get("name") or a["role_id"]
                       for h in holders for a in s.assignments.get(h, [])})
        directory = sorted({r["role"] for r in entra.get("directory_roles", []) if r["principal_id"] in holders})
        # the directory roles it is eligible for and activates with a request to Microsoft Graph, without a second
        # factor (only where Azure Resource Manager alone is closed to its password)
        activated = sorted({i["role"] for i in s.password_activations.get(oid, [])})
        if held or directory or activated:
            wide = "Owner" in held or bool(directory)
            via = sorted(name_ for gid, name_ in through.items() if s.assignments.get(gid) or any(
                r["principal_id"] == gid for r in entra.get("directory_roles", [])))
            holds = (f"User {name} holds {', '.join(directory + held)}" if held or directory else f"User {name}") + (
                f" (through group {', '.join(via)})" if via else "")
            if activated:
                holds += f"{', ' if held or directory else ' '}is eligible for {', '.join(activated)}"
            report = ("The authentication methods report says this account has no strong method registered that the "
                      "tenant's policy allows" + (" (one is registered, but the policy does not allow it)"
                                                  if user.get("mfa_registered") else ""))
            if verdict and verdict.closed and graph and not graph.closed:
                # closed on Azure Resource Manager only: what the account does through Microsoft Graph is still there
                add("azure-user-no-mfa", Severity.HIGH if directory or activated else Severity.MEDIUM,
                    f"{holds} and has no multifactor method it may use; Conditional Access closes its sign-in to "
                    "Azure Resource Manager only",
                    f"{report}. {', '.join(verdict.by)} "
                    + ("ask" if len(verdict.by) > 1 else "asks") + " for what a password does not give on Azure "
                    "management, the registration of a method included, so a guessed or reused password does not "
                    "sign in to Azure Resource Manager: the Azure roles of the account are not usable that way. It "
                    "does sign in to Microsoft Graph, which a policy on Azure management does not apply to "
                    "(Microsoft): the directory roles of the account, the applications it owns and the groups it "
                    "manages are within reach, and a role that manages Conditional Access changes that policy. The "
                    "data of storage accounts and key vaults is read with a token for another resource, which "
                    f"Microsoft does not list under that policy. For Microsoft Graph: {graph.why}."
                    + (f" Activating {', '.join(activated)}, which the account is eligible for, is a request to "
                       "Microsoft Graph too, and activation asks for no second factor: the password is enough for it."
                       if activated else "")
                    + (f" Not decided: {graph.note()}." if graph.undecided else ""), f"user {name}",
                    "Require multifactor authentication for all resources with Conditional Access, not for Azure "
                    "management alone, and give the account a phishing-resistant method.")
                continue
            if verdict and verdict.closed:   # no way in from outside: kept as a low finding, the account still has no method
                where = " from outside the trusted locations" if verdict.outside_trusted_only else ""
                add("azure-user-no-mfa", Severity.LOW,
                    f"{holds} and has no multifactor method it may use; Conditional Access closes its sign-in{where}",
                    f"{report}. A password alone does not sign it in{where}: {', '.join(verdict.by)} "
                    + ("apply" if len(verdict.by) > 1 else "applies") + " to the account and "
                    + ("ask" if len(verdict.by) > 1 else "asks") + " for what a password does not give, the "
                    "registration of a method included."
                    + (" From a trusted location, the password is still enough." if where else ""), f"user {name}",
                    "Give the account a phishing-resistant method (a Temporary Access Pass lets it register one), "
                    "and keep the policies enforced.")
                continue
            add("azure-user-no-mfa", Severity.HIGH if wide else Severity.MEDIUM,
                f"{holds} and has no multifactor method it may use",
                f"{report}: a guessed or reused password is enough to sign in"
                + (", unless a Conditional Access policy asks for multifactor authentication, which was not read."
                   if verdict is None else f". {verdict.why[0].upper()}{verdict.why[1:]}."
                   + (f" Not decided: {verdict.note()}." if verdict.undecided else "")), f"user {name}",
                "Register a phishing-resistant method for the account, require multifactor authentication for "
                "privileged roles with Conditional Access, and protect the user action Register security "
                "information with an enforced policy (a Temporary Access Pass lets a new account register).")
    if not_decided:
        listed = sorted(not_decided.items())
        add("azure-conditional-access-not-decided", Severity.LOW,
            f"{len(listed)} Conditional Access polic{'y' if len(listed) == 1 else 'ies'} could not be decided for the "
            "accounts without a second factor",
            "; ".join(f"{policy}: {reason}" for policy, reason in listed[:10]) + ("..." if len(listed) > 10 else "")
            + ". A policy that is not decided closes nothing on the attack paths: the accounts it may protect are "
            "still shown as a way in.", f"subscription {s.id}",
            "Review these policies by hand for the accounts named in the azure-user-no-mfa findings.")
    if (entra or {}).get("conditional_access_not_read"):
        add("azure-conditional-access-not-read", Severity.LOW, "Conditional Access policies were not read",
            f"{entra['conditional_access_not_read']}. Whether a policy stops an account without a second factor from "
            "signing in with its password is therefore not known: these accounts are shown as a way in.",
            f"subscription {s.id}", "Grant Policy.Read.All to the identity that runs the inventory.")
    unread = sorted(g.get("name") or gid for gid, g in ((entra or {}).get("groups") or {}).items()
                    if g.get("members_not_read") or g.get("members_truncated"))
    if unread:
        add("azure-group-members-not-read", Severity.LOW,
            f"The members of {len(unread)} group(s) that hold roles were not read, or only in part",
            f"Groups: {', '.join(unread[:10])}" + ("..." if len(unread) > 10 else "") + ". Whoever is in them holds "
            "their roles, and is missing from the attack paths (a group read in part is one with more than 500 "
            "members).", f"subscription {s.id}",
            "Grant GroupMember.ReadBasic.All (and Member.Read.Hidden for groups with hidden membership) to the "
            "identity that runs the inventory, and review large groups that hold roles by hand.")
    if (entra or {}).get("sign_in_not_read"):
        add("azure-sign-in-methods-not-read", Severity.LOW, "Users' sign-in methods were not read",
            f"{entra['sign_in_not_read']}. Whether the users who hold roles have a second factor is therefore not "
            "known, and no user is a way in on the attack paths.", f"subscription {s.id}",
            "Grant AuditLog.Read.All to the identity that runs the inventory (see Microsoft's page on the "
            "permissions and licences of the authentication methods activity report).")

    for account in az.get("storage_accounts", []):
        public = _public_containers(account)
        wall = closed(account)
        if public and wall:   # anonymous, but only for the networks the account lets in
            add("azure-storage-public-container", Severity.MEDIUM,
                f"Storage account {account['name']} serves container(s) {', '.join(public)} without credentials, "
                "behind its firewall",
                "The account allows anonymous access (allowBlobPublicAccess) and these containers are set to Blob or "
                f"Container level. The account is closed to public networks ({wall}), so only the networks it allows "
                "read them, but they do so without any credential.", f"storage account {account['name']}",
                "Set allowBlobPublicAccess to false on the account, or the containers' access level to private.",
                category="data")
        elif public:
            add("azure-storage-public-container", Severity.HIGH,
                f"Storage account {account['name']} serves container(s) {', '.join(public)} to anyone",
                "The account allows anonymous access (allowBlobPublicAccess) and these containers are set to Blob or "
                "Container level: their blobs are read without any credential.", f"storage account {account['name']}",
                "Set allowBlobPublicAccess to false on the account, or the containers' access level to private.",
                category="data", public=True)
        if account.get("shared_key"):
            add("azure-storage-shared-key", Severity.LOW,
                f"Storage account {account['name']} accepts its account keys (Shared Key)",
                "The account keys give full access to the data and cannot be scoped or traced to a person; anyone "
                "allowed to list them (Contributor and above) holds them.", f"storage account {account['name']}",
                "Use Microsoft Entra authorization and set allowSharedKeyAccess to false.", category="data")

    for kv in az.get("key_vaults", []):
        if not kv.get("rbac"):
            add("azure-keyvault-access-policies", Severity.MEDIUM,
                f"Key vault {kv['name']} uses access policies instead of Azure RBAC",
                "With access policies, any role that includes Microsoft.KeyVault/vaults/write (Contributor, Key "
                "Vault Contributor) can give itself access to the secrets by adding a policy.",
                f"key vault {kv['name']}", "Switch the vault to Azure RBAC authorization (enableRbacAuthorization) "
                "and grant Key Vault Secrets User where needed.")   # an authorization model, not an exposed secret

    for c in az.get("aks_clusters", []):
        who = f"AKS cluster {c['name']}"
        if not c.get("private") and not c.get("authorized_ip_ranges"):
            add("azure-aks-api-open", Severity.MEDIUM, f"The API server of {who} answers the whole internet",
                "The cluster is not private and has no authorized IP ranges: every address can reach the Kubernetes "
                "API (authentication still applies).", who,
                "Set authorized IP ranges, or make the cluster private.", category="kubernetes", public=True)
        if not c.get("local_accounts_disabled"):
            add("azure-aks-local-accounts", Severity.MEDIUM, f"{who} still has its local accounts",
                "Whoever may call listClusterAdminCredential downloads a cluster-admin certificate that Microsoft "
                "Entra ID does not govern: no conditional access, no per-user audit trail.", who,
                "Disable local accounts (disableLocalAccounts) once Microsoft Entra integration is on, then rotate "
                "the cluster certificates.", category="kubernetes")
    return out
