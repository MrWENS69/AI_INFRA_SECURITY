"""Single-step exposures of a GCP project from an ``aisec recon gcp`` inventory: what is wrong on its own, before
any chaining (the multi-step attack paths come from ``aisec.paths``).

One finding per resource: firewall rules open to the internet on admin or database ports, user-managed service
account keys, service accounts anyone can use, basic roles on service accounts, public buckets, instances running
as the default service account with every API in scope, credentials in instance metadata, and the GKE settings
that expose the control plane or the node's service account.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths.gcp import (
    BASIC_ROLES,
    CLOUD_PLATFORM,
    GKE_METADATA,
    PUBLIC_MEMBERS,
    READ_OBJECTS,
    STALE_KEY_DAYS,
    Project,
    applies,
    firewall_policy_notes,
    group_notes,
    is_default_compute_sa,
)
from aisec.paths.graph import INTERNET, OPEN_CIDRS

# ports that should not answer the whole internet: remote administration, databases, cluster and model APIs
ADMIN_PORTS = {"22": "SSH", "3389": "RDP", "23": "telnet", "5900": "VNC", "3306": "MySQL", "5432": "PostgreSQL",
               "1433": "SQL Server", "27017": "MongoDB", "6379": "Redis", "9200": "Elasticsearch", "2379": "etcd",
               "10250": "kubelet", "2375": "Docker API", "8888": "Jupyter", "11434": "Ollama"}


def _gcp(inv: dict) -> dict | None:
    if inv.get("cloud") == "gcp":
        return inv
    return next((i for i in inv.get("parts", []) if i.get("cloud") == "gcp"), None)


def _in_range(port: str, spec: str) -> bool:
    lo, _, hi = spec.partition("-")
    try:
        return int(lo) <= int(port) <= int(hi or lo)
    except ValueError:
        return False


def _vertex_logs(gcp: dict, project: str, add) -> None:
    """Is a call to a model on Vertex AI written anywhere? Google does not write Data Access entries unless someone
    turned them on, on the project or above it: "the resulting configuration is the union of the configurations"."""
    if gcp.get("vertex_ai", "") in ("", "DISABLED"):   # not used, or an inventory older than this check
        return
    where = f"project {project}"
    levels = [(where, gcp.get("audit_logs")),
              *((f"{a.get('type')} {a.get('id')}", a.get("audit_logs")) for a in gcp.get("ancestors") or [])]
    on = [entry for _, entries in levels for entry in entries or []
          if entry.get("type") == "DATA_READ" and entry.get("service") in ("aiplatform.googleapis.com", "allServices")]
    unread = [name for name, entries in levels if entries is None]
    fix = ("Turn on the Data Access audit logs, type DATA_READ, for aiplatform.googleapis.com on the project (auditConfigs "
           "of its IAM policy). They are billed by volume; they hold who, when, from where and which model, never the "
           "prompt nor the answer. aisec ingest then reads them.")
    if on:
        exempted = sorted({member for entry in on for member in entry.get("exempted") or []})
        if exempted:
            add("gcp-vertex-data-access-log-exempted", Severity.LOW,
                f"The calls of {len(exempted)} identity(ies) to Vertex AI models are left out of the audit logs",
                f"Data Access logs are on, except for {', '.join(exempted[:5])}{' and more' if len(exempted) > 5 else ''}: "
                "what these identities, or someone using them, run on Vertex AI is written nowhere.", where,
                "Remove the exemption unless its volume is the reason for it and the identity cannot be used from "
                "elsewhere.", category="llm")
    elif unread or gcp["vertex_ai"] is None:
        add("not-tested:gcp-vertex-data-access-log", Severity.INFO,
            f"Not known: whether calls to Vertex AI models are recorded in project {project}",
            ("Whether the project uses Vertex AI could not be read. " if gcp["vertex_ai"] is None else "")
            + (f"The IAM policy of {', '.join(unread)} could not be read, and the logs may be turned on there."
               if unread else ""), where,
            "Run the inventory with an identity that may read them (serviceusage.services.get on the project, getIamPolicy "
            "on the levels above it).", category="llm")
    else:
        add("gcp-vertex-data-access-log-off", Severity.MEDIUM, "Calls to Vertex AI models are not recorded",
            f"Vertex AI is turned on in project {project}, and nothing turns on its Data Access audit logs (DATA_READ), on "
            "the project or above it. Google writes them only on request: nobody can tell who ran which model, and stolen "
            "credentials used on it leave no trace but the bill.", where, fix, category="llm")


def parse(inv: dict) -> list[Finding]:
    gcp = _gcp(inv)
    if not gcp:
        return []
    project = gcp.get("project", "")
    p = Project(gcp)
    out: list[Finding] = []

    def add(rule, sev, title, text, res, fix, category="iam", public=False):
        out.append(Finding(source="recon-gcp", rule_id=rule, title=title, severity=sev, resource=res,
                           location=project, category=category, description=text, remediation=fix, cloud="gcp",
                           account=project, public=public, tags=["gcp"]))

    for rule in gcp.get("firewalls", []):
        if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled") or \
                not OPEN_CIDRS & set(rule.get("source_ranges", [])):
            continue
        everything = any(a.get("protocol") == "all" or (a.get("protocol") in ("tcp", "udp") and not a.get("ports"))
                         for a in rule.get("allowed", []))
        named = sorted({f"{port} ({name})" for a in rule.get("allowed", []) if a.get("protocol") == "tcp"
                        for port, name in ADMIN_PORTS.items() if any(_in_range(port, s) for s in a.get("ports") or [])})
        if not everything and not named:
            continue
        target = "instances tagged " + ", ".join(rule["target_tags"]) if rule.get("target_tags") else \
            "instances running as " + ", ".join(rule["target_service_accounts"]) \
            if rule.get("target_service_accounts") else "every instance of the network"
        add("gcp-firewall-open-to-internet", Severity.HIGH,
            f"Firewall rule {rule['name']} opens {'every port' if everything else ', '.join(named)} to the internet",
            f"Ingress from 0.0.0.0/0 on network {rule.get('network', '')}, for {target}. Whether an instance is "
            "reached also depends on its external address and on deny rules with a higher priority.",
            f"firewall {rule['name']}", "Restrict the source ranges to known addresses, or use Identity-Aware Proxy "
            "for administration.", category="network", public=True)

    for sa in gcp.get("service_accounts", []):
        email = sa["email"]
        live = [k for k in sa.get("keys", []) if not k.get("expired") and not k.get("disabled")]
        old = [k["age_days"] for k in live if k.get("age_days", 0) >= STALE_KEY_DAYS]
        if live and not sa.get("disabled"):
            add("gcp-sa-user-managed-key", Severity.MEDIUM if old else Severity.LOW,
                f"Service account {email} has {len(live)} user-managed key(s)"
                + (f", the oldest {max(old)} days old" if old else ""),
                "A user-managed key is a long-lived credential that lives outside Google Cloud (a laptop, a CI "
                "secret, a repository): it does not expire by itself and a leak is enough to act as the account.",
                f"service account {email}", "Delete the keys and use an attached service account or workload "
                "identity federation; enforce the constraint iam.disableServiceAccountKeyCreation.")
        anyone = sorted({b["role"] for b in sa.get("bindings", []) if applies(b)
                         and set(b.get("members", [])) & set(PUBLIC_MEMBERS)})
        if anyone:
            add("gcp-sa-public-binding", Severity.CRITICAL, f"Anyone can use service account {email}",
                f"Its IAM policy grants {', '.join(anyone)} to allUsers or allAuthenticatedUsers.",
                f"service account {email}", "Remove allUsers / allAuthenticatedUsers from the policy of the "
                "service account.", public=True)
        above = [(b, f"{a['type']} {a['id']}") for a in gcp.get("ancestors") or [] for b in a.get("bindings") or []]
        held = [(b["role"], level) for b, level in [(b, "") for b in gcp.get("bindings", [])] + above
                if b.get("role") in BASIC_ROLES and applies(b) and f"serviceAccount:{email}" in b.get("members", [])]
        basic = sorted({role for role, _ in held})
        inherited = sorted({level for _, level in held if level})
        if basic and not sa.get("disabled"):
            add("gcp-sa-basic-role", Severity.HIGH, f"Service account {email} holds {', '.join(basic)} on the project"
                + (f" (inherited from {', '.join(inherited)})" if inherited else ""),
                ("It is the Compute Engine default service account, which every instance and GKE node runs as "
                 "unless another one is chosen. " if sa.get("default") else "")
                + "A basic role covers nearly every service: whoever gets a token of this account controls "
                "the project's resources.", f"service account {email}",
                "Replace the basic role with the predefined roles the workload needs"
                + (" and enforce the constraint iam.automaticIamGrantsForDefaultServiceAccounts."
                   if sa.get("default") else "."))

    for b in gcp.get("buckets", []):
        roles = sorted({x["role"] for x in b.get("bindings", []) if applies(x)
                        and set(x.get("members", [])) & set(PUBLIC_MEMBERS)})
        if roles:
            readable = p.can(INTERNET, READ_OBJECTS, ("bucket", b["name"]))
            add("gcp-bucket-public", Severity.HIGH if readable else Severity.MEDIUM,
                f"Bucket {b['name']} is public" + (": anyone reads its objects" if readable else ""),
                f"Its IAM policy grants {', '.join(roles)} to allUsers or allAuthenticatedUsers.",
                f"bucket {b['name']}", "Remove the public members and enforce public access prevention on the "
                "bucket (or on the organization).", category="data", public=True)

    _vertex_logs(gcp, project, add)
    if gcp.get("not_read"):
        add("gcp-policy-not-read", Severity.LOW,
            f"{len(gcp['not_read'])} IAM polic{'ies' if len(gcp['not_read']) > 1 else 'y'} above project {project} "
            "could not be read",
            "Not read: " + "; ".join(gcp["not_read"]) + ". Roles granted on a folder or the organization apply to "
            "the project, and deny policies attached there remove permissions in it: the attack paths of this "
            "project are computed without them, so a path may be missing and a path may be shown that a deny "
            "policy blocks.", f"project {project}",
            "Run the inventory with an identity that may read them (resourcemanager.folders.getIamPolicy / "
            "resourcemanager.organizations.getIamPolicy on those levels; the Deny Reviewer role for deny policies), "
            "or confirm these levels by hand.")
    if p.unevaluated:
        shown = "; ".join(f"{u['role']} on {u['on'] or 'the project'}: {u['title'] or u['expression'][:80]}"
                          for u in p.unevaluated[:8])
        add("gcp-condition-not-evaluated", Severity.LOW,
            f"{len(p.unevaluated)} role binding(s) with an IAM condition were not evaluated",
            f"Left out of the attack paths, because the condition depends on the request or the resource: {shown}"
            + ("; ..." if len(p.unevaluated) > 8 else "") + ". Decided: conditions that bound the time, and "
            "conditions on a resource's name, type or service for the buckets and the secrets of the project.",
            f"project {project}", "Review these bindings by hand: a condition narrows a grant, it does not remove it.")

    unread = group_notes(inv)
    if unread:
        add("gcp-group-members-not-read", Severity.LOW,
            f"{len(unread)} point(s) about the members of the groups that hold roles are not known",
            "; ".join(unread[:8]) + ("; ..." if len(unread) > 8 else "") + ". Whoever is in these groups holds their "
            "roles and is missing from the attack paths; nobody is put in a group by guesswork.", f"project {project}",
            "Give the identity that runs the inventory the Groups administrator role, or make it an owner of these "
            "groups, and review nested groups by hand.")

    aside = firewall_policy_notes(inv)
    if aside:
        add("gcp-firewall-policy-not-decided", Severity.LOW,
            f"{len(aside)} point(s) of the firewall policies were left aside",
            "; ".join(aside[:8]) + ("; ..." if len(aside) > 8 else "") + ". What is left aside is treated as if it did "
            "not exist: an instance may be shown as exposed although one of these rules closes the port, or the "
            "other way round. Regional firewall policies are read for the regions where the project has an "
            "instance whose subnetwork is known.", f"project {project}",
            "Check these rules by hand for the instances the attack paths show as exposed.", category="network")

    if p.deny_unevaluated:
        add("gcp-deny-rule-not-applied", Severity.LOW,
            f"{len(p.deny_unevaluated)} deny rule(s) were not applied to the attack paths",
            "Not decided from the inventory: " + "; ".join(p.deny_unevaluated[:8])
            + ("; ..." if len(p.deny_unevaluated) > 8 else "") + ". The paths are shown as if these rules did "
            "not exist, so one of them may be blocked.", f"project {project}",
            "Check by hand whether one of these rules covers a principal on a path.")

    for inst in gcp.get("instances", []):
        email = inst.get("service_account", "")
        if is_default_compute_sa(email) and CLOUD_PLATFORM in inst.get("scopes", []):
            add("gcp-instance-default-sa-full-scope", Severity.HIGH if p.grants.get(f"gsa:{email}") else Severity.MEDIUM,
                f"Instance {inst['name']} runs as the default service account with the cloud-platform scope",
                "Code on the instance (or a request forged through it to the metadata server) gets a token for "
                f"every API {email} is allowed to call.", f"instance {inst['name']}",
                "Attach a dedicated service account with the roles this instance needs.", category="compute",
                public=bool(inst.get("public_ips")))
        if inst.get("metadata_secrets"):
            add("gcp-instance-metadata-secrets", Severity.HIGH,
                f"Credentials in the metadata of instance {inst['name']} ({', '.join(inst['metadata_secrets'])})",
                "Startup scripts and custom metadata are readable by every process on the instance through the "
                "metadata server, and by whoever can read the instance. Only the kind was recorded, not the value.",
                f"instance {inst['name']}", "Read the credentials from Secret Manager at boot, remove them from "
                "the metadata and rotate them.", category="secrets", public=bool(inst.get("public_ips")))

    for c in gcp.get("gke_clusters", []):
        who = f"GKE cluster {c['name']}"
        nets = c.get("authorized_networks") or {}
        if c.get("public") and (not nets.get("enabled") or OPEN_CIDRS & set(nets.get("cidrs", []))):
            add("gcp-gke-control-plane-open", Severity.MEDIUM,
                f"The control plane of {who} answers the whole internet",
                "The public endpoint is on and no authorized network restricts it: every address can reach the "
                "Kubernetes API (authentication still applies).", who,
                "Enable authorized networks with your own ranges, or turn the public endpoint off.",
                category="kubernetes", public=True)
        if c.get("legacy_abac"):
            add("gcp-gke-legacy-abac", Severity.HIGH, f"{who} still uses legacy ABAC authorization",
                "Legacy ABAC grants permissions outside Kubernetes RBAC, which the RBAC checks do not see.", who,
                "Disable legacy ABAC and grant access with RBAC.", category="kubernetes")
        for pool in c.get("node_pools", []):
            name = f"node pool {c['name']}/{pool['name']}"
            if not c.get("autopilot") and pool.get("metadata_mode") != GKE_METADATA:
                add("gcp-gke-node-metadata-exposed", Severity.MEDIUM,
                    f"Pods of {name} can read the node's service account token",
                    "The pool does not run the GKE metadata server (workloadMetadataConfig.mode is "
                    f"{pool.get('metadata_mode') or 'unset'}): a pod's requests to the metadata server reach "
                    "Compute Engine's, which serves the token of the node's service account.", name,
                    "Enable Workload Identity Federation for GKE on the cluster and set the pool's "
                    "workloadMetadataConfig.mode to GKE_METADATA.", category="kubernetes")
            if pool.get("service_account") in ("", "default") or is_default_compute_sa(pool.get("service_account", "")):
                add("gcp-gke-default-node-sa", Severity.MEDIUM,
                    f"The nodes of {name} run as the Compute Engine default service account",
                    "That account is shared with every instance that did not choose another one, and it is often "
                    "an Editor of the project.", name,
                    "Create a service account for the nodes with the minimum roles GKE needs and use it for "
                    "the pool.", category="kubernetes")
    return out
