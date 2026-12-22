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
                           public=public, tags=["gcp"]))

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
        anyone = sorted({b["role"] for b in sa.get("bindings", []) if not b.get("conditional")
                         and set(b.get("members", [])) & set(PUBLIC_MEMBERS)})
        if anyone:
            add("gcp-sa-public-binding", Severity.CRITICAL, f"Anyone can use service account {email}",
                f"Its IAM policy grants {', '.join(anyone)} to allUsers or allAuthenticatedUsers.",
                f"service account {email}", "Remove allUsers / allAuthenticatedUsers from the policy of the "
                "service account.", public=True)
        basic = sorted({b["role"] for b in gcp.get("bindings", []) if b.get("role") in BASIC_ROLES
                        and not b.get("conditional") and f"serviceAccount:{email}" in b.get("members", [])})
        if basic and not sa.get("disabled"):
            add("gcp-sa-basic-role", Severity.HIGH, f"Service account {email} holds {', '.join(basic)} on the project",
                ("It is the Compute Engine default service account, which every instance and GKE node runs as "
                 "unless another one is chosen. " if sa.get("default") else "")
                + "A basic role covers nearly every service: whoever gets a token of this account controls "
                "the project's resources.", f"service account {email}",
                "Replace the basic role with the predefined roles the workload needs"
                + (" and enforce the constraint iam.automaticIamGrantsForDefaultServiceAccounts."
                   if sa.get("default") else "."))

    for b in gcp.get("buckets", []):
        roles = sorted({x["role"] for x in b.get("bindings", []) if not x.get("conditional")
                        and set(x.get("members", [])) & set(PUBLIC_MEMBERS)})
        if roles:
            readable = p.can(INTERNET, READ_OBJECTS, ("bucket", b["name"]))
            add("gcp-bucket-public", Severity.HIGH if readable else Severity.MEDIUM,
                f"Bucket {b['name']} is public" + (": anyone reads its objects" if readable else ""),
                f"Its IAM policy grants {', '.join(roles)} to allUsers or allAuthenticatedUsers.",
                f"bucket {b['name']}", "Remove the public members and enforce public access prevention on the "
                "bucket (or on the organization).", category="data", public=True)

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
