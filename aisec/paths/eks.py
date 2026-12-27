"""One graph for a cluster and its cloud account: EKS (IRSA, Pod Identity and the node role through the instance
metadata service) here, GKE in ``aisec.paths.gcp``, AKS in ``aisec.paths.azure``.
"""
from __future__ import annotations

import fnmatch
from urllib.parse import urlparse

from aisec.paths import netpol
from aisec.paths.aws import _as_list, _build_aws, _match
from aisec.paths.azure import _bridge_k8s_azure, _build_azure
from aisec.paths.gcp import _bridge_k8s_gcp, _build_gcp
from aisec.paths.graph import ADMIN, FORMAT, K8S_ADMIN, AttackGraph
from aisec.paths.host import _build_host, is_host
from aisec.paths.kubernetes import _build_k8s

IRSA_ANNOTATION = "eks.amazonaws.com/role-arn"


_SUB_OPERATORS = ("stringequals", "stringlike", "forallvalues:stringequals", "foranyvalue:stringequals",
                  "forallvalues:stringlike", "foranyvalue:stringlike")


def combine(inventories: list[dict]) -> dict:
    """One graph for a cloud account and a Kubernetes cluster: the pod -> IAM role moves of EKS, the pod -> service
    account moves of GKE, or the pod -> managed identity moves of AKS are added. Any number of hosts too, each tied
    to its instance of the cloud account when its owner said which it is."""
    hosts = [i for i in inventories if is_host(i)]
    inventories = [i for i in inventories if not is_host(i)]
    if any(i.get("format") != FORMAT for i in inventories):
        raise ValueError("not an aisec inventory")
    clouds = [i for i in inventories if i.get("cloud", "aws") in ("aws", "gcp", "azure")]
    k8s = [i for i in inventories if i.get("cloud") == "kubernetes"]
    if len(clouds) > 1 or len(k8s) > 1 or len(clouds) + len(k8s) != len(inventories):
        raise ValueError("combine at most one AWS, GCP or Azure inventory with at most one Kubernetes inventory")
    names = [str(i.get("host")) for i in hosts]
    if len(set(names)) < len(names):
        raise ValueError("two host inventories have the same name: give each its own (aisec recon host --name)")
    return {"format": FORMAT, "cloud": "combined", "parts": clouds + k8s + hosts}


def _build_combined(inv: dict, g: AttackGraph) -> AttackGraph:
    parts = inv.get("parts", [])
    aws = next((i for i in parts if i.get("cloud", "aws") == "aws" and not is_host(i)), None)
    gcp = next((i for i in parts if i.get("cloud") == "gcp"), None)
    azure = next((i for i in parts if i.get("cloud") == "azure"), None)
    k8s = next((i for i in parts if i.get("cloud") == "kubernetes"), None)
    if aws:
        _build_aws(aws, g)
    if k8s:
        _build_k8s(k8s, g, admin=K8S_ADMIN if aws or gcp or azure else ADMIN)
    if gcp:  # after the cluster: a Workload Identity member is the cluster's own service-account node
        _build_gcp(gcp, g)
    if azure:  # after the cluster too: federated credentials and the cluster-admin credentials point at its nodes
        _build_azure(azure, g, k8s)
    if aws and k8s:
        _bridge_k8s_aws(aws, k8s, g)
    if gcp and k8s:
        _bridge_k8s_gcp(gcp, k8s, g)
    if azure and k8s:
        _bridge_k8s_azure(azure, k8s, g)
    for host in (i for i in parts if is_host(i)):       # last: a host is tied to a node of the cloud account
        _build_host(host, g, clouds=bool(aws or gcp or azure))
    return g


def irsa_trust(role: dict, issuer: str, namespace: str, service_account: str) -> str | None:
    """Why the role's trust policy accepts this service account's web identity token (IRSA), or None.
    issuer: the cluster's service-account issuer; empty = unknown (match on the service account only)."""
    host = issuer.removeprefix("https://").rstrip("/").lower()
    ident = f"system:serviceaccount:{namespace}:{service_account}"
    for st in role.get("trust") or []:
        if st.get("Effect") != "Allow" or not _match(_as_list(st.get("Action")), "sts:AssumeRoleWithWebIdentity", True):
            continue
        principal = st.get("Principal")
        federated = _as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        for provider in (f.split("oidc-provider/", 1)[1].lower() for f in federated if "oidc-provider/" in f):
            if host and provider != host:
                continue
            subs = [str(v) for op, cond in (st.get("Condition") or {}).items() if op.lower() in _SUB_OPERATORS
                    for k, vals in cond.items() if k.lower() == f"{provider}:sub" for v in _as_list(vals)]
            if not subs:
                return f"the trust of {role['name']} has no sub condition: any service account of the cluster"
            if any(fnmatch.fnmatchcase(ident, v) for v in subs):
                return f"the trust of {role['name']} allows {ident}" + ("" if host else " (cluster issuer unknown)")
    return None


def _node_instance(node: dict, instances: list[dict]) -> dict | None:
    """The EC2 instance behind a Kubernetes node: providerID, else private IP, else private DNS name."""
    pid = node.get("provider_id", "")
    iid = pid.rsplit("/", 1)[-1] if pid.startswith("aws://") else ""
    for inst in instances:
        if iid and inst["id"] == iid:
            return inst
    addresses = set(node.get("addresses", []))
    return next((i for i in instances if i.get("private_ip") and i["private_ip"] in addresses), None) or \
        next((i for i in instances if i.get("private_dns") and i["private_dns"] == node.get("name")), None)


def _imds_remedy(instance: dict) -> dict:
    """IMDSv2 with hop limit 1. Only the settings that differ go in the action: Custodian's set-metadata-access
    skips an instance that already has any one of the requested values (found on the moto lab). The filters pin
    both weaknesses, so if a change ever left IMDSv1 enabled the verification run still matches (unverified)."""
    action: dict = {"type": "set-metadata-access"}
    if instance.get("imds_v1"):
        action["tokens"] = "required"
    if int(instance.get("hop_limit") or 1) >= 2:
        action["hop-limit"] = 1
    return {"resource": "aws.ec2", "filters": [{"InstanceId": instance["id"]}, {"or": [
        {"MetadataOptions.HttpTokens": "optional"},
        {"type": "value", "key": "MetadataOptions.HttpPutResponseHopLimit", "op": "gt", "value": 1}]}],
        "actions": [action]}


def _bridge_k8s_aws(aws: dict, k8s: dict, g: AttackGraph) -> None:
    account = aws.get("account", "")
    roles = {r["name"]: r for r in aws.get("roles", [])}
    issuer = k8s.get("oidc_issuer", "")

    def role_node(arn: str) -> str | None:
        parts = arn.split(":")
        name = arn.rsplit("/", 1)[-1]
        if len(parts) < 6 or (account and parts[4] != account) or f"role:{name}" not in g.nodes:
            return None
        return name

    # 1. IRSA: annotated service account + a trust policy that accepts its token
    for sa in k8s.get("service_accounts", []):
        name = role_node(sa.get("role_arn") or "")
        if not name or f"sa:{sa['namespace']}/{sa['name']}" not in g.nodes:
            continue
        why = irsa_trust(roles[name], issuer, sa["namespace"], sa["name"])
        if why:
            g.add_edge(f"sa:{sa['namespace']}/{sa['name']}", f"role:{name}",
                       f"IRSA: the service account token is exchanged for role {name} ({why})", 0,
                       f"Reduce the permissions of role {name} (IRSA of {sa['namespace']}/{sa['name']}) "
                       "and pin its trust to that service account")
    # 2. EKS Pod Identity associations of this cluster (matched on the API endpoint or the OIDC issuer)
    for cluster in aws.get("eks_clusters", []):
        same = urlparse(cluster.get("endpoint", "")).netloc == k8s.get("cluster") or \
            (issuer and cluster.get("oidc_issuer") == issuer)
        for a in cluster.get("pod_identity", []) if same else []:
            name = role_node(a.get("role_arn", ""))
            said = f"sa:{a['namespace']}/{a['service_account']}"
            if name and said in g.nodes:
                g.add_edge(said, f"role:{name}", f"EKS Pod Identity association: pods of this service account get role "
                           f"{name}", 0, f"Reduce the permissions of role {name} (Pod Identity of "
                           f"{a['namespace']}/{a['service_account']})")
    # 3. nodes are EC2 instances: root on the node, or a pod that reaches the metadata service, gets the node role
    instances = aws.get("instances", [])
    for node in k8s.get("nodes", []):
        inst = _node_instance(node, instances)
        if not inst or not inst.get("role") or f"role:{inst['role']}" not in g.nodes:
            continue
        role = f"role:{inst['role']}"
        g.add_edge("node:cluster", role, f"root on node {node['name']} (EC2 {inst['id']}) reads the node role from "
                   "the metadata service", 0, f"Reduce the permissions of node role {inst['role']} (give pods their "
                   "own role with IRSA / Pod Identity)")
        hop = int(inst.get("hop_limit") or 1)
        for pod in k8s.get("pods", []):
            if pod.get("node") != node["name"]:
                continue
            pid = f"pod:{pod['namespace']}/{pod['name']}"
            if pod.get("host_network"):
                g.add_edge(pid, role, "the pod uses the host network: it reaches the metadata service of node "
                           f"{node['name']} and reads role {inst['role']}", 1,
                           f"Remove hostNetwork from {pod['namespace']}/{pod['name']}")
            elif (inst.get("imds_v1") or hop >= 2) and netpol.egress_to(k8s, pod)[0]:
                why = "IMDSv1" if inst.get("imds_v1") else f"IMDSv2 with hop limit {hop}"
                g.add_edge(pid, role, f"the pod reads node role {inst['role']} from the metadata service ({why})", 1,
                           f"Require IMDSv2 with hop limit 1 on {inst['id']} (node {node['name']})",
                           _imds_remedy(inst))
