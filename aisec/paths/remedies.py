"""Fixes for the steps of a path: resource-pinned Cloud Custodian policies and Kubernetes plans (each needs an
approval), quarantine of a compromised pod.
"""
from __future__ import annotations

import json
import re

from aisec.core.models import Finding


def _imdsv2_remedy(instance_id: str) -> dict:
    return {"resource": "aws.ec2", "filters": [{"InstanceId": instance_id}, {"MetadataOptions.HttpTokens": "optional"}],
            "actions": [{"type": "set-metadata-access", "tokens": "required"}]}


def custodian_policy(finding: Finding) -> tuple[str, str] | None:
    """(fix, Custodian policy YAML) for the first automatable step of an attack-path finding, or None.

    The filters pin the exact resource and its vulnerable state, so the same policy run again after the fix
    matches nothing: that is how the Executor verifies it."""
    import yaml

    from aisec.core.sanitize import is_safe_identifier

    for e in finding.raw.get("edges", []):
        remedy = e.get("remedy")
        if not remedy or remedy.get("kind") == "kubernetes":
            continue
        ids = [v for f in remedy["filters"] for k, v in f.items() if k != "type" and isinstance(v, str)]
        if not all(is_safe_identifier(v) for v in ids):
            return None  # never template unexpected characters into an executable policy
        name = re.sub(r"[^a-z0-9-]", "-", f"break-path-{remedy['resource'].split('.')[-1]}-{ids[0] if ids else 'x'}".lower())
        policy = {"name": name[:120], "resource": remedy["resource"], "filters": remedy["filters"],
                  "actions": remedy["actions"]}
        return e.get("fix", ""), yaml.safe_dump({"policies": [policy]}, sort_keys=False).strip()
    return None


_K8S_NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?$")  # RBAC names may contain ':'


K8S_OPERATIONS = ("service-cluster-ip", "remove-binding-subject", "quarantine-pod", "release-pod")


def kubernetes_plan(finding: Finding) -> tuple[str, str] | None:
    """(fix, JSON plan) for the first Kubernetes step of an attack-path finding that can be fixed by an API call,
    or None. The plan names the cluster it was computed for; KubernetesExecutor refuses any other cluster, runs it
    as a server-side dry-run first, and verifies by rebuilding the graph: the step (from -> to) must be gone."""
    for e in finding.raw.get("edges", []):
        remedy = e.get("remedy") or {}
        if remedy.get("kind") != "kubernetes":
            continue
        for op in remedy["operations"]:
            subject = op.get("subject") or {}
            names = [op.get("name", ""), subject.get("name", "")] if op["op"] == "remove-binding-subject" \
                else [op.get("name", "")]
            spaces = [n for n in (op.get("namespace"), subject.get("namespace")) if n]
            if op["op"] not in K8S_OPERATIONS or not all(_K8S_NAME.match(n) for n in names) or \
                    not all(_K8S_NAMESPACE.match(n) for n in spaces):
                return None  # never send unexpected identifiers to the API
        plan = {"cluster": finding.raw.get("cluster", ""), "fix": e.get("fix", ""),
                "operations": remedy["operations"], "verify": {"from": e["from"], "to": e["to"]}}
        return e.get("fix", ""), json.dumps(plan, indent=1)
    return None


def quarantine_plan(finding: Finding) -> tuple[str, str] | None:
    """(fix, JSON plan) isolating the pod of a runtime alert, or None. Needs the cluster the pod was seen in
    (``raw["k8s"]``, set by aisec.ingest.falco.link_kubernetes) and a CNI that enforces NetworkPolicies."""
    k = finding.raw.get("k8s") or {}
    ns, pod = str(k.get("namespace", "")), str(k.get("pod", ""))
    if not (k.get("cluster") and k.get("enforcer") and _K8S_NAMESPACE.match(ns) and _K8S_NAME.match(pod)):
        return None
    fix = f"quarantine pod {ns}/{pod}: deny-all NetworkPolicy, pod taken out of its Service and ReplicaSet"
    plan = {"cluster": k["cluster"], "fix": fix, "operations": [{"op": "quarantine-pod", "namespace": ns, "name": pod}],
            "verify": {"quarantine": {"namespace": ns, "name": pod}},
            "rollback": [{"op": "release-pod", "namespace": ns, "name": pod}]}
    return fix, json.dumps(plan, indent=1)


def remediation_plan(finding: Finding) -> tuple[str, str, str] | None:
    """(kind, fix, policy) for the first automatable step of the path: a Custodian policy or a Kubernetes plan."""
    for e in finding.raw.get("edges", []):
        kind = (e.get("remedy") or {}).get("kind", "custodian" if e.get("remedy") else None)
        if kind == "kubernetes":
            plan = kubernetes_plan(Finding(**{**finding.__dict__, "raw": {**finding.raw, "edges": [e]}}))
            return ("kubernetes", *plan) if plan else None
        if kind == "custodian":
            policy = custodian_policy(Finding(**{**finding.__dict__, "raw": {**finding.raw, "edges": [e]}}))
            return ("custodian", *policy) if policy else None
    return None
