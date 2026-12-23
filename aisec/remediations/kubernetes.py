"""Executor for Kubernetes plans: break an attack-path step with one API call, after human approval, and verify.

Same rules as the Custodian executor:
- a server-side dry-run (``dryRun=All``) always runs first and is the only thing done without ``execute=True``;
- execution requires the proposal to be ``approved`` (``aisec approvals approve``);
- the plan names the cluster it was computed for: any other cluster (another kubeconfig context) is refused;
- verification rebuilds the attack graph from a fresh read-only inventory: the step (from -> to) must be gone;
- every step is written to the knowledge base audit trail.

Operations (nothing else is ever sent):
- ``service-cluster-ip``: a LoadBalancer / NodePort service becomes ClusterIP (no longer reachable from outside);
- ``remove-binding-subject``: the service account is removed from a (Cluster)RoleBinding, which is deleted if it
  had no other subject. The current object is read first and the change is conditional on its resourceVersion.
- ``quarantine-pod`` (after a runtime alert): the pod's labels are replaced by one quarantine label (the originals
  are kept in an annotation) and a deny-all NetworkPolicy selects that label. NetworkPolicies add up: a deny-all
  policy does not cut traffic that another policy allows, so the labels go too; the pod also leaves its Service
  and its ReplicaSet (which starts a clean replacement) and keeps running for the investigation. Verification
  fails if a policy of the namespace (an empty selector, say) still lets traffic reach it.
- ``release-pod``: the rollback of a quarantine (labels restored, policy deleted).
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import urlparse

from aisec.core.kb import APPLIED, KnowledgeBase
from aisec.paths import K8S_OPERATIONS, build_graph
from aisec.paths.netpol import selector_matches
from aisec.remediations.custodian import ExecutionRefused

_RBAC = "/apis/rbac.authorization.k8s.io/v1"
_NETPOL = "/apis/networking.k8s.io/v1"
QUARANTINE_LABEL = "aisec.io/quarantine"
ORIGINAL_LABELS = "aisec.io/original-labels"


def quarantine_value(pod: str) -> str:
    """Label value (63 characters at most) and NetworkPolicy suffix for a pod name."""
    return pod if len(pod) <= 63 else "p-" + hashlib.sha256(pod.encode()).hexdigest()[:40]


def quarantine_policy(namespace: str, pod: str) -> dict:
    value = quarantine_value(pod)
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": f"aisec-quarantine-{value}", "namespace": namespace,
                         "labels": {"app.kubernetes.io/managed-by": "aisec"},
                         "annotations": {"aisec.io/reason": f"quarantine of pod {pod} after a runtime alert"}},
            "spec": {"podSelector": {"matchLabels": {QUARANTINE_LABEL: value}}, "policyTypes": ["Ingress", "Egress"]}}


def _same_subject(a: dict, b: dict) -> bool:
    return (a.get("kind"), a.get("name"), a.get("namespace", "")) == (b.get("kind"), b.get("name"), b.get("namespace", ""))


class KubernetesExecutor:
    name = "executor"

    def __init__(self, kb: KnowledgeBase, recon, timeout: int = 30):
        self.kb = kb
        self.recon = recon  # aisec.collectors.kubernetes.recon.K8sRecon: authenticated session, server, TLS settings
        self.timeout = timeout

    def _call(self, method: str, path: str, dry_run: bool, **kw):
        params = {"dryRun": "All"} if dry_run else {}
        resp = self.recon.session.request(method, self.recon.server + path, params=params, timeout=self.timeout,
                                          verify=self.recon.verify, **kw)
        resp.raise_for_status()
        return resp

    def _get(self, path: str) -> dict | None:
        resp = self.recon.session.get(self.recon.server + path, timeout=self.timeout, verify=self.recon.verify)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()

    def _quarantine(self, op: dict, dry_run: bool) -> str:
        ns, name = op["namespace"], op["name"]
        pod_path = f"/api/v1/namespaces/{ns}/pods/{name}"
        pod = self._get(pod_path)
        if pod is None:
            return "pod gone"
        meta = pod.get("metadata") or {}
        labels, value = meta.get("labels") or {}, quarantine_value(name)
        policy = quarantine_policy(ns, name)
        done = []
        if self._get(f"{_NETPOL}/namespaces/{ns}/networkpolicies/{policy['metadata']['name']}") is None:
            self._call("POST", f"{_NETPOL}/namespaces/{ns}/networkpolicies", dry_run, data=json.dumps(policy),
                       headers={"Content-Type": "application/json"})
            done.append("deny-all NetworkPolicy created")
        if labels != {QUARANTINE_LABEL: value}:
            version = meta.get("resourceVersion", "")
            # labels replaced in one conditional patch: originals kept in an annotation for the rollback
            self._call("PATCH", pod_path, dry_run, data=json.dumps({"metadata": {
                "resourceVersion": version, "labels": {**{k: None for k in labels}, QUARANTINE_LABEL: value},
                "annotations": {ORIGINAL_LABELS: json.dumps(labels, sort_keys=True)}}}),
                headers={"Content-Type": "application/merge-patch+json"})
            done.append(f"pod labels replaced by {QUARANTINE_LABEL}={value} (out of its Service and ReplicaSet)")
        return "; ".join(done) or "already quarantined"

    def _release(self, op: dict, dry_run: bool) -> str:
        ns, name = op["namespace"], op["name"]
        pod_path = f"/api/v1/namespaces/{ns}/pods/{name}"
        policy_name = quarantine_policy(ns, name)["metadata"]["name"]
        done = []
        pod = self._get(pod_path)
        if pod is not None:
            meta = pod.get("metadata") or {}
            original = json.loads((meta.get("annotations") or {}).get(ORIGINAL_LABELS) or "null")
            if original is not None:
                current = meta.get("labels") or {}
                self._call("PATCH", pod_path, dry_run, data=json.dumps({"metadata": {
                    "resourceVersion": meta.get("resourceVersion", ""),
                    "labels": {**{k: None for k in current}, **original}, "annotations": {ORIGINAL_LABELS: None}}}),
                    headers={"Content-Type": "application/merge-patch+json"})
                done.append("pod labels restored")
        if self._get(f"{_NETPOL}/namespaces/{ns}/networkpolicies/{policy_name}") is not None:
            options = {"kind": "DeleteOptions", "apiVersion": "v1", **({"dryRun": ["All"]} if dry_run else {})}
            self._call("DELETE", f"{_NETPOL}/namespaces/{ns}/networkpolicies/{policy_name}", dry_run,
                       data=json.dumps(options), headers={"Content-Type": "application/json"})
            done.append("quarantine NetworkPolicy deleted")
        return "; ".join(done) or "not quarantined"

    def quarantine_leaks(self, namespace: str, pod: str) -> list[str]:
        """Why the pod is not isolated: missing policy or label, or other policies that still let traffic in/out."""
        value = quarantine_value(pod)
        found = self._get(f"/api/v1/namespaces/{namespace}/pods/{pod}")
        if found is None:
            return []
        labels = (found.get("metadata") or {}).get("labels") or {}
        ours = quarantine_policy(namespace, pod)["metadata"]["name"]
        leaks = [] if labels.get(QUARANTINE_LABEL) == value else ["quarantine label missing"]
        policies = (self._get(f"{_NETPOL}/namespaces/{namespace}/networkpolicies") or {}).get("items") or []
        if not any((p.get("metadata") or {}).get("name") == ours for p in policies):
            leaks.append("quarantine NetworkPolicy missing")
        for p in policies:
            spec, pname = p.get("spec") or {}, (p.get("metadata") or {}).get("name", "")
            if pname == ours or not selector_matches(spec.get("podSelector"), labels):
                continue
            types = spec.get("policyTypes") or (["Ingress", "Egress"] if spec.get("egress") else ["Ingress"])
            allows = [t for t in ("Ingress", "Egress") if t in types and spec.get(t.lower())]
            if allows:
                leaks.append(f"NetworkPolicy {pname} still allows {'/'.join(allows).lower()} to the pod")
        return leaks

    def _run(self, op: dict, dry_run: bool) -> str:
        if op["op"] not in K8S_OPERATIONS:
            raise ExecutionRefused(f"unknown operation {op['op']!r}")
        if op["op"] == "quarantine-pod":
            return self._quarantine(op, dry_run)
        if op["op"] == "release-pod":
            return self._release(op, dry_run)
        if op["op"] == "service-cluster-ip":
            path = f"/api/v1/namespaces/{op['namespace']}/services/{op['name']}"
            current = self._call("GET", path, False).json()
            if (current.get("spec") or {}).get("type") not in ("LoadBalancer", "NodePort"):
                return "already ClusterIP"
            self._call("PATCH", path, dry_run, data=json.dumps({"spec": {"type": "ClusterIP"}}),
                       headers={"Content-Type": "application/merge-patch+json"})
            return "type -> ClusterIP"
        path = (f"{_RBAC}/clusterrolebindings/{op['name']}" if op["binding_kind"] == "ClusterRoleBinding"
                else f"{_RBAC}/namespaces/{op['namespace']}/rolebindings/{op['name']}")
        resp = self.recon.session.get(self.recon.server + path, timeout=self.timeout, verify=self.recon.verify)
        if resp.status_code == 404:
            return "binding already gone"
        resp.raise_for_status()
        current = resp.json()
        version = (current.get("metadata") or {}).get("resourceVersion", "")
        subjects = current.get("subjects") or []
        kept = [s for s in subjects if not _same_subject(s, op["subject"])]
        if len(kept) == len(subjects):
            return "subject already absent"
        if not kept:
            # with a body, the API server reads the delete options from it and ignores ?dryRun: it goes in the body
            options = {"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": {"resourceVersion": version},
                       **({"dryRun": ["All"]} if dry_run else {})}
            self._call("DELETE", path, dry_run, data=json.dumps(options), headers={"Content-Type": "application/json"})
            return "binding deleted (no other subject)"
        self._call("PATCH", path, dry_run, data=json.dumps([
            {"op": "test", "path": "/metadata/resourceVersion", "value": version},
            {"op": "replace", "path": "/subjects", "value": kept}]),
            headers={"Content-Type": "application/json-patch+json"})
        return f"subject removed ({len(kept)} left)"

    def apply(self, proposal_id: int, execute: bool = False, who: str = "human") -> dict:
        p = self.kb.get_proposal(proposal_id)
        if p is None:
            raise KeyError(f"no proposal {proposal_id}")
        if p.get("policy_kind") != "kubernetes" or not p.get("policy"):
            raise ExecutionRefused(f"proposal {proposal_id} has no Kubernetes plan")
        plan = json.loads(p["policy"])
        target = urlparse(self.recon.server).netloc
        if plan.get("cluster") != target:
            raise ExecutionRefused(f"the plan was computed for cluster {plan.get('cluster')!r}, this kubeconfig "
                                   f"points to {target!r}")
        if execute and p["status"] != "approved":
            raise ExecutionRefused(f"proposal {proposal_id} is '{p['status']}': approve it first "
                                   f"(aisec approvals approve {proposal_id} --by <name>)")
        result = {"proposal_id": proposal_id, "executed": False,
                  "dryrun": [self._run(op, dry_run=True) for op in plan["operations"]]}
        self.kb.log(None, self.name, "kubernetes-dryrun", {"proposal_id": proposal_id, "result": result["dryrun"]})
        if not execute:
            return result
        result["applied"] = [self._run(op, dry_run=False) for op in plan["operations"]]
        result["executed"] = True
        self.kb.log(None, self.name, "kubernetes-executed", {"proposal_id": proposal_id, "by": who,
                                                             "result": result["applied"]})
        if "quarantine" in plan["verify"]:
            q = plan["verify"]["quarantine"]
            result["leaks"] = self.quarantine_leaks(q["namespace"], q["name"])
            status = "applied-unverified" if result["leaks"] else "applied-verified"
            detail = {"proposal_id": proposal_id, "quarantine": q, "leaks": result["leaks"]}
        else:
            step = (plan["verify"]["from"], plan["verify"]["to"])
            remaining = step in {(e.src, e.dst) for e in build_graph(self.recon.collect()).edges}
            result["step_still_present"] = remaining
            status = "applied-unverified" if remaining else "applied-verified"
            detail = {"proposal_id": proposal_id, "step": list(step)}
        self.kb.set_proposal_status(proposal_id, status)
        self.kb.log(None, self.name, status, detail)
        result["status"] = status
        return result

    def rollback(self, proposal_id: int, execute: bool = False, who: str = "human") -> dict:
        """Undo an applied plan that declares a rollback (a quarantine): dry-run first, same cluster check."""
        p = self.kb.get_proposal(proposal_id)
        if p is None:
            raise KeyError(f"no proposal {proposal_id}")
        plan = json.loads(p.get("policy") or "{}")
        if p.get("policy_kind") != "kubernetes" or not plan.get("rollback"):
            raise ExecutionRefused(f"proposal {proposal_id} has no rollback")
        target = urlparse(self.recon.server).netloc
        if plan.get("cluster") != target:
            raise ExecutionRefused(f"the plan was computed for cluster {plan.get('cluster')!r}, this kubeconfig "
                                   f"points to {target!r}")
        if p.get("status") not in APPLIED:      # nothing to undo: the state and the audit trail stay as they are
            raise ExecutionRefused(f"proposal {proposal_id} is {p.get('status')}: only a fix that was applied is "
                                   "rolled back")
        result = {"proposal_id": proposal_id, "executed": False,
                  "dryrun": [self._run(op, dry_run=True) for op in plan["rollback"]]}
        # written like the dry run of the fix: what it found is read again from the audit trail (the page does)
        self.kb.log(None, self.name, "kubernetes-rollback-dryrun", {"proposal_id": proposal_id,
                                                                    "result": result["dryrun"]})
        if execute:
            result["applied"] = [self._run(op, dry_run=False) for op in plan["rollback"]]
            result["executed"] = True
            self.kb.set_proposal_status(proposal_id, "rolled-back")
            self.kb.log(None, self.name, "kubernetes-rolled-back", {"proposal_id": proposal_id, "by": who,
                                                                    "result": result["applied"]})
        return result
