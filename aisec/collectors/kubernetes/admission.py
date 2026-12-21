"""Does the cluster's admission control stop an attacker who can create pods from escaping to the node?

- Pod Security Admission: the namespace label ``pod-security.kubernetes.io/enforce: baseline`` (or
  ``restricted``) rejects privileged, hostPath and host-namespace pods. Built into the API server since 1.25.
- Kyverno: the cluster's policies are evaluated offline with ``kyverno apply`` against the three escape shapes
  (privileged, hostPath, hostPID), namespace labels passed so ``namespaceSelector`` rules apply. A namespace counts
  as protected only if every shape is rejected by a rule in Enforce mode and Kyverno's resource validating webhook
  is installed (without it, policies are never called).
- Gatekeeper: deny constraints of the library's pod-security set (K8sPSPPrivilegedContainer, K8sPSPHostFilesystem,
  K8sPSPHostNamespace) matching the namespace (namespaces, excludedNamespaces, namespaceSelector), with the
  Gatekeeper webhook installed. Custom constraint templates are not interpreted.

Pods that already run are not affected: admission only checks new pods, so their escape edges stay.
"""
from __future__ import annotations

import copy
import tempfile
from pathlib import Path

import yaml

from aisec.collectors.kubernetes.policies import MUTATIONS, SAFE_POD, find_kyverno, run_kyverno

ESCAPES = ("privileged", "host-path", "host-pid")
PSA_LABEL = "pod-security.kubernetes.io/enforce"
PSA_BLOCKING = ("baseline", "restricted")


def escape_pods(namespace: str) -> list[dict]:
    """The pod shapes an attacker with `create pods` would use to reach the node."""
    pods = []
    for shape in ESCAPES:
        pod = copy.deepcopy(SAFE_POD)
        MUTATIONS[shape][0](pod)
        pod["metadata"] = {"name": f"aisec-escape-{shape}-{namespace}", "namespace": namespace}
        pods.append(pod)
    return pods


def enforced_rules(policies: list[dict]) -> set[str]:
    """Names of validate rules in Enforce mode (rule-level failureAction overrides the policy default)."""
    out = set()
    for pol in policies:
        spec = pol.get("spec") or {}
        default = str(spec.get("validationFailureAction") or "Audit").lower()
        for rule in spec.get("rules") or []:
            if "validate" not in rule:
                continue
            action = str((rule.get("validate") or {}).get("failureAction") or default).lower()
            if action == "enforce":
                out.add(rule.get("name", ""))
    return out


# Gatekeeper library constraints (pod-security-policy set) that stop each escape shape
GATEKEEPER_KINDS = {"privileged": "K8sPSPPrivilegedContainer", "host-path": "K8sPSPHostFilesystem",
                    "host-pid": "K8sPSPHostNamespace"}


def _gatekeeper_applies(constraint: dict, namespace: str, labels: dict) -> bool:
    from fnmatch import fnmatchcase

    from aisec.paths.netpol import selector_matches

    if (constraint.get("enforcement_action") or "deny").lower() != "deny":
        return False  # dryrun / warn only report
    match = constraint.get("match") or {}
    kinds = match.get("kinds")
    if kinds and not any("Pod" in (k.get("kinds") or []) for k in kinds):
        return False
    if match.get("namespaces") and not any(fnmatchcase(namespace, n) for n in match["namespaces"]):
        return False
    if any(fnmatchcase(namespace, n) for n in match.get("excludedNamespaces") or []):
        return False
    if match.get("namespaceSelector") and not selector_matches(match["namespaceSelector"], labels):
        return False
    return True


def _gatekeeper_blocks(constraint: dict, shape: str) -> bool:
    if shape == "host-path":  # allowedHostPaths: blocked unless some path may be mounted read-write
        allowed = (constraint.get("parameters") or {}).get("allowedHostPaths") or []
        return not any(not a.get("readOnly") for a in allowed)
    return True


def gatekeeper_protected(inv: dict) -> dict[str, str]:
    """{namespace: why} for namespaces where deny constraints of the Gatekeeper library stop all three shapes."""
    if not inv.get("gatekeeper_webhook"):
        return {}
    out = {}
    for n in inv.get("namespaces", []):
        labels = {"kubernetes.io/metadata.name": n["name"], **(n.get("labels") or {})}
        stopped = []
        for shape, kind in GATEKEEPER_KINDS.items():
            names = [c["name"] for c in inv.get("gatekeeper_constraints", []) if c.get("kind") == kind
                     and _gatekeeper_applies(c, n["name"], labels) and _gatekeeper_blocks(c, shape)]
            if not names:
                break
            stopped += names
        else:
            out[n["name"]] = "Gatekeeper: " + ", ".join(sorted(set(stopped)))
    return out


def evaluate(inv: dict, kyverno: str | None = None) -> tuple[dict[str, str], list[str]]:
    """Return ({namespace: why new escape pods are rejected}, notes). Namespaces not listed are not protected."""
    blocked: dict[str, str] = {}
    notes: list[str] = []
    namespaces = [n["name"] for n in inv.get("namespaces", [])]
    for n in inv.get("namespaces", []):
        level = (n.get("labels") or {}).get(PSA_LABEL, "")
        if level in PSA_BLOCKING:
            blocked[n["name"]] = f"Pod Security '{level}' enforced"
    for ns, why in gatekeeper_protected(inv).items():
        blocked.setdefault(ns, why)
    if inv.get("gatekeeper_constraints") and not inv.get("gatekeeper_webhook"):
        notes.append("Gatekeeper constraints found but no Gatekeeper validating webhook: they are not called")
    policies = inv.get("kyverno_policies") or []
    if not policies:
        return blocked, notes
    if not inv.get("kyverno_webhook"):
        notes.append("Kyverno policies found but no Kyverno resource webhook: they are not called at admission")
        return blocked, notes
    rules = enforced_rules(policies)
    if not rules:
        notes.append("Kyverno policies are in Audit mode: they report escape pods but do not block them")
        return blocked, notes
    kyverno = kyverno or find_kyverno()
    if not kyverno:
        notes.append("Kyverno policies in Enforce mode not evaluated (kyverno CLI not installed): "
                     "create pods -> node kept as an upper bound")
        return blocked, notes
    todo = [ns for ns in namespaces if ns not in blocked]
    if not todo:
        return blocked, notes
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policies.yaml"
        path.write_text(yaml.safe_dump_all(policies, sort_keys=False))
        labels = {n["name"]: {"kubernetes.io/metadata.name": n["name"], **(n.get("labels") or {})}
                  for n in inv.get("namespaces", [])}
        failed = run_kyverno(path, [p for ns in todo for p in escape_pods(ns)], kyverno, namespace_labels=labels)
    for ns in todo:
        stopped = [failed.get(f"aisec-escape-{shape}-{ns}", set()) & rules for shape in ESCAPES]
        if all(stopped):
            blocked[ns] = "Kyverno: " + ", ".join(sorted(set().union(*stopped)))
    return blocked, notes
