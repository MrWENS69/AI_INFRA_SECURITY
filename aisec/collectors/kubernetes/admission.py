"""Does the cluster's admission control stop an attacker who can create pods from escaping to the node?

- Pod Security Admission: the namespace label ``pod-security.kubernetes.io/enforce: baseline`` (or
  ``restricted``) rejects privileged, hostPath and host-namespace pods. Built into the API server since 1.25.
- Kyverno: the cluster's policies are evaluated offline with ``kyverno apply`` against the three escape shapes
  (privileged, hostPath, hostPID), namespace labels passed so ``namespaceSelector`` rules apply. A namespace counts
  as protected only if every shape is rejected by a rule in Enforce mode and Kyverno's resource validating webhook
  is installed (without it, policies are never called). Both policy types are read: ``kyverno.io`` ClusterPolicy
  and Policy, and the ``policies.kyverno.io`` ValidatingPolicy that Kyverno 1.20 and later run instead (its
  ``validationActions`` has ``Deny`` when it rejects). A Kyverno CLI evaluates one of the two types: what the
  installed one cannot run is said, not counted as protection.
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

from aisec.collectors.kubernetes.policies import MUTATIONS, SAFE_POD, VALIDATING_KINDS, find_kyverno, run_kyverno

ESCAPES = ("privileged", "host-path", "host-pid")
LEGACY_REMOVED = (1, 20)     # the Kyverno release that no longer runs kyverno.io ClusterPolicy and Policy


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split(".")[:2] if x.isdigit())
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
    """Names of the controls that reject: the validate rules of a ClusterPolicy or Policy in Enforce mode (a
    rule-level failureAction overrides the policy default), and the ValidatingPolicy objects whose
    validationActions has Deny (the policy is the control)."""
    out = set()
    for pol in policies:
        spec = pol.get("spec") or {}
        if pol.get("kind") in VALIDATING_KINDS:
            if "Deny" in (spec.get("validationActions") or []):
                out.add((pol.get("metadata") or {}).get("name", ""))
            continue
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


def _name(policy: dict) -> str:
    meta = policy.get("metadata") or {}
    return f"{meta['namespace']}/{meta.get('name', '')}" if meta.get("namespace") else meta.get("name", "")


def issues(inv: dict) -> list[dict]:
    """What the admission objects of the cluster do not do, from the inventory alone (no CLI): each entry is a
    statement about objects that were read. ``aisec.ingest.k8s_admission`` turns them into findings.

    - ``kyverno-legacy-not-run``: kyverno.io policies on a cluster that runs Kyverno 1.20 or later. Its webhook is
      no longer built from them (it rejects their creation and update), so the ones left by an upgrade run nowhere;
    - ``kyverno-webhook-missing`` / ``gatekeeper-webhook-missing``: policies or constraints, and no validating
      webhook of that engine: nothing calls them. Kyverno serves both policy types from the same configuration
      object (``kyverno-resource-validating-webhook-cfg``);
    - ``kyverno-audit-only``: Kyverno policies that are called and none of which rejects."""
    out: list[dict] = []
    policies = inv.get("kyverno_policies") or []
    legacy = [p for p in policies if p.get("kind") not in VALIDATING_KINDS]
    version = str(inv.get("kyverno_version") or "")
    if legacy and version and _version(version) >= LEGACY_REMOVED:
        out.append({"code": "kyverno-legacy-not-run", "version": version, "policies": sorted(_name(p) for p in legacy),
                    "enforced": sorted(_name(p) for p in legacy if enforced_rules([p]))})
        policies = [p for p in policies if p.get("kind") in VALIDATING_KINDS]
    if policies and not inv.get("kyverno_webhook"):
        out.append({"code": "kyverno-webhook-missing", "policies": sorted(_name(p) for p in policies),
                    "enforced": sorted(_name(p) for p in policies if enforced_rules([p]))})
    elif policies and not enforced_rules(policies):
        out.append({"code": "kyverno-audit-only", "policies": sorted(_name(p) for p in policies)})
    constraints = inv.get("gatekeeper_constraints") or []
    if constraints and not inv.get("gatekeeper_webhook"):
        out.append({"code": "gatekeeper-webhook-missing",
                    "constraints": sorted(f"{c.get('kind', '')}/{c.get('name', '')}" for c in constraints),
                    "enforced": sorted(f"{c.get('kind', '')}/{c.get('name', '')}" for c in constraints
                                       if c.get("enforcement_action") == "deny")})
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
    # Kyverno 1.20 removed the execution of kyverno.io policies: on such a cluster they stop nothing, whatever
    # their mode, and whatever an older CLI says of them
    legacy = [p for p in policies if p.get("kind") not in VALIDATING_KINDS]
    version = str(inv.get("kyverno_version") or "")
    if legacy and version and _version(version) >= LEGACY_REMOVED:
        notes.append(f"{len(legacy)} kyverno.io polic{'y is' if len(legacy) == 1 else 'ies are'} installed "
                     f"(ClusterPolicy, Policy), and Kyverno {version} runs in the cluster: from 1.20 Kyverno no "
                     "longer runs that policy type. They stop nothing: migrate them to ValidatingPolicy")
        policies = [p for p in policies if p.get("kind") in VALIDATING_KINDS]
        if not policies:
            return blocked, notes
    elif enforced_rules(legacy) and not version:
        notes.append("kyverno.io policies in Enforce mode are counted as enforced, and the version of the Kyverno "
                     "that runs in the cluster was not read (no kyverno image with a version among the pods): from "
                     "1.20 Kyverno no longer runs that policy type")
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
    labels = {n["name"]: {"kubernetes.io/metadata.name": n["name"], **(n.get("labels") or {})}
              for n in inv.get("namespaces", [])}
    pods = [p for ns in todo for p in escape_pods(ns)]
    failed: dict[str, set[str]] = {}
    # the two policy types are evaluated apart: a Kyverno CLI runs one of them (1.20 and later no longer load
    # kyverno.io policies, earlier ones do not know policies.kyverno.io). What the installed CLI cannot evaluate
    # is said, and the edge to the node stays for what those policies would have stopped
    for name, group in (("ValidatingPolicy", [p for p in policies if p.get("kind") in VALIDATING_KINDS]),
                        ("ClusterPolicy and Policy", [p for p in policies if p.get("kind") not in VALIDATING_KINDS])):
        if not enforced_rules(group):
            continue
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policies.yaml"
            path.write_text(yaml.safe_dump_all(group, sort_keys=False))
            try:
                got = run_kyverno(path, pods, kyverno, namespace_labels=labels)
            except RuntimeError:
                got = {}
        if not got:
            notes.append(f"Kyverno {name} objects in Enforce mode not evaluated: the installed kyverno CLI does not "
                         "run that policy type (Kyverno 1.20 and later no longer run kyverno.io policies, earlier "
                         "ones do not know policies.kyverno.io). create pods -> node kept as an upper bound")
            continue
        for resource, controls in got.items():
            failed.setdefault(resource, set()).update(controls)
    for ns in todo:
        stopped = [failed.get(f"aisec-escape-{shape}-{ns}", set()) & rules for shape in ESCAPES]
        if all(stopped):
            blocked[ns] = "Kyverno: " + ", ".join(sorted(set().union(*stopped)))
    return blocked, notes
