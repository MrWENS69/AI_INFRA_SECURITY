"""Does the cluster's admission control stop an attacker who can create pods from escaping to the node?

- Pod Security Admission: the namespace label ``pod-security.kubernetes.io/enforce: baseline`` (or
  ``restricted``) rejects privileged, hostPath and host-namespace pods. Built into the API server since 1.25.
- Kyverno: the cluster's policies are evaluated offline with ``kyverno apply`` against the three escape shapes
  (privileged, hostPath, hostPID), namespace labels passed so ``namespaceSelector`` rules apply. A namespace counts
  as protected only if every shape is rejected by a rule in Enforce mode and Kyverno's resource validating webhook
  is installed (without it, policies are never called). Both policy types are read: ``kyverno.io`` ClusterPolicy
  and Policy, and the ``policies.kyverno.io`` ValidatingPolicy that Kyverno 1.20 and later run instead (its
  ``validationActions`` has ``Deny`` when it rejects). A Kyverno CLI before 1.17 only evaluates the first type,
  one from 1.20 only the second: what the installed one cannot run is said, not counted as protection.
- Gatekeeper: deny constraints of the library's pod-security set (K8sPSPPrivilegedContainer, K8sPSPHostFilesystem,
  K8sPSPHostNamespace) matching the namespace (namespaces, excludedNamespaces, namespaceSelector), with the
  Gatekeeper webhook installed. Custom constraint templates are not interpreted.

Pods that already run are not affected: admission only checks new pods, so their escape edges stay.
"""
from __future__ import annotations

import copy
import re
import tempfile
from pathlib import Path

import yaml

from aisec.collectors.kubernetes.policies import MUTATIONS, SAFE_POD, VALIDATING_KINDS, find_kyverno, run_kyverno
from aisec.paths import netpol
from aisec.paths.kyverno import glob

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
    from aisec.paths.netpol import selector_matches

    if (constraint.get("enforcement_action") or "deny").lower() != "deny":
        return False  # dryrun / warn only report
    match = constraint.get("match") or {}
    kinds = match.get("kinds")
    if kinds and not any("Pod" in (k.get("kinds") or []) for k in kinds):
        return False
    if match.get("namespaces") and not any(gatekeeper_wildcard(n, namespace) for n in match["namespaces"]):
        return False
    if any(gatekeeper_wildcard(n, namespace) for n in match.get("excludedNamespaces") or []):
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


# ---------------------------------------------------------------------------------- what Kyverno leaves out
# Two settings decide whether Kyverno sees a pod at all, whatever its policies say. The offline CLI knows neither.
# - the namespaceSelector of its webhook (ConfigMap key ``webhooks``; "The Kyverno and kube-system Namespaces are
#   excluded by default"): the API server does not call Kyverno for the other namespaces. Only the webhooks that
#   evaluate policies count: on a cluster where Kyverno 1.20 runs, the same configuration object also holds
#   protect-generation-labels.kyverno.svc, with an empty namespaceSelector, which evaluates none;
# - its resource filters (ConfigMap key ``resourceFilters``, entries ``[<Kind>,<Namespace>,<Name>]``): "where the
#   policy is not evaluated by the admission webhook". Both policy types go through them.
# The matching below follows Kyverno 1.20.0 (pkg/config: parseKinds, ToFilter; pkg/utils/kube: ParseKindSelector;
# ext/wildcard: Match).
_FILTER = re.compile(r"\[([^\[\]]*)\]")
_VERSION = re.compile(r"^(v\d+((alpha|beta)\d+)?|\*)$")
# the namespaces of Kyverno's default resource filters, besides its own (its install manifest)
DEFAULT_FILTERED = ("kube-system", "kube-public", "kube-node-lease")


def _kind_selector(text: str) -> tuple[str, str, str, str]:
    """(group, version, kind, subresource) of the kind field of a resource filter."""
    parts = text.split("/")
    parts = parts[:-1] + parts[-1].split(".")
    if len(parts) == 1:
        return "*", "*", parts[0], ""
    if len(parts) == 2:
        if parts == ["*", "*"]:
            return "*", "*", "*", "*"                # all resources and their subresources
        if parts[0] == "*" and parts[1].lower() == parts[1]:
            return "*", "*", parts[0], parts[1]      # */subresource
        if _VERSION.match(parts[0]):
            return "*", parts[0], parts[1], ""
        return "*", "*", parts[0], parts[1]          # Kind/subresource
    if len(parts) == 3:
        if _VERSION.match(parts[0]):
            return "*", parts[0], parts[1], parts[2]
        return parts[0], parts[1], parts[2], ""
    if len(parts) == 4:
        return parts[0], parts[1], parts[2], parts[3]
    return "", "", "", ""


def resource_filters(text: str) -> list[tuple[str, str, str]]:
    """The entries of Kyverno's ``resourceFilters``, as (kind, namespace, name)."""
    out = []
    for body in _FILTER.findall(text or ""):
        fields = body.split(",")
        if fields[0] and len(fields) <= 3:
            out.append((fields[0], fields[1] if len(fields) > 1 else "", fields[2] if len(fields) > 2 else ""))
    return out


def filtered_pods(filters: list[tuple[str, str, str]], namespace: str) -> str:
    """The first resource filter that leaves out pods of the namespace, as written, or "". The name field is not
    looked at: whoever creates the pod chooses its name (or leaves it to generateName, an empty name at admission),
    so a filter by name is a way around for them."""
    for kind, ns, name in filters:
        group, version, k, sub = _kind_selector(kind)
        if glob(group, "") and glob(version, "v1") and glob(k, "Pod") and glob(sub, "") and glob(ns, namespace):
            return f"[{kind},{ns},{name}]"
    return ""


def _not_called(namespaces: list[dict], webhooks: list[dict]) -> dict[str, str]:
    """{namespace: why} for the namespaces whose pods the API server does not send to an admission engine, from
    the webhooks through which it asks that engine to evaluate policies."""
    out = {}
    for n in namespaces:
        labels = {"kubernetes.io/metadata.name": n["name"], **(n.get("labels") or {})}
        called = [w for w in webhooks if w.get("pods") and netpol.selector_matches(w.get("namespace_selector"), labels)]
        if not called:
            out[n["name"]] = "its webhook is not called for the pods of that namespace"
        elif all(w.get("object_selector") for w in called):
            # an objectSelector: only the pods with (or without) some labels are sent to the engine
            out[n["name"]] = ("its webhook is called for the pods an objectSelector selects, and whoever creates "
                              "the pod chooses its labels")
    return out


# ------------------------------------------------------------------------------- what Gatekeeper leaves out
# - the namespaceSelector of its webhook validation.gatekeeper.sh: by default the namespaces that carry the label
#   admission.gatekeeper.sh/ignore, and its own ("Gatekeeper's webhook will not be called by the API server for any
#   resource in that namespace");
# - its Config resource: spec.match[] entries with excludedNamespaces and processes ("webhook process exclusion will
#   exclude resources from specified namespace(s) from the admission webhook"; "* includes all current processes").
# Namespace patterns follow Gatekeeper 3.24.0 (pkg/wildcard): a glob at the front, at the end, or both.
WEBHOOK_PROCESSES = {"webhook", "*"}


def gatekeeper_wildcard(pattern: str, candidate: str) -> bool:
    if pattern.startswith("*") and pattern.endswith("*"):
        return pattern[1:-1] in candidate       # "*" alone: everything
    if pattern.startswith("*"):
        return candidate.endswith(pattern[1:])
    if pattern.endswith("*"):
        return candidate.startswith(pattern[:-1])
    return pattern == candidate


def gatekeeper_left_out(inv: dict) -> tuple[dict[str, str], list[str]]:
    """({namespace: why Gatekeeper does not check the pods created there}, notes). Empty for an inventory that does
    not say (written before the collector read these settings)."""
    out: dict[str, str] = {}
    notes: list[str] = []
    namespaces = inv.get("namespaces", [])
    webhooks = inv.get("gatekeeper_webhooks")
    if webhooks is not None:
        out.update(_not_called(namespaces, webhooks))
    if "gatekeeper_config" in inv:
        config = inv["gatekeeper_config"]
        if config is None:
            notes.append("Gatekeeper's Config resource was not read (no right to get it): the namespaces it excludes "
                         "from the webhook, if any, are not known")
        else:
            for entry in config.get("match") or []:
                if not WEBHOOK_PROCESSES & set(entry.get("processes") or []):
                    continue
                for n in namespaces:
                    hit = next((p for p in entry.get("excluded_namespaces") or [] if gatekeeper_wildcard(p, n["name"])), "")
                    if hit:
                        out.setdefault(n["name"], f"its Config resource excludes {hit} from the webhook")
    return out, notes


def kyverno_left_out(inv: dict) -> tuple[dict[str, str], list[str]]:
    """({namespace: why Kyverno does not check the pods created there}, notes). Empty for an inventory that does not
    say (written before the collector read these settings)."""
    out: dict[str, str] = {}
    notes: list[str] = []
    namespaces = inv.get("namespaces", [])
    webhooks = inv.get("kyverno_webhooks")
    if webhooks is not None:
        out.update(_not_called(namespaces, webhooks))
    if "kyverno_config" in inv:
        config = inv["kyverno_config"]
        if config is None:
            own = inv.get("kyverno_namespace") or "kyverno"
            for n in namespaces:
                if n["name"] in (*DEFAULT_FILTERED, own):
                    out.setdefault(n["name"], "left out by Kyverno's default resource filters")
            notes.append("Kyverno's ConfigMap was not read (no right to get it, or it has another name than "
                         f"`kyverno`): its resource filters are taken as the default ones ({', '.join(DEFAULT_FILTERED)} "
                         "and its own namespace are not checked). Filters added to them are not known")
        else:
            filters = resource_filters(config.get("resource_filters", ""))
            for n in namespaces:
                entry = filtered_pods(filters, n["name"])
                if entry:
                    out.setdefault(n["name"], f"resource filter {entry}")
            exempt = [f"{label} {config[key]}" for key, label in (("exclude_groups", "groups"), ("exclude_usernames", "users"),
                                                                  ("exclude_roles", "roles"), ("exclude_cluster_roles", "cluster roles"))
                      if config.get(key) and config[key] != "system:nodes"]
            if exempt:
                notes.append("Kyverno does not check the requests of " + "; ".join(exempt) + " (its ConfigMap): a "
                             "namespace counted as protected is not protected from them. The graph keeps the move to "
                             "the node for the service accounts among them")
    return out, notes


def fails_open(policy: dict) -> bool:
    """Is the policy set to be skipped when Kyverno does not answer? A ValidatingPolicy says it with
    ``spec.failurePolicy``; a kyverno.io policy with ``spec.webhookConfiguration.failurePolicy`` (or the deprecated
    ``spec.failurePolicy``). "Allowed values are Ignore or Fail. Defaults to Fail." (Kyverno's CRDs)"""
    spec = policy.get("spec") or {}
    if policy.get("kind") in VALIDATING_KINDS:
        return spec.get("failurePolicy") == "Ignore"
    return ((spec.get("webhookConfiguration") or {}).get("failurePolicy") or spec.get("failurePolicy")) == "Ignore"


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
    - ``kyverno-audit-only``: Kyverno policies that are called and none of which rejects;
    - ``gatekeeper-fails-open``: deny constraints behind a webhook with ``failurePolicy: Ignore`` (Gatekeeper's
      default): when Gatekeeper does not answer, what they reject is admitted;
    - ``kyverno-fails-open``: the same for Kyverno policies that reject and are set to ``failurePolicy: Ignore``."""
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
    # policies that reject and are set to fail open: when Kyverno does not answer, the API server admits what they
    # reject. Read on each policy (the cluster's webhooks do not say which policies they serve), and confirmed by a
    # webhook of Kyverno with failurePolicy Ignore that pods are sent to
    open_ = sorted(_name(p) for p in policies if fails_open(p) and enforced_rules([p]))
    ignoring = sorted(w.get("name", "") for w in inv.get("kyverno_webhooks") or []
                      if w.get("pods") and str(w.get("failure_policy")) == "Ignore")
    if open_ and (ignoring or inv.get("kyverno_webhooks") is None):
        out.append({"code": "kyverno-fails-open", "webhooks": ignoring, "enforced": open_})
    constraints = inv.get("gatekeeper_constraints") or []
    deny = sorted(f"{c.get('kind', '')}/{c.get('name', '')}" for c in constraints if c.get("enforcement_action") == "deny")
    if constraints and not inv.get("gatekeeper_webhook"):
        out.append({"code": "gatekeeper-webhook-missing",
                    "constraints": sorted(f"{c.get('kind', '')}/{c.get('name', '')}" for c in constraints),
                    "enforced": deny})
    open_ = sorted(w.get("name", "") for w in inv.get("gatekeeper_webhooks") or []
                   if w.get("pods") and str(w.get("failure_policy")) == "Ignore")
    if deny and open_:
        # "when the webhook is down, or otherwise unreachable, constraints will not be enforced" (its documentation)
        out.append({"code": "gatekeeper-fails-open", "webhooks": open_, "enforced": deny})
    return out


def native_not_evaluated(inv: dict, protected: dict[str, str]) -> list[str]:
    """Notes on the admission policies of Kubernetes itself (ValidatingAdmissionPolicy) that deny and apply to
    pods. Their rules are CEL expressions, not evaluated here: nothing is counted as protected on their account,
    and where nothing else protects a namespace, the move to the node is an upper bound."""
    notes = []
    for b in inv.get("admission_policy_bindings") or []:
        where = sorted(n["name"] for n in inv.get("namespaces", [])
                       if n["name"] not in protected and all(netpol.selector_matches(
                           s, {"kubernetes.io/metadata.name": n["name"], **(n.get("labels") or {})})
                           for s in b.get("namespace_selectors") or []))
        if where:
            notes.append(f"ValidatingAdmissionPolicy {b.get('policy', '')} (binding {b.get('name', '')}) denies and applies to "
                         f"the pods of {', '.join(where)}. Its rules are CEL expressions, not evaluated here: "
                         "create pods -> node is kept there as an upper bound")
    return notes


def evaluate(inv: dict, kyverno: str | None = None) -> tuple[dict[str, str], list[str]]:
    """Return ({namespace: why new escape pods are rejected}, notes). Namespaces not listed are not protected."""
    blocked, notes = _evaluate(inv, kyverno)
    return blocked, notes + native_not_evaluated(inv, blocked)


def _evaluate(inv: dict, kyverno: str | None = None) -> tuple[dict[str, str], list[str]]:
    blocked: dict[str, str] = {}
    notes: list[str] = []
    namespaces = [n["name"] for n in inv.get("namespaces", [])]
    for n in inv.get("namespaces", []):
        level = (n.get("labels") or {}).get(PSA_LABEL, "")
        if level in PSA_BLOCKING:
            blocked[n["name"]] = f"Pod Security '{level}' enforced"
    left_out, more = gatekeeper_left_out(inv)
    skipped: dict[str, list[str]] = {}
    for ns, why in gatekeeper_protected(inv).items():
        if ns in blocked:       # Pod Security Admission already protects it
            continue
        if ns in left_out:      # the constraints would reject the pod, and Gatekeeper is never asked
            skipped.setdefault(left_out[ns], []).append(ns)
            continue
        blocked.setdefault(ns, why)
    if inv.get("gatekeeper_constraints"):
        notes.extend(more)
    for why, names in sorted(skipped.items()):
        notes.append(f"Gatekeeper does not check the pods of {', '.join(sorted(names))} ({why}): not counted as "
                     "protected, whatever its constraints say")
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
    # the two policy types are evaluated apart: a Kyverno CLI before 1.17 only runs kyverno.io policies, one from
    # 1.20 only policies.kyverno.io ones (1.17 to 1.19 run both). What the installed CLI cannot evaluate is said,
    # and the edge to the node stays for what those policies would have stopped
    for name, group in (("ValidatingPolicy", [p for p in policies if p.get("kind") in VALIDATING_KINDS]),
                        ("ClusterPolicy and Policy", [p for p in policies if p.get("kind") not in VALIDATING_KINDS])):
        if not enforced_rules(group):
            continue
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policies.yaml"
            path.write_text(yaml.safe_dump_all(group, sort_keys=False), encoding="utf-8")
            try:
                got = run_kyverno(path, pods, kyverno, namespace_labels=labels)
            except RuntimeError:
                got = {}
        if not got:
            notes.append(f"Kyverno {name} objects in Enforce mode not evaluated: the installed kyverno CLI does not "
                         "run that policy type (a CLI from 1.20 no longer runs kyverno.io policies, one before 1.17 "
                         "does not run policies.kyverno.io). create pods -> node kept as an upper bound")
            continue
        for resource, controls in got.items():
            failed.setdefault(resource, set()).update(controls)
    left_out, more = kyverno_left_out(inv)
    notes.extend(more)
    skipped: dict[str, list[str]] = {}
    for ns in todo:
        stopped = [failed.get(f"aisec-escape-{shape}-{ns}", set()) & rules for shape in ESCAPES]
        if not all(stopped):
            continue
        if ns in left_out:      # the policies would reject the pod, and Kyverno never sees it
            skipped.setdefault(left_out[ns], []).append(ns)
            continue
        blocked[ns] = "Kyverno: " + ", ".join(sorted(set().union(*stopped)))
    for why, names in sorted(skipped.items()):
        notes.append(f"Kyverno does not check the pods of {', '.join(sorted(names))} ({why}): not counted as "
                     "protected, whatever its policies say")
    return blocked, notes
