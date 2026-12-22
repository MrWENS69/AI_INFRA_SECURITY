"""Kubernetes moves: exposed services, pods and their service-account tokens, RBAC escalation, node escape
(admission control and NetworkPolicies decide which moves exist).
"""
from __future__ import annotations

from aisec.ai import workloads as ai_workloads
from aisec.paths import kyverno, netpol
from aisec.paths.graph import ADMIN, INTERNET, AttackGraph

_RBAC = "rbac.authorization.k8s.io"


def _k8s_allows(rule: dict, verb: str, resource: str, group: str = "") -> bool:
    if rule.get("resourceNames"):
        return False  # limited to named objects: not a general capability (conservative here, upper bound elsewhere)
    verbs, resources, groups = rule.get("verbs") or [], rule.get("resources") or [], rule.get("apiGroups") or [""]
    return ("*" in verbs or verb in verbs) and ("*" in resources or resource in resources) and \
        ("*" in groups or group in groups)


def _k8s_grants(inv: dict, ns: str, sa: str, with_bindings: bool = False) -> list:
    """(scope, rules) granted to a service account: scope is a namespace, or "*" for cluster-wide bindings.
    with_bindings: (scope, rules, binding, direct) where direct = the service account itself is a subject."""
    groups = {"system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"}
    roles = {(r["namespace"], r["name"]): r["rules"] for r in inv.get("roles", [])}
    cluster_roles = {r["name"]: r["rules"] for r in inv.get("cluster_roles", [])}
    grants = []
    for b in inv.get("role_bindings", []) + inv.get("cluster_role_bindings", []):
        if not any((x.get("kind") == "ServiceAccount" and x.get("name") == sa and x.get("namespace", b["namespace"]) == ns)
                   or (x.get("kind") == "Group" and x.get("name") in groups) for x in b.get("subjects", [])):
            continue
        ref = b.get("role_ref", {})
        rules = roles.get((b["namespace"], ref.get("name")), []) if ref.get("kind") == "Role" else \
            cluster_roles.get(ref.get("name"), [])
        direct = any(x.get("kind") == "ServiceAccount" and x.get("name") == sa and x.get("namespace", b["namespace"]) == ns
                     for x in b.get("subjects", []))
        grants.append((b["namespace"] or "*", rules, b, direct) if with_bindings else (b["namespace"] or "*", rules))
    return grants


def _build_k8s(inv: dict, g: AttackGraph, admin: str = ADMIN) -> AttackGraph:
    cluster = inv.get("cluster", "")
    g.add_node(admin, "admin", f"cluster admin ({cluster})" if cluster else "cluster admin")
    node = "node:cluster"
    g.add_node(node, "node", "cluster node (container escape)")
    sas = {(a["namespace"], a["name"]): a for a in inv.get("service_accounts", [])}
    protected = inv.get("admission") or {}  # {namespace: why new escape pods are rejected}, see aisec.collectors.kubernetes.admission
    namespaces = {n["name"] for n in inv.get("namespaces", [])}
    admission_state = ("admission evaluated" if "admission" in inv
                       else "admission not evaluated: an admission policy may block it")

    def unchecked(sa: tuple[str, str], target_ns: str) -> str:
        """Why the protection of the namespace does not hold for this service account: Kyverno alone protects it,
        and its configuration excludes the identity (aisec.paths.kyverno). "" when it holds."""
        if not protected.get(target_ns, "").startswith("Kyverno:"):
            return ""
        return kyverno.exempt(inv, sa[0], sa[1], target_ns)

    def blocked(target_ns: str, sa: tuple[str, str]) -> bool:
        if target_ns == "*":
            return bool(namespaces) and all(n in protected and not unchecked(sa, n) for n in namespaces)
        return target_ns in protected and not unchecked(sa, target_ns)

    for sec in inv.get("secrets", []):
        g.add_node(f"secret:k8s/{sec['namespace']}/{sec['name']}", "secret", f"secret {sec['namespace']}/{sec['name']}",
                   [f"k8s:{sec['namespace']}/{sec['name']}"])
    for (ns, name) in sas:
        g.add_node(f"sa:{ns}/{name}", "service-account", f"service account {ns}/{name}", [f"k8s:{ns}/{name}"])
    for p in inv.get("pods", []):
        pid = f"pod:{p['namespace']}/{p['name']}"
        g.add_node(pid, "pod", f"pod {p['namespace']}/{p['name']}",
                   [f"k8s:{p['namespace']}/{p['name']}", *(f"image:{i}" for i in p.get("images", []))])
        sa = sas.get((p["namespace"], p["service_account"]), {})
        automount = p.get("automount") if p.get("automount") is not None else sa.get("automount")
        mounted = p["token_mounted"] if "token_mounted" in p else automount is not False  # what the pod really has
        if mounted and f"sa:{p['namespace']}/{p['service_account']}" in g.nodes:
            g.add_edge(pid, f"sa:{p['namespace']}/{p['service_account']}", "service account token mounted in the pod "
                       "(readable after code execution)", 2,
                       f"Set automountServiceAccountToken: false on {p['namespace']}/{p['name']} if it does not call the API")
        if p.get("privileged") or p.get("host_path") or p.get("host_pid"):
            why = ", ".join(k for k, v in (("privileged", p.get("privileged")), ("hostPath", p.get("host_path")),
                                           ("hostPID", p.get("host_pid"))) if v)
            g.add_edge(pid, node, f"container escape to the node ({why})", 1,
                       f"Remove {why} from {p['namespace']}/{p['name']} and enforce the Kyverno / Pod Security baseline")
    for svc in inv.get("services", []):
        sid = f"k8s-svc:{svc['namespace']}/{svc['name']}"
        g.add_node(sid, "service", f"service {svc['namespace']}/{svc['name']}", [f"k8s:{svc['namespace']}/{svc['name']}"])
        if svc.get("exposed"):
            how = f"ingress {svc['ingress']}" if svc.get("ingress") else svc.get("type", "")
            remedy = {"kind": "kubernetes", "operations": [
                {"op": "service-cluster-ip", "namespace": svc["namespace"], "name": svc["name"]}]} \
                if svc.get("type") in ("LoadBalancer", "NodePort") and not svc.get("ingress") else None
            g.add_edge(INTERNET, sid, f"exposed Kubernetes service ({how})", 0,
                       f"Make {svc['namespace']}/{svc['name']} ClusterIP, or put authentication in front of it", remedy)
        selector = svc.get("selector") or {}
        for p in inv.get("pods", []):
            if selector and p["namespace"] == svc["namespace"] and selector.items() <= p.get("labels", {}).items():
                if not netpol.ingress_from_outside(inv, p, via_ingress=bool(svc.get("ingress")),
                                                   service_ports=svc.get("ports"))[0]:
                    continue  # isolated for ingress and no rule admits traffic from outside the cluster
                w = ai_workloads.classify(p)
                if w and w.risk == "code-execution":  # code execution by design, not through a bug
                    g.add_edge(sid, f"pod:{p['namespace']}/{p['name']}", f"{w.name} runs code for anyone who reaches "
                               f"it: {w.why}", 0, f"Require authentication on {w.name} in {p['namespace']}/{p['name']}")
                    continue
                g.add_edge(sid, f"pod:{p['namespace']}/{p['name']}", "the application in the pod is reachable", 1, "")
    for (ns, name) in sas:
        said, who = f"sa:{ns}/{name}", f"{ns}/{name}"
        grants = _k8s_grants(inv, ns, name)

        def can(verb: str, resource: str, group: str = "", where: str = "*") -> bool:
            return any((scope == "*" or scope == where) and _k8s_allows(r, verb, resource, group)
                       for scope, rules in grants for r in rules)

        if any(scope == "*" and _k8s_allows(r, "*", "*", "*") for scope, rules in grants for r in rules):
            admin_bindings = [b for scope, rules, b, direct in _k8s_grants(inv, ns, name, with_bindings=True)
                              if scope == "*" and direct and any(_k8s_allows(r, "*", "*", "*") for r in rules)]
            remedy = {"kind": "kubernetes", "operations": [
                {"op": "remove-binding-subject", "binding_kind": "ClusterRoleBinding", "name": b["name"],
                 "subject": {"kind": "ServiceAccount", "name": name, "namespace": ns}} for b in admin_bindings]} \
                if admin_bindings else None  # granted through a group: no automatic fix
            g.add_edge(said, admin, "bound to cluster-admin (* on *)", 0, f"Remove the cluster-admin binding of {who}",
                       remedy)
            continue
        if can("create", "clusterrolebindings", _RBAC) or can("bind", "clusterroles", _RBAC) or \
                can("escalate", "clusterroles", _RBAC) or can("impersonate", "users") or can("impersonate", "serviceaccounts"):
            g.add_edge(said, admin, "RBAC privilege escalation (bind / escalate / impersonate / create bindings)", 1,
                       f"Remove bind, escalate, impersonate and binding creation from {who}")
        for sec in inv.get("secrets", []):
            if can("get", "secrets", where=sec["namespace"]) or can("list", "secrets", where=sec["namespace"]):
                g.add_edge(said, f"secret:k8s/{sec['namespace']}/{sec['name']}", "read the secret through the API", 1,
                           f"Remove get / list on secrets from {who}")
        for p in inv.get("pods", []):
            if can("create", "pods/exec", where=p["namespace"]) and (p["namespace"], p["service_account"]) != (ns, name):
                g.add_edge(said, f"pod:{p['namespace']}/{p['name']}", "kubectl exec into the pod", 1,
                           f"Remove create on pods/exec from {who}")
        creatable = [t for t in sorted({n for n, _ in sas} | {"*"}) if can("create", "pods", where=t)]
        open_ns = [t for t in creatable if not blocked(t, (ns, name))]
        if open_ns:
            where = "any namespace" if "*" in open_ns else ", ".join(open_ns)
            # protected namespaces that stay open to this service account, with the reason
            targets = sorted(namespaces) if "*" in open_ns else open_ns
            exempt = sorted({why for t in targets if (why := unchecked((ns, name), t))})
            state = admission_state + (f"; Kyverno does not check this identity: {', '.join(exempt)}" if exempt else "")
            fix = f"Remove create on pods from {who}, or enforce Pod Security baseline on {where}"
            if exempt:
                fix += f" (Kyverno's policies do not apply to {who}: remove it from Kyverno's exclusions)"
            g.add_edge(said, node, f"create a privileged / hostPath pod in {where} ({state})", 2, fix)
        hijacked = {(o_ns, o_name) for (o_ns, o_name) in sas for t in creatable
                    if (o_ns, o_name) != (ns, name) and (t == "*" or o_ns == t)}
        for (o_ns, o_name) in sorted(hijacked):  # admission does not restrict serviceAccountName
            g.add_edge(said, f"sa:{o_ns}/{o_name}", f"create a pod that mounts the token of {o_ns}/{o_name}", 2,
                       f"Remove create on pods from {who}")
    return g
