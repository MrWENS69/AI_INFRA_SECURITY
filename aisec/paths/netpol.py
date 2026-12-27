"""Kubernetes NetworkPolicies in the attack graph.

Two moves depend on the network and are checked here:
- exposed service -> pod: a pod isolated for ingress only receives what a rule admits. Load balancer and NodePort
  traffic arrives from outside the cluster (or SNAT'd to a node IP), so pod / namespace selectors do not admit it;
  a rule without ``from`` or with an ``ipBlock`` may. Behind an Ingress, traffic comes from the controller's pods,
  which a selector may match (the controller is not identified: such rules count as admitting it).
- pod -> metadata service (169.254.169.254:80): a pod isolated for egress only reaches it through a rule without
  ``to`` or an ``ipBlock`` that contains it.

NetworkPolicies only work if the CNI enforces them. They are applied in the graph only when an enforcing agent
is detected (Calico, Cilium, Antrea, GKE Dataplane V2, the AWS VPC CNI network policy agent when it is turned on,
K3s' own controller...) or declared with ``aisec recon k8s --netpol-enforced``; otherwise they are ignored and a
note says so. Present is not enough: Amazon ships its agent in every cluster, turned off.
Ingress ports are checked against the service's target ports (numbers, or names resolved through the pod's
container ports); without port data a rule counts on any port (upper bound).
"""
from __future__ import annotations

import ipaddress
import json

ENFORCERS = {  # DaemonSet (or container) name prefix in kube-system -> enforcer
    "calico-node": "Calico", "cilium": "Cilium", "antrea-agent": "Antrea", "kube-router": "kube-router",
    "weave-net": "Weave Net", "azure-npm": "Azure NPM", "kube-ovn": "Kube-OVN",
    "anetd": "GKE Dataplane V2",  # "NetworkPolicy is always on in clusters with GKE Dataplane V2" (Google's guide)
}
# The agent of the Amazon VPC CNI is a container of the aws-node DaemonSet, there whether it is used or not: the
# manifest Amazon publishes starts it with --enable-network-policy=false.
AWS_AGENT, AWS_AGENT_CONTAINERS = "AWS VPC CNI network policy agent", ("aws-eks-nodeagent", "aws-network-policy-agent")
AWS_SWITCH = "--enable-network-policy"
# K3s has its controller inside its own process, so no DaemonSet shows it. It is on unless a server is started with
# this option, and K3s writes the options of each node in an annotation (its configuration file included).
K3S_ARGS, K3S_SWITCH = "k3s.io/node-args", "--disable-network-policy"
METADATA_IP, METADATA_PORT = "169.254.169.254", 80


def _switch(args: list[str], option: str) -> bool | None:
    """The value of a yes/no option: ``--x``, ``--x=true``, or ``--x`` then ``true`` (how K3s writes it). None: absent."""
    value = None
    for i, arg in enumerate(args):
        name, equal, given = str(arg).partition("=")
        if name == option:
            following = str(args[i + 1]) if i + 1 < len(args) else ""
            given = given if equal else following if following.lower() in ("true", "false") else "true"
            value = given.strip("\"'").lower() == "true"
    return value


def _k3s(nodes: list[dict]) -> bool | None:
    """Does K3s enforce the policies? None when no server node says how it was started."""
    answers = []
    for node in nodes:
        try:
            args = json.loads((node.get("annotations") or {}).get(K3S_ARGS) or "null")
        except ValueError:
            continue
        if isinstance(args, list) and args[:1] == ["server"]:
            answers.append(not _switch(args, K3S_SWITCH))
    return all(answers) if answers else None


def detect_enforcer(daemonsets: list[dict], nodes: list[dict] | None = None) -> str:
    """Who enforces the NetworkPolicies, from the DaemonSets of kube-system (name, container names, ``args`` of each
    container by name) and the nodes (annotations). Empty when nobody was recognized."""
    for ds in daemonsets:
        for name in [ds.get("name", ""), *ds.get("containers", [])]:
            for prefix, enforcer in ENFORCERS.items():
                if name.startswith(prefix):
                    return enforcer
            if name in AWS_AGENT_CONTAINERS and _switch((ds.get("args") or {}).get(name) or [], AWS_SWITCH):
                return AWS_AGENT
    return "K3s" if _k3s(nodes or []) else ""


def turned_off(daemonsets: list[dict], nodes: list[dict] | None = None) -> str:
    """A component that could enforce the NetworkPolicies and is switched off: what the note says when nobody does."""
    if any(name in AWS_AGENT_CONTAINERS for ds in daemonsets for name in ds.get("containers", [])):
        return f"the network policy agent of the Amazon VPC CNI is there but not turned on ({AWS_SWITCH}=true)"
    if _k3s(nodes or []) is False:
        return f"the network policy controller of K3s is turned off ({K3S_SWITCH})"
    return ""


def selector_matches(selector: dict | None, labels: dict) -> bool:
    """Kubernetes label selector (matchLabels + matchExpressions); an empty selector matches everything."""
    selector = selector or {}
    if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _policy_types(pol: dict) -> list[str]:
    return pol.get("policy_types") or (["Ingress"] + (["Egress"] if pol.get("egress") else []))


def _selecting(inv: dict, pod: dict, direction: str) -> list[dict]:
    return [p for p in inv.get("network_policies", []) if p["namespace"] == pod["namespace"]
            and direction in _policy_types(p) and selector_matches(p.get("pod_selector"), pod.get("labels", {}))]


def enforced(inv: dict) -> bool:
    return bool(inv.get("network_policy_enforcer"))


def _ingress_port_ok(rule: dict, pod: dict, service_ports: list[dict] | None) -> bool:
    """Does the rule admit one of the service's target ports? Unknown service ports: yes (upper bound)."""
    ports = rule.get("ports") or []
    if not ports or not service_ports:
        return True
    named = pod.get("container_ports") or {}
    wanted = set()
    for sp in service_ports:
        target = sp.get("target_port")
        wanted.add((sp.get("protocol") or "TCP", target))
        if isinstance(target, str) and target in named:
            wanted.add((sp.get("protocol") or "TCP", named[target]))
    for entry in ports:
        proto, value = entry.get("protocol") or "TCP", entry.get("port")
        if value is None and any(p == proto for p, _ in wanted):
            return True
        if isinstance(value, str) and (value in named and (proto, named[value]) in wanted or (proto, value) in wanted):
            return True
        if isinstance(value, int) and any(p == proto and isinstance(t, int) and value <= t <= int(entry.get("endPort")
                                          or value) for p, t in wanted):
            return True
    return False


def ingress_isolated(inv: dict, pod: dict) -> bool:
    """Does an enforced NetworkPolicy select the pod for ingress (other pods cannot reach it freely)?"""
    return enforced(inv) and bool(_selecting(inv, pod, "Ingress"))


def ingress_from_outside(inv: dict, pod: dict, via_ingress: bool,
                         service_ports: list[dict] | None = None) -> tuple[bool, str]:
    """Can traffic from an exposed service reach the pod? (allowed, policy that blocks it)."""
    if not enforced(inv):
        return True, ""
    policies = _selecting(inv, pod, "Ingress")
    for pol in policies:
        for rule in pol.get("ingress") or []:
            if not _ingress_port_ok(rule, pod, service_ports):
                continue
            peers = rule.get("from") or []
            if not peers or any("ipBlock" in peer for peer in peers):
                return True, ""
            if via_ingress and any("podSelector" in peer or "namespaceSelector" in peer for peer in peers):
                return True, ""
    if policies:
        return False, ", ".join(sorted(f"{p['namespace']}/{p['name']}" for p in policies))
    return True, ""


def _port_ok(rule: dict, port: int) -> bool:
    ports = rule.get("ports") or []
    if not ports:
        return True
    for entry in ports:
        if (entry.get("protocol") or "TCP") != "TCP":
            continue
        value = entry.get("port")
        if value is None or (isinstance(value, int) and value <= port <= int(entry.get("endPort") or value)):
            return True
    return False


def egress_to(inv: dict, pod: dict, ip: str = METADATA_IP, port: int = METADATA_PORT) -> tuple[bool, str]:
    """Can the pod open a connection to ip:port? (allowed, policy that blocks it). hostNetwork pods are not
    subject to NetworkPolicies."""
    if not enforced(inv) or pod.get("host_network"):
        return True, ""
    policies = _selecting(inv, pod, "Egress")
    addr = ipaddress.ip_address(ip)
    for pol in policies:
        for rule in pol.get("egress") or []:
            if not _port_ok(rule, port):
                continue
            peers = rule.get("to") or []
            if not peers:
                return True, ""
            for peer in peers:
                block = peer.get("ipBlock") or {}
                if not block.get("cidr"):
                    continue
                net = ipaddress.ip_network(block["cidr"], strict=False)
                excluded = any(addr in ipaddress.ip_network(e, strict=False) for e in block.get("except") or [])
                if addr.version == net.version and addr in net and not excluded:
                    return True, ""
    if policies:
        return False, ", ".join(sorted(f"{p['namespace']}/{p['name']}" for p in policies))
    return True, ""
