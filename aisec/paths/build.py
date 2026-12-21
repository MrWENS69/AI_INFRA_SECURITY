"""Inventory -> graph: the AWS, Kubernetes or combined graph for an ``aisec-inventory`` snapshot, and its
findings (one per cheapest path, plus the entry points).
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths.aws import _build_aws
from aisec.paths.eks import _build_combined
from aisec.paths.graph import FORMAT, INTERNET, AttackGraph, choke_points
from aisec.paths.kubernetes import _build_k8s


def build_graph(inv: dict) -> AttackGraph:
    if inv.get("format") != FORMAT:
        raise ValueError("not an aisec inventory")
    g = AttackGraph()
    g.add_node(INTERNET, "internet", "internet")
    if inv.get("cloud") == "combined":
        return _build_combined(inv, g)
    if inv.get("cloud") == "kubernetes":
        return _build_k8s(inv, g)
    return _build_aws(inv, g)


def inventory_findings(inv: dict) -> list[Finding]:
    """Multi-step paths as findings (single-step exposures are already reported by the scanners)."""
    g = build_graph(inv)
    labels = g.labels
    chokes = choke_points(g, top=5)
    cluster = inv.get("cluster") or next((i.get("cluster", "") for i in inv.get("parts", [])
                                          if i.get("cloud") == "kubernetes"), "")  # where Kubernetes plans apply
    out = []
    for p in g.paths():
        if len(p.edges) < 2:
            continue
        kind = g.nodes[p.target]["kind"]
        to_admin = kind in ("admin", "node")  # node takeover: critical too
        fixes = [e.fix for e in p.edges if e.fix]
        steps = "\n".join(f"{n}. {labels[e.src]} -> {labels[e.dst]}: {e.technique}" for n, e in enumerate(p.edges, 1))
        out.append(Finding(
            source="attack-path",
            rule_id=f"path-to-{kind}",
            title=f"Attack path from the internet to {labels[p.target]} in {len(p.edges)} steps",
            severity=Severity.CRITICAL if to_admin else Severity.HIGH,
            resource=labels[p.target],
            location=" -> ".join(p.nodes),
            category="attack-path",
            description=steps,
            remediation="Break the chain at any step (the first one is usually cheapest): " + "; ".join(fixes),
            cloud=inv.get("cloud", "aws"),
            public=True,
            tags=["attack-path", "chained"],
            raw={"path": p.nodes, "cost": p.cost, "labels": {n: labels[n] for n in p.nodes}, "choke_points": chokes,
                 "cluster": cluster,
                 "keys": {n: g.nodes[n]["keys"] for n in p.nodes},
                 "edges": [{"from": e.src, "to": e.dst, "technique": e.technique, "fix": e.fix,
                            **({"remedy": e.remedy} if e.remedy else {})} for e in p.edges]},
        ))
    return out
