"""Inventory -> graph: the AWS, GCP, Azure, Kubernetes, host or combined graph for an inventory snapshot, and its
findings (one per cheapest path, plus the entry points).
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.paths.aws import _build_aws
from aisec.paths.azure import _build_azure
from aisec.paths.eks import _build_combined, combine
from aisec.paths.gcp import _build_gcp
from aisec.paths.graph import FORMAT, INTERNET, AttackGraph, choke_points
from aisec.paths.host import _build_host, declared_instance, is_host
from aisec.paths.kubehound import overlay
from aisec.paths.kubernetes import _build_k8s


def build_graph(inv: dict, crown_jewels: list[str] | tuple[str, ...] = (), kubehound: dict | None = None) -> AttackGraph:
    """The graph of an inventory; crown jewels come from the inventory (``crown_jewels``) and the argument.
    ``kubehound`` (a kubehound-paths export of the same cluster) marks the moves KubeHound found too and adds the
    ones only it found."""
    if inv.get("format") != FORMAT and not is_host(inv):
        raise ValueError("not an aisec inventory")
    g = AttackGraph()
    g.add_node(INTERNET, "internet", "internet")
    if is_host(inv):
        g = _build_host(inv, g)
    elif inv.get("cloud") == "combined":
        g = _build_combined(inv, g)
    elif inv.get("cloud") == "kubernetes":
        g = _build_k8s(inv, g)
    elif inv.get("cloud") == "gcp":
        g = _build_gcp(inv, g)
    elif inv.get("cloud") == "azure":
        g = _build_azure(inv, g)
    else:
        g = _build_aws(inv, g)
    if kubehound:
        g.overlays["kubehound"] = overlay(g, kubehound)
    patterns = [*inv.get("crown_jewels", []), *crown_jewels]
    if patterns:
        g.mark_crown_jewels(patterns)
    return g


def confirmed_by(path) -> str:
    """The other tool that found every move of this path inside the cluster (the step from the internet aside:
    KubeHound has no internet), or ''."""
    inside = [e for e in path.edges if e.src != INTERNET]
    return "KubeHound" if inside and all(e.confirmed or e.origin for e in inside) and any(e.confirmed for e in inside) else ""


def inventory_findings(inv: dict, crown_jewels: list[str] | tuple[str, ...] = (),
                       kubehound: dict | None = None) -> list[Finding]:
    """Multi-step paths as findings (single-step exposures are already reported by the scanners). A path to a
    crown jewel is critical, tagged ``crown-jewel`` and carries the fixes that protect the crown jewels."""
    g = build_graph(inv, crown_jewels, kubehound)
    labels = g.labels
    chokes = choke_points(g, top=5)
    crown = g.crown_jewels()
    crown_chokes = choke_points(g, top=5, targets=crown) if crown else []
    cluster = inv.get("cluster") or next((i.get("cluster", "") for i in inv.get("parts", [])
                                          if i.get("cloud") == "kubernetes"), "")  # where Kubernetes plans apply
    validation = inv.get("validation") or {}  # aisec paths --validate: replayed on a lab
    out = []
    for p in g.paths():
        jewel = p.target in crown
        if len(p.edges) < 2 and not jewel:  # a crown jewel one step from the internet is reported too
            continue
        kind = g.nodes[p.target]["kind"]
        to_admin = kind in ("admin", "node") or jewel  # node takeover and crown jewels: critical too
        fixes = [e.fix for e in p.edges if e.fix]
        steps = "\n".join(f"{n}. {labels[e.src]} -> {labels[e.dst]}: {e.technique}"
                          + (f" [also found by {e.confirmed}]" if e.confirmed else "") for n, e in enumerate(p.edges, 1))
        other = confirmed_by(p)
        out.append(Finding(
            source="attack-path",
            rule_id=f"path-to-{kind}",
            title=f"Attack path from the internet to {'crown jewel ' if jewel else ''}{labels[p.target]} "
                  f"in {len(p.edges)} step{'s' if len(p.edges) > 1 else ''}",
            severity=Severity.CRITICAL if to_admin else Severity.HIGH,
            resource=labels[p.target],
            location=" -> ".join(p.nodes),
            category="attack-path",
            description=steps,
            remediation="Break the chain at any step (the first one is usually cheapest): " + "; ".join(fixes),
            cloud="" if is_host(inv) else inv.get("cloud", "aws"),
            account=str(inv.get("account") or inv.get("project") or inv.get("subscription") or ""),
            public=True,
            # replayed on a lab end to end, with at least one step exercised (not only read from the configuration)
            validated=bool((validation.get(" -> ".join(p.nodes)) or {}).get("dynamic")),
            tags=["attack-path", "chained"] + (["crown-jewel"] if jewel else [])
            + ([f"confirmed-by-{other.lower()}"] if other else []),
            raw={"path": p.nodes, "cost": p.cost, "labels": {n: labels[n] for n in p.nodes}, "choke_points": chokes,
                 **({"crown_jewel": True, "crown_choke_points": crown_chokes} if jewel else {}),
                 **({"validation": validation[" -> ".join(p.nodes)]} if " -> ".join(p.nodes) in validation else {}),
                 "cluster": cluster,
                 "keys": {n: g.nodes[n]["keys"] for n in p.nodes},
                 **({"confirmed_by": other} if other else {}),
                 "edges": [{"from": e.src, "to": e.dst, "technique": e.technique, "fix": e.fix,
                            **({"remedy": e.remedy} if e.remedy else {}),
                            **({"confirmed": e.confirmed} if e.confirmed else {}),
                            **({"origin": e.origin} if e.origin else {})} for e in p.edges]},
        ))
    for host, notes in g.overlays.get("not_drawn", {}).items():     # no path is not a pass when a part was not read
        out.append(Finding(
            source="attack-path", rule_id="not-tested:host-attack-paths",
            title=f"Host {host}: a part of the ways from the internet was not looked at", severity=Severity.INFO,
            resource=f"host {host}", location="", category="host", cloud="", tags=["host", "not-tested"],
            description="; ".join(note[0].upper() + note[1:] for note in notes) + "."))
    return out


def tied_findings(cloud: dict, hosts: list[dict], crown_jewels: list[str] | tuple[str, ...] = ()) -> tuple[list[dict], list[Finding]]:
    """The hosts that are instances of this cloud account (their owner said so) and what their attack paths are once
    both are in one graph: a run reads each inventory alone first, and the ports the internet reaches on an instance
    are in the inventory of the account."""
    alone = build_graph(cloud)
    tied = [h for h in hosts if h.get("cloud_instance") and declared_instance(alone, h["cloud_instance"])]
    if not tied:
        return [], []
    names = {f"host {h.get('host')}" for h in tied}
    found = inventory_findings({**cloud, **combine([*(cloud.get("parts") or [cloud]), *tied])}, crown_jewels)
    return tied, [f for f in found if f.resource in names or any(n.startswith("host:") for n in f.raw.get("path", []))]
