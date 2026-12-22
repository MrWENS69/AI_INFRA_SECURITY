"""Attack paths as a BloodHound OpenGraph payload, to explore aisec's graph in BloodHound CE.

aisec's graph joins AWS, Kubernetes and EKS (``aisec.paths``); BloodHound has the best interface to walk a graph.
``aisec export bloodhound <inventory...>`` writes the payload BloodHound CE uploads (Administration, File Ingest):

- one node per principal, workload or data store, kind ``AISec<Kind>`` (``AISecRole``, ``AISecPod``,
  ``AISecServiceAccount``, ``AISecBucket``...), the internet and admin nodes included; ``metadata.source_kind`` is
  ``AISec`` so every node also carries that kind
- one edge per attacker move, its kind from the technique (``AISecReachableFrom``... see ``EDGE_KINDS``), with the
  technique, cost and fix as properties
- what aisec computed: ``on_attack_path`` on the nodes and moves of the cheapest paths, ``path_targets`` on each move,
  ``choke_point`` and ``choke_score`` on the moves whose fix cuts most paths

Node ids are derived from aisec's ids (``aisec_id`` keeps the original), because BloodHound ids must not contain
colons. Only what the inventory already holds is exported: names, ARNs, labels; never a secret value.
"""
from __future__ import annotations

import hashlib
import re

from aisec.paths import ADMIN, INTERNET, K8S_ADMIN, AttackGraph, build_graph, choke_points, combine

SOURCE_KIND = "AISec"
# technique keywords -> relationship kind (first match wins); the technique itself stays a property
EDGE_KINDS = [
    (r"\b(administrator|admin reads|admin resets|bound to cluster-admin|full control)\b", "AISecAdminOver"),
    (r"\bescape\b", "AISecEscapesTo"),
    (r"\b(credentials|token|imds)\b", "AISecStealsCredentialsOf"),
    (r"\b(exec|create a pod|run|deploy)\b", "AISecExecutesAs"),
    (r"\b(password|login|console|spraying)\b", "AISecLogsInAs"),
    (r"\b(read|reads|get|list|download)\b", "AISecCanRead"),
    (r"\b(assume|trust|impersonat)", "AISecCanAssume"),
    (r"\b(exposed|public|publicly|reachable|internet|open)\b", "AISecReaches"),
]
DEFAULT_EDGE_KIND = "AISecCanReach"


def node_id(aisec_id: str) -> str:
    return "AISEC-" + hashlib.sha256(aisec_id.encode()).hexdigest()[:24].upper()


def node_kind(kind: str) -> str:
    return SOURCE_KIND + "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", kind) if part)


def edge_kind(technique: str) -> str:
    low = technique.lower()
    for pattern, kind in EDGE_KINDS:
        if re.search(pattern, low):
            return kind
    return DEFAULT_EDGE_KIND


def to_opengraph(graph: AttackGraph) -> dict:
    labels = graph.labels
    on_path_nodes: set[str] = set()
    edge_targets: dict[int, set[str]] = {}
    for path in graph.paths():
        on_path_nodes.update(path.nodes)
        for e in path.edges:
            edge_targets.setdefault(id(e), set()).add(labels.get(path.target, path.target))
    chokes = {c["fix"]: c["score"] for c in choke_points(graph, top=50)}

    nodes = []
    for nid, data in graph.nodes.items():
        props = {"name": data["label"], "aisec_id": nid, "aisec_kind": data["kind"],
                 "on_attack_path": nid in on_path_nodes,
                 "is_target": data["kind"] in ("admin", "bucket", "database", "secret", "node") or nid in (ADMIN, K8S_ADMIN)
                 or bool(data.get("crown")), "crown_jewel": bool(data.get("crown"))}
        if data.get("keys"):
            props["keys"] = [str(k) for k in data["keys"]]
        if nid == INTERNET:
            props["is_entry_point"] = True
        nodes.append({"id": node_id(nid), "kinds": [node_kind(data["kind"])], "properties": props})

    edges = []
    for e in graph.edges:
        props = {"technique": e.technique, "cost": e.cost, "fix": e.fix or "", "automatable": bool(e.remedy),
                 "on_attack_path": id(e) in edge_targets}
        if id(e) in edge_targets:
            props["path_targets"] = sorted(edge_targets[id(e)])
        if e.fix in chokes:
            props["choke_point"] = True
            props["choke_score"] = chokes[e.fix]
        if e.residual:
            props["after_fix"] = f"{e.residual[0]} (cost {e.residual[1]})"
        if e.origin:
            props["found_by"] = e.origin          # a move only another tool found (KubeHound)
        if e.confirmed:
            props["also_found_by"] = e.confirmed  # aisec's move, found by another tool too
        edges.append({"kind": edge_kind(e.technique),
                      "start": {"match_by": "id", "value": node_id(e.src)},
                      "end": {"match_by": "id", "value": node_id(e.dst)},
                      "properties": props})
    return {"metadata": {"source_kind": SOURCE_KIND}, "graph": {"nodes": nodes, "edges": edges}}


def export(inventories: list[dict], crown_jewels: list[str] | tuple[str, ...] = (),
           kubehound: dict | None = None) -> dict:
    """One payload for one or several inventories (AWS and Kubernetes together give the EKS graph); with
    KubeHound's paths of the cluster, its moves are edges too (``found_by``) or confirm aisec's (``also_found_by``)."""
    inv = inventories[0] if len(inventories) == 1 else combine(inventories)
    return to_opengraph(build_graph(inv, crown_jewels, kubehound))
