"""KubeHound's attack paths on aisec's Kubernetes graph: which of aisec's moves another tool found too, and the
moves only KubeHound found.

The input is the export of ``scripts/kubehound_export.py`` (``format: kubehound-paths``): paths of vertices
(Endpoint, Container, Pod, Identity, PermissionSet, Volume, Node) and the attacks between them. A vertex that is
a node of aisec's graph (a pod and its containers, a service account, a Service, the node) is mapped to it; the
others (permission sets, volumes, users and groups) are steps inside a move. A move is what goes from one mapped
vertex to the next: ``sa:shop/storefront -> pod:shop/debug`` by ``PERMISSION_DISCOVER, POD_EXEC``.

``overlay()`` only works between nodes both tools know. A move aisec already has is marked confirmed. A move
aisec does not have becomes an edge that says it comes from KubeHound, at a fixed cost (KubeHound gives none):
it then counts in the paths like any other move. Nothing is added without the export.
"""
from __future__ import annotations

from aisec.paths.graph import AttackGraph

FORMAT = "kubehound-paths"
REFERENCE = "https://kubehound.io/reference/attacks/{}/"
SERVICE = 3     # EndpointExposureType: from 3 up, serviceEndpoint names a Kubernetes Service (below, a port name)
COST = 2        # of a move only KubeHound found: needs code execution or a held identity, as aisec's cost 2 moves


def _one(value):
    """A property value: the exporter writes plain values, the graph itself stores lists of one."""
    return value[0] if isinstance(value, list) and len(value) == 1 else value


def props(element: dict) -> dict:
    return {k: _one(v) for k, v in (element.get("properties") or {}).items()}


def node_id(vertex: dict) -> str | None:
    """The node of aisec's Kubernetes graph this vertex is, when there is one."""
    p, label = props(vertex), vertex.get("label", "")
    ns, name = p.get("namespace") or "", p.get("name") or ""
    if label == "Pod":
        return f"pod:{ns}/{name}"
    if label == "Container":
        return f"pod:{ns}/{p.get('pod')}"
    if label == "Identity" and p.get("type") == "ServiceAccount":
        return f"sa:{ns}/{name}"
    if label == "Endpoint" and p.get("serviceEndpoint") and p.get("exposure", 0) >= SERVICE:
        return f"k8s-svc:{ns}/{p['serviceEndpoint']}"   # below that, serviceEndpoint is a port name, not a Service
    if label == "Node":
        return "node:cluster"
    return None


def mapped(elements: list[dict]) -> list[str]:
    """The path as aisec graph nodes, in order, without repeats (a pod and its container are one node)."""
    out: list[str] = []
    for vertex in elements[0::2]:
        nid = node_id(vertex)
        if nid and (not out or out[-1] != nid):
            out.append(nid)
    return out


def moves(data: dict) -> dict[tuple[str, str], dict]:
    """(from, to) -> {"attacks": the attack chains KubeHound has for this move, "techniques": ATT&CK ids}, for
    every pair of consecutive mapped vertices of every path."""
    found: dict[tuple[str, str], dict] = {}
    for path in data.get("paths") or []:
        elements = path.get("elements") or []
        if len(elements) < 3 or len(elements) % 2 == 0:
            continue
        prev, chain, techniques = None, [], []
        for i in range(0, len(elements), 2):
            if i and prev is not None:
                edge = elements[i - 1]
                chain.append(edge.get("label", ""))
                if technique := props(edge).get("attckTechniqueID"):
                    techniques.append(str(technique))
            nid = node_id(elements[i])
            if nid is None or nid == prev:
                continue
            if prev is not None:
                move = found.setdefault((prev, nid), {"attacks": [], "techniques": []})
                if chain not in move["attacks"]:
                    move["attacks"].append(chain)
                move["techniques"] = sorted({*move["techniques"], *techniques})
            prev, chain, techniques = nid, [], []
    return found


def overlay(g: AttackGraph, data: dict) -> dict:
    """Put KubeHound's moves on the graph. Returns what was done: ``confirmed`` (aisec's moves KubeHound found
    too), ``added`` (moves only KubeHound found, now edges) and ``outside`` (moves with an end aisec has no node
    for, left out)."""
    if data.get("format") != FORMAT:
        raise ValueError("not a kubehound-paths export (scripts/kubehound_export.py writes one)")
    done = {"confirmed": [], "added": [], "outside": 0}
    for (src, dst), move in sorted(moves(data).items()):
        if src not in g.nodes or dst not in g.nodes:
            done["outside"] += 1
            continue
        chain = min(move["attacks"], key=len)
        said = ", ".join(chain)
        ours = [e for e in g.edges if (e.src, e.dst) == (src, dst)]
        for e in ours:
            e.confirmed = f"KubeHound: {said}"
        if ours:
            done["confirmed"].append((src, dst))
            continue
        attck = f" (ATT&CK {', '.join(move['techniques'])})" if move["techniques"] else ""
        g.add_edge(src, dst, f"KubeHound: {said}{attck}", COST,
                   "see KubeHound's reference for this attack and its defences: " + REFERENCE.format(chain[-1]))
        g.edges[-1].origin = "kubehound"
        done["added"].append((src, dst))
    return done
