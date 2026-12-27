"""The attack graph: nodes, attacker moves (edges with a cost and the fix that removes them), cheapest paths,
choke points, the findings on a path, and the Mermaid drawing.
"""
from __future__ import annotations

import fnmatch
import heapq
import re
from dataclasses import dataclass, field

from aisec.core.models import Finding, Severity
from aisec.core.sanitize import mermaid_label

FORMAT = "aisec-inventory"


INTERNET, ADMIN = "internet", "admin"


K8S_ADMIN = "k8s-admin"  # cluster admin when a cluster and an AWS account share one graph (combine())


OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

DATA_KINDS = ("bucket", "database", "secret", "node", "host")  # targets besides admin


@dataclass
class Edge:
    src: str
    dst: str
    technique: str
    cost: int
    fix: str
    remedy: dict | None = None   # Cloud Custodian resource / filters / actions that remove this move (when automatable)
    residual: tuple[str, int] | None = None   # (technique, cost) of what is left once the fix is applied
    origin: str = ""             # the tool that found the move when it is not aisec ("kubehound")
    confirmed: str = ""          # another tool found this move too: what it calls it ("KubeHound: POD_EXEC")


@dataclass
class AttackPath:
    target: str
    nodes: list[str]
    edges: list[Edge]

    @property
    def cost(self) -> int:
        return sum(e.cost for e in self.edges)

    def render(self, labels: dict[str, str]) -> str:
        return " -> ".join(labels.get(n, n) for n in self.nodes)


@dataclass
class AttackGraph:
    nodes: dict[str, dict] = field(default_factory=dict)   # id -> {kind, label, keys}
    edges: list[Edge] = field(default_factory=list)
    overlays: dict[str, dict] = field(default_factory=dict)   # what another tool's view changed ("kubehound")

    def add_node(self, nid: str, kind: str, label: str, keys: list[str] | None = None) -> None:
        self.nodes.setdefault(nid, {"kind": kind, "label": label, "keys": sorted({k for k in (keys or []) if k})})

    def add_edge(self, src: str, dst: str, technique: str, cost: int, fix: str, remedy: dict | None = None,
                 residual: tuple[str, int] | None = None) -> None:
        if src != dst:
            self.edges.append(Edge(src, dst, technique, cost, fix, remedy, residual))

    @property
    def labels(self) -> dict[str, str]:
        return {n: d["label"] for n, d in self.nodes.items()}

    def shortest(self, target: str, avoid: set[str] | None = None) -> AttackPath | None:
        avoid = avoid or set()
        out: dict[str, list[Edge]] = {}
        for e in self.edges:
            if e.src not in avoid and e.dst not in avoid:
                out.setdefault(e.src, []).append(e)
        best = {INTERNET: 0}
        prev: dict[str, Edge] = {}
        queue = [(0, INTERNET)]
        while queue:
            cost, node = heapq.heappop(queue)
            if node == target:
                break
            if cost > best.get(node, 1 << 30):
                continue
            for e in out.get(node, []):
                c = cost + e.cost
                if c < best.get(e.dst, 1 << 30):
                    best[e.dst], prev[e.dst] = c, e
                    heapq.heappush(queue, (c, e.dst))
        if target not in prev:
            return None
        edges, node = [], target
        while node != INTERNET:
            edges.append(prev[node])
            node = prev[node].src
        edges.reverse()
        return AttackPath(target, [INTERNET] + [e.dst for e in edges], edges)

    def admins(self) -> set[str]:
        return {n for n, d in self.nodes.items() if d["kind"] == "admin"}

    def crown_jewels(self) -> set[str]:
        return {n for n, d in self.nodes.items() if d.get("crown")}

    def mark_crown_jewels(self, patterns: list[str] | tuple[str, ...]) -> set[str]:
        """Mark the nodes that matter most (BloodHound's tier zero, for data): a pattern is a glob on the node id,
        its label or one of its keys (name, ARN, ``k8s:namespace/name``), or ``namespace:<glob>`` for every
        Kubernetes resource of matching namespaces. Returns the marked nodes."""
        marked = set()
        for nid, d in self.nodes.items():
            if d["kind"] in ("internet", "admin"):
                continue
            names = [nid, d["label"], *d["keys"]]
            namespaces = [k[4:].split("/")[0] for k in d["keys"] if k.startswith("k8s:")]
            for pat in patterns:
                if pat.startswith("namespace:"):
                    hit = any(fnmatch.fnmatchcase(ns, pat[len("namespace:"):]) for ns in namespaces)
                else:
                    hit = any(fnmatch.fnmatchcase(v, pat) for v in names if v)
                if hit:
                    d["crown"] = True
                    marked.add(nid)
                    break
        return marked

    def paths(self) -> list[AttackPath]:
        """The cheapest path to admin and to each data store or crown jewel (without going through admin);
        crown jewels first, then admin, then by cost."""
        found = []
        admins, crown = self.admins(), self.crown_jewels()
        for nid in sorted(admins):
            p = self.shortest(nid)
            if p:
                found.append(p)
        for nid, d in self.nodes.items():
            if d["kind"] in DATA_KINDS or (nid in crown and nid not in admins):
                p = self.shortest(nid, avoid=admins)  # the route that does not need admin first
                if p:
                    found.append(p)
        return sorted(found, key=lambda p: (p.target not in crown, p.target not in admins, p.cost, len(p.edges)))


def choke_points(g: AttackGraph, top: int = 10, targets: set[str] | None = None) -> list[dict]:
    """Which single fix helps most? Remove the moves one fix removes, recompute every path, and rank the fixes by
    paths cut (admin counts 3) and paths made more expensive. Computed on the whole graph, so alternative routes
    are taken into account (a fix on a step that has a detour cuts nothing). ``targets`` limits the ranking to
    the paths to these nodes (the crown jewels)."""
    labels = g.labels
    before = {p.target: p for p in g.paths() if targets is None or p.target in targets}
    groups: dict[str, list[Edge]] = {}
    for e in g.edges:
        if e.fix:
            groups.setdefault(e.fix, []).append(e)
    ranked = []
    for fix, edges in groups.items():
        removed = {id(e) for e in edges}
        kept = [e for e in g.edges if id(e) not in removed]
        kept += [Edge(e.src, e.dst, e.residual[0], e.residual[1], "") for e in edges if e.residual]
        after = {p.target: p for p in AttackGraph(g.nodes, kept).paths()}
        cut = [t for t in before if t not in after]
        costlier = [t for t in before if t in after and after[t].cost > before[t].cost]
        score = sum(3 if g.nodes[t]["kind"] == "admin" else 1 for t in cut) + 0.5 * len(costlier)
        if score:
            ranked.append({"fix": fix, "score": score, "cut": [labels[t] for t in cut],
                           "costlier": [f"{labels[t]} ({before[t].cost} -> {after[t].cost})" for t in costlier],
                           "automatable": any(e.remedy for e in edges)})
    return sorted(ranked, key=lambda r: (-r["score"], r["fix"]))[:top]


def subtract(span: tuple[int, int], holes: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """What is left of a port range once the ranges of ``holes`` are taken out: a deny rule that covers part of an
    allowed range splits it."""
    left = [span]
    for hlo, hhi in holes:
        left = [piece for lo, hi in left for piece in ((lo, min(hi, hlo - 1)), (max(lo, hhi + 1), hi)) if piece[0] <= piece[1]]
    return left


_TOKEN = re.compile(r"[\s/:,]+")


def names(key: str, *texts: str) -> bool:
    """Does one of the texts (a finding's resource, its location, a place it lists) name the graph node that has
    this key (a name, an ARN, ``k8s:namespace/name``, ``image:<reference>``)?"""
    texts = tuple(t for t in texts if t)
    if not key or len(key) < 3:
        return False
    if key.startswith("image:"):  # container image of a workload: Trivy / Snyk report it as the target or location
        image = key[len("image:"):]
        return any(v == image or v.startswith(image + " ") or v.startswith(image + "@") for v in texts)
    if key.startswith("k8s:"):  # namespace/name: bare names (default, debug...) are too common to match alone
        ref = re.escape(key[len("k8s:"):])
        return any(re.search(r"(?:^|[\s/:,])" + ref + r"(?:$|[\s/:,])", v) for v in texts)
    if key in texts:
        return True
    if any(key in _TOKEN.split(v) for v in texts):
        return True
    # an ARN may be a prefix of the resource (arn:...:role/x -> arn:...:role/x/session) but not of a longer name
    return key.startswith("arn:") and any(re.search(re.escape(key) + r"(?:$|[/:\s,])", v) for v in texts)


def _on(key: str, f: Finding) -> bool:
    """A finding names a node by its resource, its location, or one of the places it lists (``raw.where``: a product
    version seen in several pods is one finding)."""
    where = f.raw.get("where") if isinstance(f.raw.get("where"), list) else []
    return names(key, f.resource, f.location, *(str(w) for w in where))


def annotate(findings: list[Finding]) -> int:
    """Tag findings whose resource is a step of an attack path found in the same cycle."""
    paths = [f for f in findings if f.source == "attack-path"]
    n = 0
    for f in findings:
        if f.source == "attack-path":
            continue
        hits, critical, crown = [], False, False
        for p in paths:
            for node, keys in p.raw.get("keys", {}).items():
                if node not in (INTERNET, ADMIN, K8S_ADMIN) and any(_on(k, f) for k in keys):
                    hits.append(p.resource)
                    critical |= p.severity == Severity.CRITICAL  # account/cluster admin, node takeover, crown jewel
                    crown |= bool(p.raw.get("crown_jewel"))
                    break
        if hits:
            if "attack-path" not in f.tags:
                f.tags.append("attack-path")
            if crown and "crown-jewel" not in f.tags:
                f.tags.append("crown-jewel")
            f.raw["attack_paths"] = sorted(set(hits))
            f.raw["attack_path_critical"] = critical
            f.raw["attack_path_crown"] = crown
            n += 1
    return n


def mermaid(path_findings: list[Finding], max_paths: int = 5) -> str:
    """One Mermaid flowchart for the attack-path findings (GitHub renders it in the Markdown report)."""
    ids: dict[str, str] = {}
    lines = ["flowchart LR"]

    names = {n: label for f in path_findings for n, label in (f.raw.get("labels") or {}).items()}

    def node(n: str) -> str:
        if n not in ids:
            ids[n] = f"n{len(ids)}"
            text = mermaid_label(names.get(n, n))
            shape = ('(("{}"))' if n == INTERNET else '{{"{}"}}' if n in (ADMIN, K8S_ADMIN) else '["{}"]').format(text)
            lines.append(f"    {ids[n]}{shape}")
        return ids[n]

    seen = set()
    for f in [f for f in path_findings if f.source == "attack-path"][:max_paths]:
        for e in f.raw.get("edges", []):
            key = (e["from"], e["to"])
            if key in seen:
                continue
            seen.add(key)
            a, b = node(e["from"]), node(e["to"])
            lines.append(f'    {a} -->|"{mermaid_label(e.get("technique"), 48)}"| {b}')
    return "\n".join(lines) if len(lines) > 1 else ""
