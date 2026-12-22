"""KubeHound paths (exported from a real run on the kind lab cluster) -> findings, and how they line up with
aisec's own graph of the same cluster."""
import copy
import json
import runpy
from pathlib import Path

from aisec import ingest
from aisec.core.models import Severity
from aisec.ingest import kubehound
from aisec.paths import build_graph

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "kubehound"
EXPORT = json.loads((FIX / "critical-paths.json").read_text())
INVENTORY = json.loads((FIX / "kind-k8s-inventory.json").read_text())


def _find(findings, start):
    return next(f for f in findings if f.resource == start)


def test_one_finding_per_starting_point():
    assert kubehound.detect(EXPORT) and not kubehound.detect({"format": "aisec-inventory"})
    findings = kubehound.parse(EXPORT)
    starts = {kubehound._start_key(p["elements"][0]) for p in EXPORT["paths"]}
    assert len(findings) == len(starts) == 15
    assert all(f.source == "kubehound" and f.rule_id == "kubehound-critical-path" and f.category == "attack-path"
               and f.cloud == "kubernetes" and not f.public and "kubehound" in f.tags for f in findings)
    # an endpoint or a container is a foothold; an identity has to be held already
    assert {f.severity for f in findings if f.resource.startswith(("container ", "endpoint ", "port "))} == {Severity.HIGH}
    assert {f.severity for f in findings if f.resource.startswith("service account ")} == {Severity.MEDIUM}

    dns = _find(findings, "endpoint kube-system/kube-dns port 9153 (service)")
    assert dns.title == ("KubeHound: endpoint kube-system/kube-dns port 9153 (service) reaches role system:coredns "
                         "(binding system:coredns) in 3 steps")
    assert dns.description.splitlines() == [
        "1. endpoint kube-system/kube-dns port 9153 (service) -> container coredns of pod "
        "kube-system/coredns-559f6c778d-wb64k: ENDPOINT_EXPLOIT (ATT&CK T1210)",
        "2. container coredns of pod kube-system/coredns-559f6c778d-wb64k -> service account kube-system/coredns: "
        "IDENTITY_ASSUME (ATT&CK T1078)",
        "3. service account kube-system/coredns -> role system:coredns (binding system:coredns): "
        "PERMISSION_DISCOVER (ATT&CK T1069)"]
    assert dns.references[0] == "https://kubehound.io/reference/attacks/ENDPOINT_EXPLOIT/"
    assert dns.raw["attacks"] == ["ENDPOINT_EXPLOIT", "IDENTITY_ASSUME", "PERMISSION_DISCOVER"]
    assert dns.raw["attack_techniques"] == ["T1069", "T1078", "T1210"] and dns.raw["cluster"] == "kind-aisec"
    assert dns.location == ("kind-aisec: k8s-svc:kube-system/kube-dns -> pod:kube-system/coredns-559f6c778d-wb64k -> "
                            "sa:kube-system/coredns")
    proxy = _find(findings, "container kube-proxy of pod kube-system/kube-proxy-lw6f4")
    assert "(and 1 other critical asset)" in proxy.title and len(proxy.raw["critical_assets"]) == 2
    # a container port is not a Service: no aisec service node is made up for it
    port = _find(findings, "port 2381 of kube-system/etcd-aisec-control-plane (node IP)")
    assert port.raw["path"] == ["pod:kube-system/etcd-aisec-control-plane", "node:cluster"]


def test_vertices_as_aisec_graph_nodes():
    def v(label, **props):
        return {"label": label, "properties": props}

    assert kubehound.node_id(v("Pod", namespace="shop", name="debug")) == "pod:shop/debug"
    assert kubehound.node_id(v("Container", namespace="shop", name="shell", pod="debug")) == "pod:shop/debug"
    assert kubehound.node_id(v("Identity", namespace="shop", name="storefront", type="ServiceAccount")) == "sa:shop/storefront"
    assert kubehound.node_id(v("Identity", namespace="", name="system:masters", type="Group")) is None
    assert kubehound.node_id(v("Endpoint", namespace="shop", name="x", serviceEndpoint="storefront", exposure=3)) == \
        "k8s-svc:shop/storefront"
    assert kubehound.node_id(v("Endpoint", namespace="shop", name="x", serviceEndpoint="http", exposure=1)) is None
    assert kubehound.node_id(v("Node", name="worker-1")) == "node:cluster"
    assert kubehound.node_id(v("PermissionSet", name="r::b", role="r")) is None and kubehound.node_id(v("Volume", name="x")) is None
    # the graph itself stores each property as a list of one: same result as the exporter's plain values
    raw = copy.deepcopy(EXPORT)
    for path in raw["paths"]:
        for e in path["elements"]:
            e["properties"] = {k: [val] for k, val in e["properties"].items()}
    assert [f.title for f in kubehound.parse(raw)] == [f.title for f in kubehound.parse(EXPORT)]
    assert kubehound.parse({"format": "kubehound-paths", "paths": [{"elements": []}, {"elements": [v("Pod", name="x")]}]}) == []


def test_kubehound_steps_are_edges_of_aisecs_own_graph():
    """Two tools, one cluster: the container escapes and token moves KubeHound found are in aisec's graph too."""
    g = build_graph(INVENTORY)
    edges = {(e.src, e.dst): e.technique for e in g.edges}
    steps = set()
    for f in kubehound.parse(EXPORT):
        steps |= set(zip(f.raw["path"], f.raw["path"][1:]))
    shared = steps & set(edges)
    escape = ("pod:kube-system/calico-node-kwpmt", "node:cluster")      # CE_MODULE_LOAD / CE_PRIV_MOUNT for KubeHound
    token = ("pod:kube-system/coredns-559f6c778d-wb64k", "sa:kube-system/coredns")   # IDENTITY_ASSUME
    assert {escape, token} <= shared
    assert "container escape" in edges[escape] and "service account token" in edges[token]
    assert len(shared) >= 6
    # a KubeHound path that goes through the nodes of an aisec path, in order, confirms it
    calico = next(p["elements"] for p in EXPORT["paths"]
                  if kubehound.mapped(p["elements"])[:2] == list(escape))
    assert kubehound.confirms(calico, ["internet", *escape])
    assert not kubehound.confirms(calico, ["internet", "node:cluster", escape[0]])       # wrong order
    assert not kubehound.confirms(calico, ["internet", "pod:shop/storefront", "node:cluster"])
    assert not kubehound.confirms(calico, ["internet", "admin"])                          # nothing to compare


def test_read_by_aisec_run(tmp_path):
    assert {f.source for f in ingest.load_file(FIX / "critical-paths.json")} == {"kubehound"}
    script = runpy.run_path(str(ROOT / "scripts" / "kubehound_export.py"))
    # the exporter keeps the shortest path of each (start, critical asset) pair and drops the store's own ids
    long = [{"label": "Pod", "properties": {"name": ["a"], "namespace": ["n"], "storeID": ["1"]}},
            {"label": "X", "properties": {}}, {"label": "Pod", "properties": {"name": ["b"], "namespace": ["n"]}},
            {"label": "Y", "properties": {}}, {"label": "PermissionSet", "properties": {"name": ["admin"], "runID": ["r"]}}]
    short = [long[0], {"label": "Z", "properties": {}}, long[4]]
    flat = [[script["flat"](e) for e in p] for p in (long, short)]
    assert flat[0][0] == {"label": "Pod", "properties": {"name": "a", "namespace": "n"}}
    kept = script["shortest"](flat)
    assert len(kept) == 1 and [e["label"] for e in kept[0]] == ["Pod", "Z", "PermissionSet"]
    assert script["plain"]({"a": (1, 2)}) == {"a": [1, 2]}
