"""KubeHound paths (exported from a real run on the kind lab cluster of the CI) -> findings, and how they line up
with aisec's own graph of the same cluster."""
import copy
import json
import runpy
from pathlib import Path

from aisec import ingest
from aisec.core.models import Severity
from aisec.ingest import kubehound
from aisec.paths import annotate, build_graph, inventory_findings

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "kubehound"
EXPORT = json.loads((FIX / "critical-paths.json").read_text())
INVENTORY = json.loads((FIX / "kind-k8s-inventory.json").read_text())   # aisec recon k8s on the same cluster, same run
STOREFRONT_TO_NODE = ["internet", "k8s-svc:shop/storefront", "pod:shop/storefront", "sa:shop/storefront",
                      "pod:shop/debug", "node:cluster"]


def _find(findings, start):
    return next(f for f in findings if f.resource == start)


def test_one_finding_per_starting_point():
    assert kubehound.detect(EXPORT) and not kubehound.detect({"format": "aisec-inventory"})
    findings = kubehound.parse(EXPORT)
    assert len(findings) == len({f.resource + f.location for f in findings}) == 23
    assert all(f.source == "kubehound" and f.rule_id == "kubehound-critical-path" and f.category == "attack-path"
               and f.cloud == "kubernetes" and not f.public and "kubehound" in f.tags for f in findings)
    # an endpoint or a container is a foothold; an identity has to be held already; a kube-system one is the cluster's
    assert {f.severity for f in findings if f.resource.startswith(("container ", "endpoint ", "port "))} == {Severity.HIGH}
    assert _find(findings, "service account ci/ci-bot").severity == Severity.MEDIUM
    assert _find(findings, "service account kube-system/bootstrap-signer").severity == Severity.LOW
    # a built-in identity with its default role is true on every cluster: left out
    starts = {kubehound.describe(p["elements"][0]) for p in EXPORT["paths"]}
    assert "group system:masters" in starts and "group system:authenticated" in starts
    assert not any(f.resource.startswith(("group system:", "user system:")) for f in findings)

    ci = _find(findings, "service account ci/ci-bot")
    assert ci.title == "KubeHound: service account ci/ci-bot reaches role cluster-admin (binding ci-bot-admin) in 1 step"
    assert ci.description == ("1. service account ci/ci-bot -> role cluster-admin (binding ci-bot-admin): "
                              "PERMISSION_DISCOVER (ATT&CK T1069)")
    web = _find(findings, "endpoint shop/storefront port 8080 (service)")
    assert web.location == "kind-aisec: " + " -> ".join(STOREFRONT_TO_NODE[1:])
    assert web.raw["attacks"][:5] == ["ENDPOINT_EXPLOIT", "IDENTITY_ASSUME", "PERMISSION_DISCOVER", "POD_EXEC",
                                      "CONTAINER_ATTACH"]
    assert "T1210" in web.raw["attack_techniques"] and web.raw["cluster"] == "kind-aisec"
    assert web.references[0] == "https://kubehound.io/reference/attacks/ENDPOINT_EXPLOIT/"
    steps = web.description.splitlines()
    assert steps[0] == ("1. endpoint shop/storefront port 8080 (service) -> container web of pod shop/storefront: "
                        "ENDPOINT_EXPLOIT (ATT&CK T1210)")
    assert "role secret-reader in shop (binding storefront-secrets) -> pod shop/debug: POD_EXEC" in steps[3]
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
    # a built-in group bound to something that is not its default role is not expected: kept
    odd = [v("Identity", name="system:authenticated", type="Group"), v("PERMISSION_DISCOVER"),
           v("PermissionSet", name="cluster-admin::everyone", role="cluster-admin", roleBinding="everyone")]
    [finding] = kubehound.parse({"format": "kubehound-paths", "paths": [{"elements": odd}]})
    assert finding.resource == "group system:authenticated" and "cluster-admin (binding everyone)" in finding.title


def test_two_tools_one_cluster():
    """The same kind cluster, seen by KubeHound and by aisec: the path aisec finds from the storefront Service to
    the node through the privileged debug pod is one KubeHound found on its own."""
    g = build_graph(INVENTORY)
    mine = {tuple(p.nodes) for p in g.paths()}
    assert tuple(STOREFRONT_TO_NODE) in mine
    confirmed = [p["elements"] for p in EXPORT["paths"] if kubehound.confirms(p["elements"], STOREFRONT_TO_NODE)]
    assert confirmed
    attacks = [e["label"] for e in confirmed[0][1::2]]
    assert attacks[:6] == ["ENDPOINT_EXPLOIT", "IDENTITY_ASSUME", "PERMISSION_DISCOVER", "POD_EXEC", "CONTAINER_ATTACH",
                           "CE_MODULE_LOAD"]   # exposed service, mounted token, exec rights, privileged pod, escape
    # step by step, KubeHound's moves between pods, service accounts and the node are edges of aisec's graph
    edges = {(e.src, e.dst): e.technique for e in g.edges}
    steps = set()
    for f in kubehound.parse(EXPORT):
        steps |= set(zip(f.raw["path"], f.raw["path"][1:]))
    shared = steps & set(edges)
    assert {("k8s-svc:shop/storefront", "pod:shop/storefront"), ("pod:shop/storefront", "sa:shop/storefront"),
            ("sa:shop/storefront", "pod:shop/debug"), ("pod:shop/debug", "node:cluster")} <= shared
    assert "container escape" in edges[("pod:shop/debug", "node:cluster")] and len(shared) >= 10
    # what cannot be confirmed is not: a path that ends on a secret (no such vertex in KubeHound), another order,
    # a pod KubeHound did not see (the CI builder is not running on this cluster)
    to_secret = STOREFRONT_TO_NODE[:4] + ["secret:k8s/shop/payment-api-key"]
    assert tuple(to_secret) in mine and not any(kubehound.confirms(p["elements"], to_secret) for p in EXPORT["paths"])
    assert not kubehound.confirms(confirmed[0], ["internet", "node:cluster", "pod:shop/debug"])
    builder = ["internet", "k8s-svc:ci/builder-ui", "pod:ci/builder", "sa:ci/ci-bot"]
    assert not any(kubehound.confirms(p["elements"], builder) for p in EXPORT["paths"])
    assert not kubehound.confirms(confirmed[0], ["internet", "admin"])


def test_in_one_run_with_aisecs_inventory(tmp_path):
    assert {f.source for f in ingest.load_file(FIX / "critical-paths.json")} == {"kubehound"}
    findings = inventory_findings(INVENTORY) + kubehound.parse(EXPORT)
    assert annotate(findings) >= 3
    web = next(f for f in findings if f.resource == "endpoint shop/storefront port 8080 (service)")
    assert "attack-path" in web.tags and any("node" in p for p in web.raw["attack_paths"])   # on aisec's path to the node
    dns = next(f for f in findings if f.resource.startswith("endpoint kube-system/kube-dns"))
    assert "attack_paths" not in dns.raw                                                    # aisec has no path there


def test_exporter_keeps_the_shortest_path_per_target():
    script = runpy.run_path(str(ROOT / "scripts" / "kubehound_export.py"))
    long = [{"label": "Pod", "properties": {"name": ["a"], "namespace": ["n"], "storeID": ["1"]}},
            {"label": "X", "properties": {}}, {"label": "Pod", "properties": {"name": ["b"], "namespace": ["n"]}},
            {"label": "Y", "properties": {}}, {"label": "PermissionSet", "properties": {"name": ["admin"], "runID": ["r"]}}]
    short = [long[0], {"label": "Z", "properties": {}}, long[4]]
    flat = [[script["flat"](e) for e in p] for p in (long, short)]
    assert flat[0][0] == {"label": "Pod", "properties": {"name": "a", "namespace": "n"}}   # the store's own ids are dropped
    kept = script["shortest"](flat)
    assert len(kept) == 1 and [e["label"] for e in kept[0]] == ["Pod", "Z", "PermissionSet"]
    assert script["plain"]({"a": (1, 2)}) == {"a": [1, 2]}
