"""KubeHound's moves on aisec's graph of the same cluster (both recorded on the kind lab cluster of the CI)."""
import copy
import json
from pathlib import Path

import pytest

from aisec.cli import main
from aisec.exports import bloodhound
from aisec.paths import build_graph, confirmed_by, inventory_findings
from aisec.paths.kubehound import COST, moves, overlay

FIX = Path(__file__).resolve().parent / "fixtures" / "kubehound"
EXPORT = json.loads((FIX / "critical-paths.json").read_text())
INVENTORY = json.loads((FIX / "kind-k8s-inventory.json").read_text())
ONLY_KUBEHOUND = [("sa:kube-system/bootstrap-signer", "sa:kube-system/attachdetach-controller"),
                  ("sa:kube-system/token-cleaner", "sa:kube-system/attachdetach-controller")]


def _edge(g, src, dst):
    return next(e for e in g.edges if (e.src, e.dst) == (src, dst))


def test_moves_between_mapped_vertices():
    found = moves(EXPORT)
    # a permission set between an identity and a pod is a step inside the move, not a node
    exec_ = found[("sa:shop/storefront", "pod:shop/debug")]
    assert exec_["attacks"] == [["PERMISSION_DISCOVER", "POD_EXEC"]] and "T1609" in exec_["techniques"]
    # a pod and its container are one node: attaching to the container is part of the escape
    escape = found[("pod:shop/debug", "node:cluster")]
    assert ["CE_MODULE_LOAD"] in escape["attacks"] and ["CONTAINER_ATTACH", "CE_MODULE_LOAD"] in escape["attacks"]
    assert all(src != dst for src, dst in found)
    assert moves({"paths": [{"elements": []}, {"elements": [{"label": "Pod"}]}]}) == {}


def test_confirmed_added_and_left_alone():
    plain = build_graph(INVENTORY)
    g = build_graph(INVENTORY, kubehound=EXPORT)
    seen = g.overlays["kubehound"]
    assert len(seen["confirmed"]) == 12 and seen["added"] == ONLY_KUBEHOUND and seen["outside"] == 0
    assert len(g.edges) == len(plain.edges) + 2 and set(g.nodes) == set(plain.nodes)   # no node is made up
    # aisec's own move, with what KubeHound calls it
    exec_ = _edge(g, "sa:shop/storefront", "pod:shop/debug")
    assert exec_.technique == "kubectl exec into the pod" and exec_.confirmed == "KubeHound: PERMISSION_DISCOVER, POD_EXEC"
    assert not exec_.origin and exec_.fix == "Remove create on pods/exec from shop/storefront"
    # a move only KubeHound found: an edge that says where it comes from
    added = _edge(g, *ONLY_KUBEHOUND[0])
    assert added.origin == "kubehound" and added.cost == COST and not added.confirmed
    assert added.technique == "KubeHound: PERMISSION_DISCOVER, TOKEN_BRUTEFORCE (ATT&CK T1069, T1528)"
    assert added.fix.endswith("https://kubehound.io/reference/attacks/TOKEN_BRUTEFORCE/")
    # moves KubeHound has nothing on stay as they are
    assert not _edge(g, "sa:ci/ci-bot", "admin").confirmed and not any(e.confirmed or e.origin for e in plain.edges)
    # a move to something aisec has no node for is left out and counted
    other = copy.deepcopy(EXPORT)
    for path in other["paths"]:
        for vertex in path["elements"][0::2]:
            if vertex["label"] == "Node":
                vertex["label"] = "Pod"
                vertex["properties"] = {"namespace": "elsewhere", "name": "ghost"}
    seen = build_graph(INVENTORY, kubehound=other).overlays["kubehound"]
    assert seen["outside"] >= 1 and ("pod:shop/debug", "pod:elsewhere/ghost") not in seen["added"]
    with pytest.raises(ValueError, match="kubehound-paths"):
        overlay(plain, {"format": "aisec-inventory"})


def test_a_path_every_move_of_which_kubehound_found():
    g = build_graph(INVENTORY, kubehound=EXPORT)
    by_target = {p.target: p for p in g.paths()}
    assert confirmed_by(by_target["node:cluster"]) == "KubeHound"
    assert confirmed_by(by_target["admin"]) == ""                    # the ci path: KubeHound has nothing on it
    assert confirmed_by(by_target["secret:k8s/shop/payment-api-key"]) == ""   # its last move is aisec's alone
    assert all(confirmed_by(p) == "" for p in build_graph(INVENTORY).paths())
    findings = {f.raw["path"][-1]: f for f in inventory_findings(INVENTORY, kubehound=EXPORT)}
    node = findings["node:cluster"]
    assert "confirmed-by-kubehound" in node.tags and node.raw["confirmed_by"] == "KubeHound"
    assert "kubectl exec into the pod [also found by KubeHound: PERMISSION_DISCOVER, POD_EXEC]" in node.description
    assert [e.get("confirmed", "") != "" for e in node.raw["edges"]] == [False, True, True, True, True]
    assert "confirmed-by-kubehound" not in findings["secret:k8s/shop/payment-api-key"].tags
    # without the export, findings are what they were
    plain = {f.raw["path"][-1]: f for f in inventory_findings(INVENTORY)}
    assert "also found by" not in plain["node:cluster"].description and "confirmed_by" not in plain["node:cluster"].raw
    assert plain["node:cluster"].fingerprint == node.fingerprint


def test_bloodhound_export_and_cli(tmp_path, capsys):
    payload = bloodhound.export([INVENTORY], kubehound=EXPORT)
    edges = payload["graph"]["edges"]
    found_by = [e for e in edges if e["properties"].get("found_by")]
    assert len(found_by) == 2 and all(e["properties"]["found_by"] == "kubehound" for e in found_by)
    assert sum(1 for e in edges if e["properties"].get("also_found_by")) == 12
    assert not any("found_by" in e["properties"] or "also_found_by" in e["properties"]
                   for e in bloodhound.export([INVENTORY])["graph"]["edges"])
    inv, kh, out = tmp_path / "k8s.json", tmp_path / "kh.json", tmp_path / "bh.json"
    inv.write_text(json.dumps(INVENTORY))
    kh.write_text(json.dumps(EXPORT))
    assert main(["paths", str(inv), "--kubehound", str(kh)]) == 0
    printed = capsys.readouterr().out
    assert "KubeHound: 12 of these moves found by KubeHound too, 2 move(s) only KubeHound found added" in printed
    assert "(5 steps, cost 5) - every move inside the cluster also found by KubeHound" in printed
    assert "kubectl exec into the pod  [KubeHound: PERMISSION_DISCOVER, POD_EXEC]" in printed
    assert main(["paths", str(inv)]) == 0
    assert "KubeHound" not in capsys.readouterr().out
    assert main(["paths", str(inv), "--kubehound", str(inv)]) == 2 and "not a kubehound-paths export" in capsys.readouterr().err
    assert main(["export", "bloodhound", str(inv), "--kubehound", str(kh), "--out", str(out)]) == 0
    assert sum(1 for e in json.loads(out.read_text())["graph"]["edges"] if e["properties"].get("found_by")) == 2
