"""Quarantine of a pod after a runtime (Falco) alert: plan, proposal, executor, rollback."""
import dataclasses
import json
import os
from pathlib import Path

import pytest

from aisec import ingest
from aisec.core.kb import KnowledgeBase
from aisec.ingest.falco import link_kubernetes
from aisec.paths import quarantine_plan
from aisec.remediations.custodian import ExecutionRefused
from aisec.remediations.kubernetes import QUARANTINE_LABEL, KubernetesExecutor, quarantine_value
from aisec.remediations.proposals import RemediationAgent

FIX = Path(__file__).resolve().parent / "fixtures"


def _alerts(pod="ci/builder"):
    alerts = ingest.load_file(FIX / "falco" / "k8s-events.jsonl")
    return [dataclasses.replace(a, resource=f"k8s pod {pod}", raw=dict(a.raw)) for a in alerts]


def _inventory(**changes):
    return {**json.loads((FIX / "k8s-inventory.json").read_text()), **changes}


def test_alerts_are_linked_to_the_cluster_of_the_pod():
    alerts = _alerts() + _alerts("ci/unknown-pod")
    assert link_kubernetes(alerts, [_inventory()]) == 3
    linked = alerts[0].raw["k8s"]
    assert linked == {"cluster": "lab-apiserver:16443", "namespace": "ci", "pod": "builder", "enforcer": "Calico"}
    assert "k8s" not in alerts[-1].raw                               # not in any inventory: no plan
    twice = _alerts()
    assert link_kubernetes(twice, [_inventory(), _inventory(cluster="other:6443")]) == 0   # ambiguous


def test_one_quarantine_proposal_per_pod(tmp_path):
    alerts = _alerts()
    link_kubernetes(alerts, [_inventory()])
    proposals = [RemediationAgent().propose(a) for a in alerts]
    for p in proposals:
        p.status = "pending-approval"                                   # as RemediationAgent.run sets it
    assert {p.policy_kind for p in proposals} == {"kubernetes"}
    plan = json.loads(proposals[0].policy)
    assert plan["operations"] == [{"op": "quarantine-pod", "namespace": "ci", "name": "builder"}]
    assert plan["rollback"] == [{"op": "release-pod", "namespace": "ci", "name": "builder"}]
    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_findings(kb.start_run({"falco"}), alerts)
    ids = {kb.save_proposal(1, p) for p in proposals}
    assert len(ids) == 1                                              # three alerts, one approval


def test_no_plan_without_an_enforcing_cni():
    alerts = _alerts()
    link_kubernetes(alerts, [_inventory(network_policy_enforcer="")])
    assert quarantine_plan(alerts[0]) is None
    assert RemediationAgent().propose(alerts[0]).policy_kind == "process"   # the incident-response checklist


class _Resp:
    def __init__(self, data=None, status=200):
        self.data, self.status_code = data, status

    def json(self):
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class _Recon:
    server, verify = "https://lab-apiserver:16443", True

    def __init__(self, objects):
        self.objects, self.calls = objects, []
        recon = self

        class Session:
            def get(self, url, **kw):
                path = url[len(recon.server):]
                return _Resp(recon.objects[path]) if path in recon.objects else _Resp(None, 404)

            def request(self, method, url, **kw):
                recon.calls.append((method, url[len(recon.server):], kw.get("params"), json.loads(kw["data"])))
                return _Resp({})

        self.session = Session()


def test_quarantine_dry_run_and_leaks():
    pod = {"metadata": {"name": "builder", "resourceVersion": "7", "labels": {"app": "builder"}}}
    nps = "/apis/networking.k8s.io/v1/namespaces/ci/networkpolicies"
    recon = _Recon({"/api/v1/namespaces/ci/pods/builder": pod, nps: {"items": []}})
    out = KubernetesExecutor(None, recon)._run({"op": "quarantine-pod", "namespace": "ci", "name": "builder"}, True)
    assert out.startswith("deny-all NetworkPolicy created; pod labels replaced")
    (m1, p1, q1, policy), (m2, p2, q2, patch) = recon.calls
    assert (m1, p1, q1) == ("POST", nps, {"dryRun": "All"}) and policy["spec"]["policyTypes"] == ["Ingress", "Egress"]
    assert "ingress" not in policy["spec"] and "egress" not in policy["spec"]          # deny all
    assert (m2, q2) == ("PATCH", {"dryRun": "All"})
    assert patch["metadata"]["labels"] == {"app": None, QUARANTINE_LABEL: "builder"}
    assert json.loads(patch["metadata"]["annotations"]["aisec.io/original-labels"]) == {"app": "builder"}
    assert patch["metadata"]["resourceVersion"] == "7"                                  # conditional

    # applied: policy and label in place, but an allow-all policy of the namespace still lets traffic in
    pod["metadata"]["labels"] = {QUARANTINE_LABEL: "builder"}
    recon.objects[nps] = {"items": [
        {"metadata": {"name": "aisec-quarantine-builder"}, "spec": {"podSelector": {"matchLabels": {
            QUARANTINE_LABEL: "builder"}}, "policyTypes": ["Ingress", "Egress"]}},
        {"metadata": {"name": "allow-same-namespace"}, "spec": {"podSelector": {}, "ingress": [{"from": [
            {"podSelector": {}}]}]}},
        {"metadata": {"name": "builder-egress"}, "spec": {"podSelector": {"matchLabels": {"app": "builder"}},
                                                          "policyTypes": ["Egress"], "egress": [{}]}}]}
    assert KubernetesExecutor(None, recon).quarantine_leaks("ci", "builder") == [
        "NetworkPolicy allow-same-namespace still allows ingress to the pod"]          # builder-egress no longer selects it
    assert quarantine_value("x" * 80).startswith("p-") and len(quarantine_value("x" * 80)) <= 63


def test_rollback_needs_a_plan_with_one(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    alerts = _alerts()
    link_kubernetes(alerts, [_inventory()])
    kb.record_findings(kb.start_run({"falco"}), alerts)
    pid = kb.save_proposal(1, RemediationAgent().propose(alerts[0]))

    class Elsewhere(_Recon):
        server = "https://prod:6443"

    with pytest.raises(ExecutionRefused, match="computed for cluster"):
        KubernetesExecutor(kb, Elsewhere({})).rollback(pid)
    with pytest.raises(ExecutionRefused, match="approve it first"):
        KubernetesExecutor(kb, _Recon({})).apply(pid, execute=True)


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_quarantine_loop_on_the_lab(tmp_path):
    """Real API server: quarantine shop/storefront (an egress policy selects it by app label: it must stop doing so),
    dry-run first, approval, verification; then a namespace-wide allow policy makes it unverified; rollback."""
    from aisec.collectors.kubernetes.recon import K8sRecon

    recon = K8sRecon(kubeconfig=os.environ["AISEC_K8S_KUBECONFIG"])
    pod_url = f"{recon.server}/api/v1/namespaces/shop/pods/storefront"
    nps = f"{recon.server}/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies"
    kb = KnowledgeBase(tmp_path / "kb.db")
    executor = KubernetesExecutor(kb, recon)
    alerts = _alerts("shop/storefront")
    assert link_kubernetes(alerts, [recon.collect()]) == len(alerts)
    kb.record_findings(kb.start_run({"falco"}), alerts)
    pid = kb.save_proposal(1, RemediationAgent().propose(alerts[0]))
    original = recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"]
    try:
        dry = executor.apply(pid)["dryrun"][0]
        assert dry.startswith("deny-all NetworkPolicy created; pod labels replaced")
        assert recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"] == original  # dry-run only
        kb.decide(pid, approve=True, who="test")
        result = executor.apply(pid, execute=True)
        assert result["status"] == "applied-verified" and result["leaks"] == []
        labels = recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"]
        assert labels == {QUARANTINE_LABEL: "storefront"}
        recon.session.post(nps, verify=recon.verify, json={
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "allow-all-test"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}})
        assert executor.quarantine_leaks("shop", "storefront") == [
            "NetworkPolicy allow-all-test still allows ingress to the pod"]
        assert executor.rollback(pid)["dryrun"] == ["pod labels restored; quarantine NetworkPolicy deleted"]
        assert executor.rollback(pid, execute=True)["executed"]
        assert recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"] == original
        assert recon.session.get(f"{nps}/aisec-quarantine-storefront", verify=recon.verify).status_code == 404
        assert kb.get_proposal(pid)["status"] == "rolled-back"
    finally:
        recon.session.delete(f"{nps}/allow-all-test", verify=recon.verify)
        recon.session.delete(f"{nps}/aisec-quarantine-storefront", verify=recon.verify)
        current = recon.session.get(pod_url, verify=recon.verify).json()["metadata"]
        recon.session.patch(pod_url, verify=recon.verify, headers={"Content-Type": "application/merge-patch+json"},
                            data=json.dumps({"metadata": {"labels": {**{k: None for k in current.get("labels", {})},
                                                                     **original},
                                                          "annotations": {"aisec.io/original-labels": None}}}))


def test_cycle_with_inventory_and_alerts_proposes_one_quarantine(tmp_path):
    from aisec.orchestrator import Config, Orchestrator

    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"))
    kb = KnowledgeBase(cfg.kb_path)
    Orchestrator(cfg, kb=kb).run_cycle([FIX / "k8s-inventory.json", FIX / "falco" / "k8s-events.jsonl"])
    quarantines = [p for p in kb.proposals() if p["policy_kind"] == "kubernetes"
                   and "quarantine-pod" in json.loads(p["data"])["policy"]]
    assert len(quarantines) == 1 and quarantines[0]["title"].startswith("Quarantine k8s pod ci/builder")
    assert len(json.loads(quarantines[0]["data"]).get("also_for", [])) == 2      # the other two alerts


# ---------------------------------------------------------------- the rollback command (#445)
def _proposed(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    alerts = _alerts()
    link_kubernetes(alerts, [_inventory()])
    kb.record_findings(kb.start_run({"falco"}), alerts)
    return kb, kb.save_proposal(1, RemediationAgent().propose(alerts[0]))


@pytest.mark.parametrize("status", ["proposed", "pending-approval", "approved", "rejected", "rolled-back"])
def test_only_a_fix_that_was_applied_is_rolled_back(tmp_path, status):
    """Reproduced first: on a fix that was only proposed, the rollback answered "not quarantined", sent nothing, and
    still set the fix to rolled-back and wrote it in the audit trail."""
    kb, pid = _proposed(tmp_path)
    kb.set_proposal_status(pid, status)
    recon = _Recon({})
    with pytest.raises(ExecutionRefused, match=f"is {status}: only a fix that was applied is rolled back"):
        KubernetesExecutor(kb, recon).rollback(pid, execute=True)
    assert recon.calls == [] and kb.get_proposal(pid)["status"] == status
    assert not [e for e in kb.events() if e["action"] == "kubernetes-rolled-back"]


@pytest.mark.parametrize("status", ["applied-verified", "applied-unverified"])
def test_a_fix_that_was_applied_is_rolled_back_as_before(tmp_path, status):
    kb, pid = _proposed(tmp_path)
    kb.set_proposal_status(pid, status)
    pod = {"metadata": {"name": "builder", "resourceVersion": "9", "labels": {QUARANTINE_LABEL: "builder"},
                        "annotations": {"aisec.io/original-labels": json.dumps({"app": "builder"})}}}
    recon = _Recon({"/api/v1/namespaces/ci/pods/builder": pod})
    executor = KubernetesExecutor(kb, recon)
    assert not executor.rollback(pid)["executed"] and kb.get_proposal(pid)["status"] == status     # the dry run
    assert executor.rollback(pid, execute=True)["executed"] and kb.get_proposal(pid)["status"] == "rolled-back"
    assert [e["action"] for e in kb.events() if e["action"] == "kubernetes-rolled-back"] == ["kubernetes-rolled-back"]


def test_the_rollback_command_says_what_went_wrong_in_one_line(tmp_path, capsys, monkeypatch):
    """Reproduced first: a number that is not a fix, and a cluster that does not answer, ended in a traceback."""
    from conftest import closed_port

    from aisec.cli import main

    kb, pid = _proposed(tmp_path)
    kb.set_proposal_status(pid, "applied-verified")
    path = str(tmp_path / "kb.db")

    assert main(["approvals", "rollback", "999", "--kb", path, "--api", "http://127.0.0.1:9"]) == 2
    said = capsys.readouterr()
    assert said.out == "" and said.err.startswith("no proposal 999 in the knowledge base") and "Traceback" not in said.err

    # the cluster of the plan, which does not answer: a port of this machine where nothing listens
    with closed_port() as port:
        data = json.loads(kb.db.execute("SELECT data FROM proposals WHERE id = ?", (pid,)).fetchone()["data"])
        data["policy"] = json.dumps({**json.loads(data["policy"]), "cluster": f"127.0.0.1:{port}"})
        kb.db.execute("UPDATE proposals SET data = ? WHERE id = ?", (json.dumps(data), pid))
        kb.db.commit()
        api = f"http://127.0.0.1:{port}"
        for extra, after in (([], "Nothing was changed: it was a dry run."),
                             (["--execute"], "It may have failed after changing something")):
            assert main(["approvals", "rollback", str(pid), "--kb", path, "--api", api, *extra]) == 2
            said = capsys.readouterr()
            assert said.out == "" and said.err.startswith("the fix was not rolled back, the cluster failed: ")
            assert after in said.err and "Traceback" not in said.err and said.err.count("\n") == 1
        assert kb.get_proposal(pid)["status"] == "applied-verified"

        # a fix that was not applied: refused, exit code 1, as `apply` refuses
        kb.set_proposal_status(pid, "approved")
        assert main(["approvals", "rollback", str(pid), "--kb", path, "--api", api, "--execute"]) == 1
        assert "only a fix that was applied is rolled back" in capsys.readouterr().err
        kb.set_proposal_status(pid, "applied-verified")

    # a kubeconfig that is not there
    assert main(["approvals", "rollback", str(pid), "--kb", path, "--kubeconfig", str(tmp_path / "none.yaml")]) == 2
    said = capsys.readouterr()
    assert said.err.rstrip().endswith("nothing was run") and "Traceback" not in said.err


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_a_quarantine_is_rolled_back_from_the_dashboard_on_the_lab(tmp_path):
    """Real API server (#436): the quarantine of shop/storefront is applied by the executor, then undone from the
    page of the fix, with what `aisec dashboard --apply` gives the page: the function of `aisec approvals rollback`."""
    import argparse
    import http.client
    import threading
    from urllib.parse import urlencode

    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.commands.loop import page_applier, page_roller
    from aisec.exports import dashboard

    kubeconfig = os.environ["AISEC_K8S_KUBECONFIG"]
    recon = K8sRecon(kubeconfig=kubeconfig)
    pod_url = f"{recon.server}/api/v1/namespaces/shop/pods/storefront"
    nps = f"{recon.server}/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies"
    path = tmp_path / "kb.db"
    kb = KnowledgeBase(path)
    alerts = _alerts("shop/storefront")
    assert link_kubernetes(alerts, [recon.collect()]) == len(alerts)
    run = kb.start_run({"falco"})
    kb.record_findings(run, alerts)
    pid = kb.save_proposal(run, RemediationAgent().propose(alerts[0]))
    original = recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"]
    args = argparse.Namespace(kb=str(path), out=str(tmp_path / "out"), region=None, kubeconfig=kubeconfig, api=None,
                              context=None)
    httpd = dashboard.server(path, port=0, apply=page_applier(args), rollback=page_roller(args))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def post(action: str, **fields) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        try:
            conn.request("POST", f"/proposal/{pid}/{action}", urlencode({"by": "wens", "key": httpd.decision_key} | fields),
                         {"Content-Type": "application/x-www-form-urlencoded"})
            answer = conn.getresponse()
            return answer.status, answer.read().decode("utf-8")
        finally:
            conn.close()

    try:
        # a fix that was not applied yet is not rolled back, from the page either
        status, body = post("rollback", confirm=str(pid))
        assert status == 409 and "only a fix that was applied is rolled back" in body
        kb.decide(pid, approve=True, who="test")
        assert KubernetesExecutor(kb, recon).apply(pid, execute=True)["status"] == "applied-verified"
        assert recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"] == {QUARANTINE_LABEL: "storefront"}
        # its dry run changes nothing on the cluster
        assert post("rollback-dry-run")[0] == 303
        assert recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"] == {QUARANTINE_LABEL: "storefront"}
        assert post("rollback")[0] == 400                                   # the number of the fix is asked for
        assert post("rollback", confirm=str(pid))[0] == 303
        assert recon.session.get(pod_url, verify=recon.verify).json()["metadata"]["labels"] == original
        assert recon.session.get(f"{nps}/aisec-quarantine-storefront", verify=recon.verify).status_code == 404
        assert kb.get_proposal(pid)["status"] == "rolled-back"
        said = [(e["action"], json.loads(e["detail"]).get("by")) for e in kb.events() if "roll" in e["action"]]
        assert said == [("kubernetes-rollback-dryrun", None), ("kubernetes-rollback-dryrun", None),
                        ("kubernetes-rolled-back", "wens")]
    finally:
        httpd.shutdown()
        httpd.server_close()
        recon.session.delete(f"{nps}/aisec-quarantine-storefront", verify=recon.verify)
        current = recon.session.get(pod_url, verify=recon.verify).json()["metadata"]
        if current.get("labels") != original:
            recon.session.patch(pod_url, verify=recon.verify, headers={"Content-Type": "application/merge-patch+json"},
                                data=json.dumps({"metadata": {"labels": {**{k: None for k in current.get("labels", {})},
                                                                         **original},
                                                              "annotations": {"aisec.io/original-labels": None}}}))
