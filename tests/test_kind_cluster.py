"""The Kubernetes lab scenario on a real cluster: kind with Calico, in CI (#82, kubernetes-deploy.yml).

The API-server-only lab evaluates NetworkPolicies and admission without enforcing them. On kind with Calico the
same scenario runs with a real CNI, real kubelets and Pod Security admission: what aisec reports must not change.
"""
import os

import pytest

from aisec.collectors.kubernetes.recon import K8sRecon
from aisec.ingest import k8s_ai
from aisec.paths import build_graph, inventory_findings
from aisec.redteam.validate import K8sLab

KUBECONFIG = os.getenv("AISEC_KIND_KUBECONFIG")
pytestmark = pytest.mark.skipif(not KUBECONFIG, reason="set AISEC_KIND_KUBECONFIG (kind with Calico and the scenario)")


@pytest.fixture(scope="module")
def inv():
    return K8sRecon(kubeconfig=KUBECONFIG).collect()


def test_recon_sees_the_real_cni(inv):
    assert inv["network_policy_enforcer"] == "Calico"  # detected from the running calico-node DaemonSet


def test_network_policy_cuts_the_isolated_admin_pod(inv):
    edges = {(e.src, e.dst) for e in build_graph(inv).edges}
    assert ("internet", "k8s-svc:shop/admin-ui") in edges
    assert ("k8s-svc:shop/admin-ui", "pod:shop/admin") not in edges  # ingress only from pods of its namespace
    targets = {f.resource for f in inventory_findings(inv)}
    assert any("cluster-admin" in t or "admin" in t for t in targets)


def test_exposed_ai_workloads_are_found(inv):
    rules = {f.rule_id for f in k8s_ai.parse(inv)}
    assert any(r.startswith("k8s-ai-code-exec") for r in rules)  # the Ray head behind a LoadBalancer
    # how vLLM and Jupyter are started in the ml namespace (#165)
    assert {"k8s-ai-trust-remote-code", "k8s-ai-model-api-without-key", "k8s-ai-jupyter-without-token"} <= rules


def test_admission_and_rbac_are_decided_by_the_real_api_server():
    lab = K8sLab(kubeconfig=KUBECONFIG)
    assert lab.can("ci/ci-bot", "*", "*", group="*") and not lab.can("shop/storefront", "list", "nodes")
    admitted, why = lab.dry_run_escape_pod("ci/ci-bot", "jobs")  # Pod Security "baseline" enforced in jobs
    assert not admitted and "PodSecurity" in why
