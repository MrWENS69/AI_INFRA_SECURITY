"""AI workloads in a Kubernetes inventory (aisec.ai.workloads, aisec.ingest.k8s_ai)."""
import copy
import json
import os
from pathlib import Path

import pytest

from aisec import ingest
from aisec.ai.workloads import classify, repository
from aisec.core.models import Severity
from aisec.ingest import k8s_ai
from aisec.paths import build_graph
from aisec.remediations.proposals import RemediationAgent

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "k8s-inventory.json"


@pytest.mark.parametrize("image,repo,key", [
    ("rayproject/ray:2.40.0", "rayproject/ray", "ray"),
    ("docker.io/rayproject/ray-ml:2.9.0-gpu", "rayproject/ray-ml", "ray"),
    ("quay.io/jupyter/scipy-notebook:2024-12-09", "jupyter/scipy-notebook", "jupyter"),
    ("kubeflownotebookswg/jupyter-scipy:v1.9.0", "kubeflownotebookswg/jupyter-scipy", "jupyter"),
    ("ghcr.io/mlflow/mlflow:v2.18.0@sha256:" + "a" * 64, "mlflow/mlflow", "mlflow"),
    ("bitnami/mlflow:2.18.0", "bitnami/mlflow", "mlflow"),
    ("ollama/ollama:0.5.4", "ollama/ollama", "ollama"),
    ("vllm/vllm-openai:v0.6.4", "vllm/vllm-openai", "vllm"),
    ("ghcr.io/huggingface/text-generation-inference:3.0", "huggingface/text-generation-inference", "tgi"),
    ("nvcr.io/nvidia/tritonserver:24.11-py3", "nvidia/tritonserver", "triton"),
    ("ghcr.io/ggml-org/llama.cpp:server", "ggml-org/llama.cpp", "llama.cpp"),
    ("qdrant/qdrant:v1.12.4", "qdrant/qdrant", "qdrant"),
    ("cr.weaviate.io/semitechnologies/weaviate:1.27.0", "semitechnologies/weaviate", "weaviate"),
    ("registry.example.com:5000/milvusdb/milvus:v2.4.15", "milvusdb/milvus", "milvus"),
])
def test_recognized_images(image, repo, key):
    assert repository(image) == repo
    assert classify({"images": [image]}).key == key


@pytest.mark.parametrize("image", ["nginx:1.27", "library/python:3.13-slim", "jenkins/jenkins:2.479",
                                   "example/rayban-shop:1.0", "example/ollama-ui-docs:1"])
def test_other_images_are_not_ai(image):
    assert classify({"images": [image]}) is None


def test_gpu_request_alone():
    assert classify({"images": ["example/trainer:1"], "gpu": 2}).risk == "gpu"


def _with(inv, ns, name, image, service_type=None, ingress="", gpu=0):
    inv["pods"].append({"namespace": ns, "name": name, "labels": {"app": name}, "service_account": "default",
                        "automount": False, "node": "", "privileged": False, "host_path": False, "host_pid": False,
                        "host_network": False, "token_mounted": False, "images": [image], "gpu": gpu})
    if service_type:
        inv["services"].append({"namespace": ns, "name": name, "type": service_type, "selector": {"app": name},
                                "ingress": ingress, "ports": [{"port": 80, "target_port": 80, "protocol": "TCP"}],
                                "exposed": service_type in ("LoadBalancer", "NodePort") or bool(ingress)})


@pytest.fixture
def inv():
    return json.loads(FIXTURE.read_text())


def test_exposure_severities_and_fixes(inv, tmp_path):
    _with(inv, "ml", "ray-head", "rayproject/ray:2.40.0", "LoadBalancer")
    _with(inv, "ml", "registry", "ghcr.io/mlflow/mlflow:v2.18.0", "ClusterIP", ingress="mlflow")
    _with(inv, "ml", "ollama", "ollama/ollama:0.5.4", "NodePort")
    _with(inv, "ml", "vectors", "qdrant/qdrant:v1.12.4", "LoadBalancer")
    _with(inv, "ml", "trainer", "example/trainer:1", "LoadBalancer", gpu=1)
    _with(inv, "ml", "vllm", "vllm/vllm-openai:v0.6.4", "ClusterIP", gpu=1)  # private model server: no finding
    found = {f.resource: f for f in k8s_ai.parse(inv)}
    assert found["pod ml/ray-head"].severity == Severity.CRITICAL
    assert found["pod ml/ray-head"].rule_id == "k8s-ai-code-exec-exposed"
    assert found["pod ml/registry"].severity == Severity.CRITICAL and "ingress mlflow" in found["pod ml/registry"].title
    assert found["pod ml/ollama"].severity == Severity.HIGH
    assert found["pod ml/vectors"].rule_id == "k8s-ai-vector-db-exposed"
    assert found["pod ml/trainer"].severity == Severity.MEDIUM
    assert "pod ml/vllm" not in found
    assert all(f.source == "recon-k8s" and f.public for f in found.values())
    # the LoadBalancer gets the automatic ClusterIP plan, the Ingress (no API fix) the catalog entry
    agent = RemediationAgent()
    ray = agent.propose(found["pod ml/ray-head"])
    assert ray.policy_kind == "kubernetes" and '"service-cluster-ip"' in ray.policy and '"ray-head"' in ray.policy
    mlflow = agent.propose(found["pod ml/registry"])
    assert mlflow.policy_kind == "process" and "NetworkPolicy" in mlflow.title
    (tmp_path / "inv.json").write_text(json.dumps(inv))  # the inventory format runs these checks too
    assert [f.rule_id for f in ingest.load_file(tmp_path / "inv.json")].count("k8s-ai-code-exec-exposed") == 1


def test_code_execution_makes_the_entry_free(inv):
    _with(inv, "ml", "ray-head", "rayproject/ray:2.40.0", "LoadBalancer")
    edge = next(e for e in build_graph(inv).edges if e.dst == "pod:ml/ray-head" and e.src.startswith("k8s-svc:"))
    assert edge.cost == 0 and "runs code for anyone" in edge.technique
    _with(inv, "ml", "web", "nginx:1.27", "LoadBalancer")
    web = next(e for e in build_graph(inv).edges if e.dst == "pod:ml/web" and e.src.startswith("k8s-svc:"))
    assert web.cost == 1  # an ordinary application needs a bug first


def test_internal_code_execution_needs_isolation(inv):
    _with(inv, "ml", "notebook", "quay.io/jupyter/scipy-notebook:2024-12-09")
    assert [f.rule_id for f in k8s_ai.parse(inv)] == ["k8s-ai-code-exec-unisolated"]
    isolated = copy.deepcopy(inv)
    isolated["network_policy_enforcer"] = "calico"
    isolated["network_policies"].append({"namespace": "ml", "name": "notebook-clients", "policy_types": ["Ingress"],
                                         "pod_selector": {"matchLabels": {"app": "notebook"}},
                                         "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "client"}}}]}],
                                         "egress": []})
    assert k8s_ai.parse(isolated) == []
    declared_only = copy.deepcopy(isolated)
    declared_only["network_policy_enforcer"] = ""  # policies nobody enforces isolate nothing
    assert len(k8s_ai.parse(declared_only)) == 1


def test_no_ai_workload_no_finding(inv):
    assert k8s_ai.parse(inv) == []


def test_recon_counts_gpus():
    from aisec.collectors.kubernetes.recon import _gpus

    assert _gpus([{"resources": {"limits": {"nvidia.com/gpu": "2", "cpu": "4"}}},
                  {"resources": {"requests": {"amd.com/gpu": 1}}}, {"name": "sidecar"}]) == 3


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_ai_workloads_on_the_lab_api_server():
    from aisec.collectors.kubernetes.recon import K8sRecon

    inv = K8sRecon(kubeconfig=os.environ["AISEC_K8S_KUBECONFIG"]).collect()
    vllm = next(p for p in inv["pods"] if (p["namespace"], p["name"]) == ("ml", "vllm"))
    assert vllm["gpu"] == 1
    found = {(f.resource, f.rule_id) for f in k8s_ai.parse(inv)}
    assert found == {("pod ml/ray-head", "k8s-ai-code-exec-exposed"), ("pod ml/notebook", "k8s-ai-code-exec-unisolated"),
                     # how vLLM and Jupyter are started (#165)
                     ("pod ml/vllm", "k8s-ai-trust-remote-code"), ("pod ml/vllm", "k8s-ai-model-api-without-key"),
                     ("pod ml/notebook", "k8s-ai-jupyter-without-token")}
