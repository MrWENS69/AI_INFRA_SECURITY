"""How model servers and notebooks are started in the cluster (recon._ai_flags, ingest.k8s_ai flag findings)."""
import copy
import json
from pathlib import Path

import pytest

from aisec.collectors.kubernetes.recon import _ai_flags
from aisec.core.models import Severity
from aisec.ingest import k8s_ai

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "k8s-inventory.json"


@pytest.mark.parametrize("containers,flags", [
    ([{"image": "vllm/vllm-openai:v0.6.4", "args": ["--model", "org/m", "--trust-remote-code"]}],
     ["model-api-without-key", "trust-remote-code"]),
    ([{"image": "vllm/vllm-openai:v0.6.4", "args": ["--model", "org/m", "--api-key", "x"]}], []),
    ([{"image": "vllm/vllm-openai:v0.6.4", "env": [{"name": "VLLM_API_KEY", "valueFrom": {"secretKeyRef": {}}}]}],
     []),
    ([{"image": "python:3.12", "command": ["sh", "-c", "vllm serve org/m --trust_remote_code --api-key=$K"]}],
     ["trust-remote-code"]),
    ([{"image": "python:3.12", "command": ["python", "-m", "vllm.entrypoints.openai.api_server"]}],
     ["model-api-without-key"]),
    ([{"image": "quay.io/jupyter/scipy-notebook:2024-12-09", "args": ["start-notebook.py", "--ServerApp.token="]}],
     ["jupyter-without-token"]),
    ([{"image": "jupyter/base-notebook", "args": ["start-notebook.py", "--NotebookApp.token=''"]}],
     ["jupyter-without-token"]),
    ([{"image": "jupyter/base-notebook", "args": ["start-notebook.py", "--ServerApp.token=s3cr3t"]}], []),
    ([{"image": "jupyter/base-notebook", "env": [{"name": "JUPYTER_TOKEN", "value": ""}]}],
     ["jupyter-without-token"]),
    ([{"image": "jupyter/base-notebook", "env": [{"name": "JUPYTER_TOKEN", "valueFrom": {"secretKeyRef": {}}}]}],
     []),
    ([{"image": "ollama/ollama:0.5.4", "env": [{"name": "OLLAMA_HOST", "value": "0.0.0.0:11434"}]}],
     ["ollama-all-interfaces"]),
    ([{"image": "ollama/ollama:0.5.4", "env": [{"name": "OLLAMA_HOST", "value": "127.0.0.1:11434"}]}], []),
    ([{"image": "rayproject/ray:2.40.0", "args": ["ray", "start", "--head", "--dashboard-host", "0.0.0.0"]}],
     ["ray-dashboard-all-interfaces"]),
    ([{"image": "rayproject/ray:2.40.0", "args": ["ray start --head --dashboard-host=0.0.0.0"]}],
     ["ray-dashboard-all-interfaces"]),
    ([{"image": "nginx:1.27"}], []),
])
def test_flags(containers, flags):
    assert _ai_flags(containers) == flags


def test_flags_keep_no_value():
    flags = _ai_flags([{"image": "vllm/vllm-openai", "args": ["--hf-token", "hf_" + "x" * 30, "--trust-remote-code"],
                        "env": [{"name": "JUPYTER_TOKEN", "value": ""}]}])
    assert all("hf_" not in f for f in flags)


def _inventory(service_type=None):
    inv = copy.deepcopy(json.loads(FIXTURE.read_text()))
    inv["pods"].append({"namespace": "ml", "name": "custom-llm", "labels": {"app": "custom-llm"},
                        "service_account": "default", "automount": False, "node": "", "privileged": False,
                        "host_path": False, "host_pid": False, "host_network": False, "token_mounted": False,
                        "images": ["registry.example.com/team/llm-api:1.0"], "gpu": 0,
                        "ai_flags": ["trust-remote-code", "not-a-known-flag"]})
    if service_type:
        inv["services"].append({"namespace": "ml", "name": "custom-llm", "type": service_type,
                                "selector": {"app": "custom-llm"}, "ingress": "",
                                "ports": [{"port": 80, "target_port": 80, "protocol": "TCP"}],
                                "exposed": service_type == "LoadBalancer"})
    return inv


def test_flag_finding_inside_the_cluster():
    found = [f for f in k8s_ai.parse(_inventory()) if f.rule_id.startswith("k8s-ai-trust")]
    assert len(found) == 1
    f = found[0]
    assert f.severity == Severity.HIGH and not f.public
    assert f.title == "The model server runs with --trust-remote-code: pod ml/custom-llm"
    assert "registry.example.com/team/llm-api:1.0" in f.description and f.remediation
    assert {"ai-workload", "kubernetes", "trust-remote-code"} <= set(f.tags)


def test_flag_finding_reachable_from_the_internet():
    """A pod that no image rule recognises is still checked for internet reach."""
    f = next(f for f in k8s_ai.parse(_inventory("LoadBalancer")) if f.rule_id == "k8s-ai-trust-remote-code")
    assert f.public and f.title.endswith("(reachable from the internet)")


def test_jupyter_without_token_is_critical_when_public():
    inv = _inventory("LoadBalancer")
    inv["pods"][-1]["ai_flags"] = ["jupyter-without-token", "model-api-without-key"]
    by_rule = {f.rule_id: f for f in k8s_ai.parse(inv)}
    assert by_rule["k8s-ai-jupyter-without-token"].severity == Severity.CRITICAL
    assert by_rule["k8s-ai-model-api-without-key"].severity == Severity.HIGH
    assert by_rule["k8s-ai-model-api-without-key"].title.startswith("vLLM serves")


def test_no_flag_no_finding():
    inv = _inventory()
    inv["pods"][-1]["ai_flags"] = []
    assert not [f for f in k8s_ai.parse(inv) if f.rule_id in {r for r, *_ in k8s_ai.FLAGS.values()}]


def test_every_flag_rule_is_in_the_taxonomy():
    from aisec.core.taxonomy import lookup
    for rule, *_ in k8s_ai.FLAGS.values():
        assert lookup(rule), rule
