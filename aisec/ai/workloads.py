"""AI workloads recognized in a Kubernetes inventory, from their container images and GPU requests.

Several of them have no authentication by default and do far more than serve a page: the Ray Jobs API and Jupyter
run any code they are sent, MLflow lets anyone replace the models production loads, model servers give free
inference (and model deletion), vector databases hold the RAG corpus. Recognition is by image name only: nothing is
fetched from the pods.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Workload:
    key: str
    name: str
    risk: str  # code-execution | model-registry | model-server | vector-db | gpu
    why: str


_RAY = Workload("ray", "Ray", "code-execution",
                "the Ray dashboard and Jobs API (port 8265) run any job they are sent, with no authentication by default")
_JUPYTER = Workload("jupyter", "Jupyter", "code-execution",
                    "a Jupyter server runs any code in its kernels for whoever holds its token, and many deployments "
                    "disable the token")
_CODE_SERVER = Workload("code-server", "a notebook IDE", "code-execution",
                        "a browser IDE (code-server, RStudio) gives a shell to whoever can log in to it")
_MLFLOW = Workload("mlflow", "MLflow", "model-registry",
                   "the MLflow tracking server has no authentication by default: anyone can read the experiments and "
                   "replace registered models, and code that loads a pickled model runs what it contains")
_OLLAMA = Workload("ollama", "Ollama", "model-server",
                   "the Ollama API has no authentication: anyone can generate, pull models to fill the disk and delete "
                   "models")
_VLLM = Workload("vllm", "vLLM", "model-server",
                 "vLLM serves its OpenAI-compatible API without a key unless --api-key is set")
_TGI = Workload("tgi", "Text Generation Inference", "model-server",
                "Text Generation Inference serves generations without authentication")
_TRITON = Workload("triton", "Triton Inference Server", "model-server",
                   "Triton serves inference without authentication, and its model-control API can load models "
                   "when it is enabled")
_LOCALAI = Workload("localai", "LocalAI", "model-server", "LocalAI serves its API without a key unless one is set")
_LLAMACPP = Workload("llama.cpp", "llama.cpp server", "model-server",
                     "the llama.cpp server answers without a key unless --api-key is set")
_SGLANG = Workload("sglang", "SGLang", "model-server", "SGLang serves its API without a key unless one is set")
_QDRANT = Workload("qdrant", "Qdrant", "vector-db",
                   "Qdrant has no API key by default: anyone can read the RAG corpus or poison it")
_MILVUS = Workload("milvus", "Milvus", "vector-db",
                   "Milvus has authentication off by default: anyone can read the RAG corpus or poison it")
_WEAVIATE = Workload("weaviate", "Weaviate", "vector-db",
                     "Weaviate allows anonymous access unless it is turned off: anyone can read or poison the corpus")
_CHROMA = Workload("chroma", "Chroma", "vector-db",
                   "the Chroma server has no authentication by default: anyone can read or poison the corpus")
GPU = Workload("gpu", "a GPU workload", "gpu",
               "the pod requests a GPU: whoever runs code in it gets the GPU (crypto mining, model theft)")

EXPOSED_SEVERITY = {"code-execution": "critical", "model-registry": "critical", "model-server": "high",
                    "vector-db": "high", "gpu": "medium"}  # when the internet reaches it

# repository path without registry and tag -> workload (the first match wins)
_IMAGES = [
    (r"(rayproject|anyscale)/ray(-ml|-llm)?", _RAY),
    (r"jupyter/[\w.-]+|jupyterhub/k8s-singleuser[\w.-]*|kubeflownotebookswg/jupyter[\w.-]*", _JUPYTER),
    (r"kubeflownotebookswg/(codeserver|rstudio)[\w.-]*|codercom/code-server|linuxserver/code-server", _CODE_SERVER),
    (r"([\w.-]+/)*mlflow(-server)?", _MLFLOW),
    (r"ollama/ollama", _OLLAMA),
    (r"vllm/vllm[\w.-]*", _VLLM),
    (r"huggingface/text-generation-inference", _TGI),
    (r"nvidia/tritonserver", _TRITON),
    (r"localai/localai|go-skynet/local-ai", _LOCALAI),
    (r"(ggerganov|ggml-org)/llama\.cpp", _LLAMACPP),
    (r"lmsysorg/sglang", _SGLANG),
    (r"qdrant/qdrant", _QDRANT),
    (r"milvusdb/milvus", _MILVUS),
    (r"semitechnologies/weaviate", _WEAVIATE),
    (r"chromadb/chroma|chroma-core/chroma", _CHROMA),
]
_IMAGES = [(re.compile(p, re.I), w) for p, w in _IMAGES]


def repository(image: str) -> str:
    """``ghcr.io/mlflow/mlflow:v2.18.0@sha256:...`` -> ``mlflow/mlflow``."""
    name = image.split("@", 1)[0]
    head, _, tag = name.rpartition(":")
    if head and "/" not in tag:
        name = head
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    if parts[:1] == ["library"]:
        parts = parts[1:]
    return "/".join(parts)


def classify(pod: dict) -> Workload | None:
    """The AI workload a pod runs (by image), a GPU workload if it requests a GPU, or None."""
    for image in pod.get("images", []):
        repo = repository(image)
        for pattern, workload in _IMAGES:
            if pattern.fullmatch(repo):
                return workload
    return GPU if pod.get("gpu") else None
