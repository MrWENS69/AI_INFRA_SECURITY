"""AI services that answer on a site (``aisec recon web``): Jupyter, the Ray dashboard, MLflow, Gradio, a LiteLLM
proxy, Qdrant, Chroma and Langflow, with their version when they publish it and whether their API answered without
credentials. GET only.

Each fingerprint was written from the answers of the real service run locally (recorded in
``tests/fixtures/ai-services/``): what identifies it, where the version is, and which read-only request tells an
open API from one that asks for a token. Recent Ray and LiteLLM versions require a token by default; Jupyter
(without a token), Qdrant, Chroma and MLflow are open unless configured.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable

# (status, content type, text) for a path
Get = Callable[[str], tuple[int, str, str]]
SEMVER = re.compile(r"^\s*\"?(\d+\.\d+(?:\.\d+)?(?:[.\w-]*)?)\"?\s*$")


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _auth_status(status: int) -> bool | None:
    return True if status == 200 else False if status in (401, 403) else None


def jupyter(get: Get) -> dict | None:
    status, _, text = get("/api")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or set(data) != {"version"}:
        return None
    k_status, _, k_text = get("/api/kernels")
    kernels = _json(k_text)
    if k_status == 200 and isinstance(kernels, list):
        return {"service": "jupyter", "version": str(data["version"]), "open": True, "evidence": "/api/kernels"}
    if k_status in (401, 403):
        return {"service": "jupyter", "version": str(data["version"]), "open": False, "evidence": "/api/kernels"}
    return None  # a {"version"} answer alone is too common to call it Jupyter


def ray(get: Get) -> dict | None:
    status, _, text = get("/api/version")
    data = _json(text)
    if status == 200 and isinstance(data, dict) and data.get("ray_version"):
        j_status, _, _ = get("/api/jobs/")
        return {"service": "ray", "version": str(data["ray_version"]), "open": j_status == 200 or None,
                "evidence": "/api/jobs/"}
    if status == 401 and "authentication token" in text.lower():
        h_status, _, home = get("/")
        if h_status == 200 and "<title>Ray Dashboard</title>" in home:
            return {"service": "ray", "version": "", "open": False, "evidence": "/api/version"}
    return None


def mlflow(get: Get) -> dict | None:
    status, _, text = get("/version")
    m = SEMVER.match(text or "") if status == 200 else None
    if not m:
        return None
    e_status, _, e_text = get("/api/2.0/mlflow/experiments/search?max_results=1")
    data = _json(e_text)
    if e_status == 200 and isinstance(data, dict) and "experiments" in data:
        return {"service": "mlflow", "version": m.group(1), "open": True, "evidence": "experiments/search"}
    if e_status in (401, 403):
        return {"service": "mlflow", "version": m.group(1), "open": False, "evidence": "experiments/search"}
    return None


def gradio(get: Get) -> dict | None:
    status, _, text = get("/config")
    data = _json(text)
    if status == 200 and isinstance(data, dict) and data.get("version") and (
            data.get("api_prefix") == "/gradio_api" or "mode" in data and "components" in data or "dev_mode" in data):
        return {"service": "gradio", "version": str(data["version"]), "open": True, "evidence": "/config"}
    return None


def litellm(get: Get) -> dict | None:
    status, _, text = get("/openapi.json")
    data = _json(text)
    info = data.get("info") if isinstance(data, dict) else None
    if status != 200 or not isinstance(info, dict) or info.get("title") != "LiteLLM API":
        return None
    m_status, _, _ = get("/v1/models")
    return {"service": "litellm", "version": str(info.get("version") or ""), "open": _auth_status(m_status),
            "evidence": "/v1/models"}


def qdrant(get: Get) -> dict | None:
    status, _, text = get("/")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or data.get("title") != "qdrant - vector search engine":
        return None
    c_status, _, _ = get("/collections")
    return {"service": "qdrant", "version": str(data.get("version") or ""), "open": _auth_status(c_status),
            "evidence": "/collections"}


def chroma(get: Get) -> dict | None:
    status, _, text = get("/api/v2/heartbeat")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or "nanosecond heartbeat" not in data:
        return None
    v_status, _, v_text = get("/api/v2/version")
    version = _json(v_text) if v_status == 200 else ""
    c_status, _, _ = get("/api/v2/tenants/default_tenant/databases/default_database/collections")
    return {"service": "chroma", "version": str(version or ""), "open": _auth_status(c_status),
            "evidence": "collections"}


def langflow(get: Get) -> dict | None:
    """/api/v1/version is public by design ({"version", "main_version", "package"}, from langflow-base's source);
    what matters is the version: before 1.3.0, /api/v1/validate/code runs code for anyone (CVE-2025-3248, KEV)."""
    status, _, text = get("/api/v1/version")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or "langflow" not in str(data.get("package", "")).lower():
        return None
    return {"service": "langflow", "version": str(data.get("version") or ""), "open": None,
            "evidence": "/api/v1/version"}


FINGERPRINTS = (jupyter, ray, mlflow, gradio, litellm, qdrant, chroma, langflow)


def fingerprint(get: Get) -> list[dict]:
    """Every AI service the site answers as, with ``kind: ai-service``."""
    found = []
    for probe in FINGERPRINTS:
        hit = probe(get)
        if hit:
            found.append({"kind": "ai-service", **hit})
    return found
