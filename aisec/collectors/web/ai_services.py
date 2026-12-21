"""AI services that answer on a site (``aisec recon web``): Jupyter, the Ray dashboard, MLflow, Gradio, a LiteLLM
proxy, Qdrant, Chroma, Weaviate, Langflow, Open WebUI, n8n, ComfyUI and
the model servers vLLM, Text Generation Inference, Triton and LocalAI, and Flowise, with their version when they publish it and whether their API answered without
credentials. GET only.

Each fingerprint was written from the answers of the real service run locally (recorded in
``tests/fixtures/ai-services/``): what identifies it, where the version is, and which read-only request tells an
open API from one that asks for a token. Recent Ray and LiteLLM versions require a token by default; Jupyter
(without a token), Qdrant, Chroma, MLflow and Weaviate (anonymous access) are open unless configured.
"""
from __future__ import annotations

import base64
import binascii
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


def weaviate(get: Get) -> dict | None:
    """Open: /v1/meta gives the version and /v1/schema the collections. With API keys or OIDC both answer 401
    ("anonymous access not enabled"), but /v1 still lists Weaviate's links (checked on Weaviate 1.41.3)."""
    status, _, text = get("/v1/meta")
    data = _json(text)
    if status == 200 and isinstance(data, dict) and data.get("version") and "modules" in data and (
            "hostname" in data or "grpcMaxMessageSize" in data):
        s_status, _, s_text = get("/v1/schema")
        schema = _json(s_text)
        is_open = True if s_status == 200 and isinstance(schema, dict) and "classes" in schema else \
            _auth_status(s_status) if s_status != 200 else None
        return {"service": "weaviate", "version": str(data["version"]), "open": is_open, "evidence": "/v1/schema"}
    if status in (401, 403) and "anonymous access not enabled" in (text or "").lower():
        l_status, _, l_text = get("/v1")
        root = _json(l_text) if l_status == 200 else None
        links = root.get("links") if isinstance(root, dict) else None
        if isinstance(links, list) and any("/v1/meta" == (x or {}).get("href") for x in links if isinstance(x, dict)) \
                and "weaviate" in l_text.lower():
            return {"service": "weaviate", "version": "", "open": False, "evidence": "/v1/meta"}
    return None


def open_webui(get: Get) -> dict | None:
    """/api/config is public (the sign-in page reads it): the version, whether authentication is on (WEBUI_AUTH),
    whether an admin account exists yet (``onboarding``) and whether sign-up is open. Checked on Open WebUI 0.14.3:
    with authentication off, anyone gets an admin token; before the first sign-up, the first account is the admin."""
    status, _, text = get("/api/config")
    data = _json(text)
    features = data.get("features") if isinstance(data, dict) else None
    if status != 200 or not isinstance(features, dict) or "version" not in data or \
            not {"auth", "enable_signup", "enable_login_form"} <= set(features):
        return None
    state = "auth-off" if features.get("auth") is False else "no-admin" if data.get("onboarding") is True else \
        "signup-open" if features.get("enable_signup") is True else ""
    return {"service": "open-webui", "version": str(data.get("version") or ""), "open": state in ("auth-off", "no-admin"),
            "state": state, "evidence": "/api/config"}


def _n8n_meta(html: str, name: str) -> str:
    m = re.search(rf'<meta name="n8n:config:{name}" content="([A-Za-z0-9+/=]+)"', html or "")
    try:
        return base64.b64decode(m.group(1)).decode("utf-8", "replace") if m else ""
    except (binascii.Error, ValueError):
        return ""


def n8n(get: Get) -> dict | None:
    """The page carries base64 meta tags: the REST path (``n8n:config:rest-endpoint``) and, in the Sentry settings,
    ``"release": "n8n@<version>"``. ``<rest>/settings`` is public (the sign-in page reads it) and says whether the
    owner account is set up (``showSetupOnFirstLoad``): before that, the first visitor becomes the owner. Checked on
    n8n 2.50.17."""
    p_status, _, page = get("/")
    page = page if p_status == 200 else ""
    rest = _n8n_meta(page, "rest-endpoint").strip("/") or "rest"
    if not re.fullmatch(r"[\w.-]+(/[\w.-]+)*", rest):
        rest = "rest"
    status, _, text = get(f"/{rest}/settings")
    data = _json(text)
    data = data.get("data") if isinstance(data, dict) else None
    users = data.get("userManagement") if isinstance(data, dict) else None
    if status != 200 or not isinstance(users, dict) or "showSetupOnFirstLoad" not in users or "settingsMode" not in data:
        return None
    sentry = _json(_n8n_meta(page, "sentry"))
    release = str(sentry.get("release") or "") if isinstance(sentry, dict) else ""
    version = release[4:] if release.startswith("n8n@") and SEMVER.match(release[4:]) else ""
    unclaimed = users.get("showSetupOnFirstLoad") is True
    return {"service": "n8n", "version": version, "open": unclaimed, "state": "no-owner" if unclaimed else "",
            "evidence": f"/{rest}/settings"}


def comfyui(get: Get) -> dict | None:
    """ComfyUI has no authentication: /system_stats gives the version, /queue answers anyone. With ComfyUI-Manager
    (``--enable-manager``), /api/v2/manager/version answers ``V<version>``; at its default security level (normal)
    the manager installs custom nodes from the registry for any client, even when ComfyUI listens on the network
    (its ``is_allowed_security_level``). Checked on ComfyUI 0.49.0 with comfyui-manager 4.7."""
    status, _, text = get("/system_stats")
    data = _json(text)
    system = data.get("system") if isinstance(data, dict) else None
    if status != 200 or not isinstance(system, dict) or not system.get("comfyui_version"):
        return None
    q_status, _, q_text = get("/queue")
    queue = _json(q_text)
    is_open = True if q_status == 200 and isinstance(queue, dict) and "queue_running" in queue else \
        _auth_status(q_status) if q_status != 200 else None
    hit = {"service": "comfyui", "version": str(system["comfyui_version"]), "open": is_open, "state": "",
           "evidence": "/queue"}
    m_status, _, m_text = get("/api/v2/manager/version")
    m = re.fullmatch(r"\s*V?(\d+\.\d+(?:\.\d+)?)\s*", m_text or "") if m_status == 200 else None
    if m and is_open:
        hit.update(state="manager", manager_version=m.group(1), evidence="/api/v2/manager/version")
    return hit


def _model_names(items: Any, key: str) -> list[str]:
    """Model names only (never prompts or anything else), at most ten."""
    names = [str(x.get(key)) for x in items if isinstance(x, dict) and x.get(key)] if isinstance(items, list) else []
    return names[:10]


def vllm(get: Get) -> dict | None:
    """From vLLM 0.35.0's source (it needs a GPU): /version is never behind --api-key (only /v1, /v2, /inference and
    /cohere are), /v1/models lists the served models (``owned_by: vllm``) or answers 401 ``{"error": "Unauthorized"}``
    when a key is set."""
    status, _, text = get("/version")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or set(data) != {"version"}:
        return None
    m_status, _, m_text = get("/v1/models")
    models = _json(m_text)
    cards = models.get("data") if isinstance(models, dict) else None
    if m_status == 200 and isinstance(cards, list) and cards and models.get("object") == "list" and all(
            isinstance(c, dict) and c.get("owned_by") == "vllm" for c in cards):
        return {"service": "vllm", "version": str(data["version"]), "open": True, "models": _model_names(cards, "id"),
                "evidence": "/v1/models"}
    if m_status == 401 and _json(m_text) == {"error": "Unauthorized"}:
        return {"service": "vllm", "version": str(data["version"]), "open": False, "evidence": "/v1/models"}
    return None


def tgi(get: Get) -> dict | None:
    """From Text Generation Inference's router source: /info (model, version) stays public; --api-key protects only
    the generation routes, which are POST, so whether it asks for a key is not visible here (``open`` is None)."""
    status, _, text = get("/info")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or data.get("router") != "text-generation-router" or \
            "model_id" not in data:
        return None
    return {"service": "tgi", "version": str(data.get("version") or ""), "open": None,
            "models": [str(data["model_id"])], "evidence": "/info"}


def triton(get: Get) -> dict | None:
    """From Triton's server and core source: /v2 gives the name (``triton`` unless --id), the version and the protocol
    extensions; /v2/models/stats lists the loaded models unless the statistics API is restricted
    (--http-restricted-api), which answers 403 "This API is restricted, expecting header ..."."""
    status, _, text = get("/v2")
    data = _json(text)
    restricted = "this api is restricted, expecting header" in (text or "").lower()
    if status == 403 and restricted:
        return {"service": "triton", "version": "", "open": False, "evidence": "/v2"}
    extensions = data.get("extensions") if isinstance(data, dict) else None
    if status != 200 or not isinstance(extensions, list) or not {"model_repository", "binary_tensor_data"} & set(
            map(str, extensions)) or "version" not in data:
        return None
    s_status, _, s_text = get("/v2/models/stats")
    stats = _json(s_text)
    hit = {"service": "triton", "version": str(data["version"]), "open": None, "evidence": "/v2/models/stats"}
    if s_status == 200 and isinstance(stats, dict) and "model_stats" in stats:
        hit.update(open=True, models=sorted(set(_model_names(stats["model_stats"], "name"))))
    elif s_status == 403 and "this api is restricted" in (s_text or "").lower():
        hit["open"] = False
    return hit


def flowise(get: Get) -> dict | None:
    """Flowise's /api/v1/version is public (``{"version": "..."}``) and its home page title is "Flowise - ...".
    Both are GET only; the API routes stay behind authentication, so this reports it as reachable, not open, and
    ``--advisories`` surfaces the version's known vulnerabilities. Checked on Flowise 2.2.8 and 3.1.4."""
    status, _, text = get("/api/v1/version")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or set(data) != {"version"} or not data.get("version"):
        return None
    _, _, home = get("/")
    if "<title>Flowise" not in (home or ""):
        return None
    return {"service": "flowise", "version": str(data["version"]), "open": None, "evidence": "/api/v1/version"}


def localai(get: Get) -> dict | None:
    """LocalAI's /system lists its backends and loaded models, and /version gives ``v<version> (<commit>)``; both are
    public. /v1/models answers the model list without a key, or 401/403 when LOCALAI_API_KEY is set. Checked on
    LocalAI v5.3.0."""
    status, _, text = get("/system")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or not {"backends", "loaded_models"} <= set(data):
        return None
    _, _, vtext = get("/version")
    vdata = _json(vtext)
    m = re.search(r"\d+\.\d+(?:\.\d+)?", str(vdata.get("version") or "")) if isinstance(vdata, dict) else None
    m_status, _, _ = get("/v1/models")
    return {"service": "localai", "version": m.group(0) if m else "", "open": _auth_status(m_status),
            "evidence": "/v1/models"}


def langflow(get: Get) -> dict | None:
    """/api/v1/version is public by design ({"version", "main_version", "package"}, from langflow-base's source);
    what matters is the version: before 1.3.0, /api/v1/validate/code runs code for anyone (CVE-2025-3248, KEV)."""
    status, _, text = get("/api/v1/version")
    data = _json(text)
    if status != 200 or not isinstance(data, dict) or "langflow" not in str(data.get("package", "")).lower():
        return None
    return {"service": "langflow", "version": str(data.get("version") or ""), "open": None,
            "evidence": "/api/v1/version"}


FINGERPRINTS = (jupyter, ray, mlflow, gradio, litellm, qdrant, chroma, weaviate, langflow, open_webui, n8n,
                comfyui, vllm, tgi, triton, localai, flowise)


def fingerprint(get: Get) -> list[dict]:
    """Every AI service the site answers as, with ``kind: ai-service``."""
    found = []
    for probe in FINGERPRINTS:
        hit = probe(get)
        if hit:
            found.append({"kind": "ai-service", **hit})
    return found
