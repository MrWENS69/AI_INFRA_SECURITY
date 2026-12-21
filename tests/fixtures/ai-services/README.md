Answers of AI services run locally on 2026-12-21, recorded by GET on the paths aisec probes (bodies trimmed to the
fields that identify the service; Ray's session name replaced): Jupyter Server 2.17.0 without and with a token,
Ray 2.61.0 (token authentication on, and the same endpoints with the token), MLflow 3.19.0, Gradio 6.34.0, LiteLLM
1.114.2 without and with a master key, Qdrant 1.20.4, Chroma 1.0.0, Weaviate 1.41.3 with anonymous access and with
API keys (its `hostname` replaced, `modules` emptied, `/v1` cut to its first links).
Open WebUI 0.14.3: before the first sign-up, with the admin account set up, with sign-up reopened by the admin,
and started with `WEBUI_AUTH=False` (`/api/config` cut to its version and the authentication flags).
n8n 2.50.17 before and after its owner account was set up (`/rest/settings` cut to its user-management flags, the
page cut to its `n8n:config` meta tags and title).
ComfyUI 0.49.0 on CPU, alone and with comfyui-manager 4.7 (`--enable-manager`; `/system_stats` cut to its versions,
without the command line, memory or paths).
The `vllm-*`, `tgi` and `triton-*` entries are not recordings (these servers need a GPU or a container engine): their
shape comes from the sources, with the versions they declare: vLLM 0.35.0 (`vllm/entrypoints/serve/instrumentator/
basic.py`, `serve/middleware/authenticate.py`, `serve/engine/protocol.py`), Text Generation Inference 3.3.6-dev0
(`router/src/server.rs`, `router/src/lib.rs`), Triton 2.77.0dev (`src/http_server.cc` and the core's
`src/server.cc`, `src/tritonserver.cc`). The model names are public Hugging Face and Triton example models.
Flowise 2.2.8 and 3.1.4: the public `/api/v1/version` and the home-page title (the API routes are authenticated).
LocalAI v5.3.0: its public `/system` (backends and loaded models), `/version` and `/v1/models` (empty here). The two `langflow` entries are not recordings:
their shape comes from langflow-base 1.14.1's source (`langflow/utils/version.py`), with an old and a current version.
`lab/web/ai_services_lab.py` replays them.
