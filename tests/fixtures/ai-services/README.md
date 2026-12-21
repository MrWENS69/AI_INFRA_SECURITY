Answers of AI services run locally on 2026-12-21, recorded by GET on the paths aisec probes (bodies trimmed to the
fields that identify the service; Ray's session name replaced): Jupyter Server 2.17.0 without and with a token,
Ray 2.61.0 (token authentication on, and the same endpoints with the token), MLflow 3.19.0, Gradio 6.34.0, LiteLLM
1.114.2 without and with a master key, Qdrant 1.20.4, Chroma 1.0.0, Weaviate 1.41.3 with anonymous access and with
API keys (its `hostname` replaced, `modules` emptied, `/v1` cut to its first links). The two `langflow` entries are not recordings:
their shape comes from langflow-base 1.14.1's source (`langflow/utils/version.py`), with an old and a current version.
`lab/web/ai_services_lab.py` replays them.
