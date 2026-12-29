# AI security

| Risk | How aisec checks it |
|---|---|
| MCP servers given to agents: unpinned packages, secrets in configs, poisoned or changing tool descriptions, auto-approved tools | `aisec scan mcp`; the MCP gateway (`aisec mcp-gateway`) only passes approved tools, screens tool results, stops calls that carry secrets out, and asks the user before the calls you choose (`--confirm`); Cisco's MCP scanner results are read too (`aisec run -i`) |
| The files that instruct coding agents (instruction files, settings and hooks, MCP servers) changed, hold text a reviewer cannot see, or send the agent to an address for its orders | `aisec scan agent-config`, against a state you approved ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#the-files-that-instruct-coding-agents-against-an-approved-state-aisec-scan-agent-config)) |
| Hidden instructions in documents a RAG pipeline or an agent reads (CSS, comments, invisible Unicode, five languages besides English; office documents, PDF, the metadata of images and, with an OCR engine, the text they show) | `aisec scan docs` |
| Model files that run code when loaded (pickle, PyTorch, joblib, NumPy) | `aisec scan model` (never loads them) |
| A Hugging Face repository before it is loaded: the Hub's scanner verdicts, pickles, custom code, and which part of a model changed since last time | `aisec scan model hf:<org>/<name>` ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#hugging-face-repositories-before-loading-them-hf)) |
| A training run that was tampered with: rows planted with a trigger, rows relabelled or removed, a training setting or a code file that changed, a quality number that fell; an agent trained on what a manipulated environment made it do; a participant of a federated learning that sends a multiplied or a copied update | `aisec scan training`, against a record you approved (the rounds of a federated learning need none); it trains nothing and loads no model ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#a-training-run-against-an-approved-record-aisec-scan-training)) |
| AI agents in GitHub Actions that anyone can steer through an issue or a pull request | `aisec scan workflows` |
| Agent frameworks (CrewAI, LangChain / LangGraph, AutoGen): code run on the host, shells, no human, endless loops, prompts pulled from a hub; code or npm packages that start a coding agent with its approvals off | `aisec scan agents` |
| LLM application code: model output reaching a shell, eval, SQL or HTML; agents with a shell | `aisec sast --profile llm` |
| MCP server code: tool arguments reaching a shell, SQL, files or URLs; secrets in tool results; computed descriptions | `aisec sast --profile mcp` |
| Exposed model servers, Ray, Jupyter, MLflow, LiteLLM, vector databases | `aisec recon k8s`, `aisec recon host`, `aisec recon web` |
| A managed model, with no gateway of yours to read: who ran which model on Amazon Bedrock (AWS CloudTrail, model invocation logs); who took the keys of an Azure AI account, deployed a model on it or removed its content filters (the Azure Activity log); who ran which model on Google Vertex AI (Google Cloud Audit Logs) | cloud audit logs read by `aisec ingest` and the `cloud-logs` collector |
| Prompt injection, jailbreaks, secret leaks, dangerous tool calls, runaway costs in production traffic | the `llm-gateway-log` and `otel-genai-log` collectors on LiteLLM / OpenAI-compatible gateway logs and OpenTelemetry GenAI traces |
| A key of your LLM gateway whose requests no longer say who asks, as behind a relay that shares or resells it | the `llm-gateway-log` collector on the log of LiteLLM |
| An LLM gateway that lends the keys of your providers to a stranger, or lets a caller have them sent elsewhere | `aisec recon litellm`, on the settings of LiteLLM |
| An LLM front end where a stranger becomes the administrator, an ordinary account runs code on the server, or a provider's key is lent on any path | `aisec recon open-webui`, on the settings of Open WebUI |
| Somebody on the Internet who found a model server, a notebook or an agent of yours, or who tries the names of webhooks | the `access-log` collector on the log of nginx, Apache, Caddy, Traefik, Ollama or uvicorn |
| The history of a conversation edited or deleted with a stolen session, or by an administrator | the `open-webui-log` collector on the audit log of Open WebUI |
| A repository of the Hugging Face Hub used as a mailbox for the orders and the results of a piloted program | the `hub-proxy-log` collector on the log of a web proxy that opens TLS |
| The weights of a model copied from a Linux server, or somebody who looks for them | the `linux-audit-log` collector on the log of auditd, with one audit rule on the folders of the models |
| A fine-tuned model whose answers give away a secret of its training data as a whole: who the patients were, where the texts came from | `aisec fuzz training-data` |
| What AI a project and its infrastructure run | `aisec export aibom` (CycloneDX 1.6), `aisec aibom diff` in CI |
| Resistance of an LLM application to attacks (lab only) | `aisec fuzz llm` (OWASP LLM 2025), garak, promptfoo and PyRIT bridges, `aisec bench llm`; `aisec guard eval` measures the input guard: what it catches, and what it stops by mistake |

All the checks of a project in one command and one report: `aisec audit ai <project>`, also available as a GitHub
Action ([[CI integration]]).

## Labs: seeing an attack work, and the check that finds it

Deliberately vulnerable targets that run on your machine:

- `aisec lab llm-app`: a simulated agent with tools, a memory and a store of documents;
- `aisec lab llm-agent`: the same agent driven by a real model (Ollama);
- `aisec lab api`: a vulnerable HTTP API;
- `aisec lab training`: a small pipeline that really trains, clean or attacked in four ways (labels flipped, a
  trigger planted, a tampered loss, examples reordered), a federated learning with one participant that replaces the
  model, and an agent that learns from a web shop that rates its own supplier well, to try `aisec scan training` on.

The first three take `--hardened`: the same target with its defences on, to see that an attack stops working.

## OWASP and MITRE ATLAS ids on every AI finding

Each AI finding carries the ids of three public taxonomies, as tags:

- `owasp-llm01` ... `owasp-llm10`: OWASP Top 10 for LLM Applications (2025);
- `owasp-asi01` ... `owasp-asi10`: OWASP Top 10 for Agentic Applications (ASI01 Agent Goal Hijack ... ASI10 Rogue Agents);
- `atlas-aml.t0051.001` and the like: MITRE ATLAS techniques.

The report has an **AI risks** section that counts findings per id, and each urgent finding lists its ids. SARIF
(GitHub code scanning) keeps them as rule tags, and OCSF puts them in `finding_info.types`. The table that maps
every AI rule is `aisec/core/taxonomy.py`; a test fails when a new AI rule has no entry.

How much of MITRE ATLAS is covered is measured against its latest release every day: techniques covered by an
attack case or a rule, techniques no defender's tool can see, and the gaps, each with its ticket
([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#mitre-atlas-and-owasp-coverage)).
