# AI security

| Risk | How aisec checks it |
|---|---|
| MCP servers given to agents: unpinned packages, secrets in configs, poisoned or changing tool descriptions, auto-approved tools | `aisec scan mcp`; the MCP gateway (`aisec mcp-gateway`) only passes approved tools, screens tool results, stops calls that carry secrets out; Cisco's MCP scanner results are read too (`aisec run -i`) |
| Hidden instructions in documents a RAG pipeline or an agent reads (CSS, comments, invisible Unicode, six languages) | `aisec scan docs` |
| Model files that run code when loaded (pickle, PyTorch, joblib, NumPy) | `aisec scan model` (never loads them) |
| AI agents in GitHub Actions that anyone can steer through an issue or a pull request | `aisec scan workflows` |
| Agent frameworks (CrewAI, LangChain / LangGraph, AutoGen): code run on the host, shells, no human, endless loops, prompts pulled from a hub | `aisec scan agents` |
| LLM application code: model output reaching a shell, eval, SQL or HTML; agents with a shell | `aisec sast --profile llm` |
| MCP server code: tool arguments reaching a shell, SQL, files or URLs; secrets in tool results; computed descriptions | `aisec sast --profile mcp` |
| Exposed model servers, Ray, Jupyter, MLflow, vector databases | `aisec recon k8s`, `aisec recon host`, `aisec recon web` |
| Prompt injection, jailbreaks, secret leaks, dangerous tool calls, runaway costs in production traffic | the `llm-gateway-log` collector on LiteLLM / OpenAI-compatible gateway logs |
| What AI a project and its infrastructure run | `aisec export aibom` (CycloneDX 1.6), `aisec aibom diff` in CI |
| Resistance of an LLM application to attacks (lab only) | `aisec fuzz llm`, garak, promptfoo and PyRIT bridges, `aisec bench llm` |

All of it in one command and one report: `aisec audit ai <project>`, also available as a GitHub Action
([[CI integration]]).

## OWASP and MITRE ATLAS ids on every AI finding

Each AI finding carries the ids of three public taxonomies, as tags:

- `owasp-llm01` ... `owasp-llm10`: OWASP Top 10 for LLM Applications (2025);
- `owasp-asi01` ... `owasp-asi10`: OWASP Top 10 for Agentic Applications (ASI01 Agent Goal Hijack ... ASI10 Rogue Agents);
- `atlas-aml.t0051.001` and the like: MITRE ATLAS techniques.

The report has an **AI risks** section that counts findings per id, and each urgent finding lists its ids. SARIF
(GitHub code scanning) keeps them as rule tags, and OCSF puts them in `finding_info.types`. The table that maps
every AI rule is `aisec/core/taxonomy.py`; a test fails when a new AI rule has no entry.

