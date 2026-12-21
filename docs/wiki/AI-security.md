# AI security

| Risk | How aisec checks it |
|---|---|
| MCP servers given to agents: unpinned packages, secrets in configs, poisoned or changing tool descriptions, auto-approved tools | `aisec scan mcp`; the MCP gateway (`aisec mcp-gateway`) only passes approved tools, screens tool results, stops calls that carry secrets out |
| Hidden instructions in documents a RAG pipeline or an agent reads (CSS, comments, invisible Unicode, six languages) | `aisec scan docs` |
| Model files that run code when loaded (pickle, PyTorch, joblib, NumPy) | `aisec scan model` (never loads them) |
| AI agents in GitHub Actions that anyone can steer through an issue or a pull request | `aisec scan workflows` |
| LLM application code: model output reaching a shell, eval, SQL or HTML; agents with a shell | `aisec sast --profile llm` |
| MCP server code: tool arguments reaching a shell, SQL, files or URLs; secrets in tool results; computed descriptions | `aisec sast --profile mcp` |
| Exposed model servers, Ray, Jupyter, MLflow, vector databases | `aisec recon k8s`, `aisec recon host`, `aisec recon web` |
| Prompt injection, jailbreaks, secret leaks, dangerous tool calls, runaway costs in production traffic | the `llm-gateway-log` collector on LiteLLM / OpenAI-compatible gateway logs |
| What AI a project and its infrastructure run | `aisec export aibom` (CycloneDX 1.6), `aisec aibom diff` in CI |
| Resistance of an LLM application to attacks (lab only) | `aisec fuzz llm`, garak, promptfoo and PyRIT bridges, `aisec bench llm` |

All of it in one command and one report: `aisec audit ai <project>`, also available as a GitHub Action
([[CI integration]]).
