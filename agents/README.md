# Agents

The agents are implemented in `aisec/agents/` and coordinated by `aisec/orchestrator.py`.
This folder keeps their prompts and the reinforcement-learning experiments.

## Implemented

| Agent | Code | Job |
|---|---|---|
| Vulnerability (triage) | `aisec/core/triage.py` | Explainable risk score (severity, KEV, EPSS, exploit maturity, exposure, validation) |
| Drift | `aisec/core/drift.py` | New / resolved / persisting findings between runs |
| Remediation | `aisec/remediations/proposals.py` | Catalog-driven fixes + optional LLM explanation (uses `prompts/remediation_system.md`) |
| Reporting | `aisec/exports/report.py` | Markdown report + JSON summary |
| Notify | `aisec/core/notify.py` | Slack routing by priority |
| Validation (fuzzing) | `aisec/redteam/`, `aisec/collectors/kubernetes/policies.py` | LLM app, API and Kyverno policy fuzzers, lab only |

## Next

- Recon Agent (asset inventory from Prowler resources + cloud APIs)
- Research Agent (`prompts/research_system.md`): CVE / advisory watch feeding the catalog
- RL: replace the toy environment in `rl/` with real signals (approved vs rejected proposals, fuzz rewards)

## Prompts

`prompts/*.md` are system prompts. Scanner data given to an LLM is always wrapped as untrusted data
(prompt injection through resource names, tags or code comments).

## RL experiments

```bash
uv sync --extra rl
uv run python agents/rl/train_example.py
```
