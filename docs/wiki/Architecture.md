# Architecture

One Python package in layers that only depend downward, checked by a test on every import:

`core` (findings, knowledge base, scope guard, triage, drift, notifications) -> `ai` (MCP, documents, models,
training runs, agent files, CI agents, guard, MCP gateway) -> `paths` (attack paths for AWS, GCP, Azure, Kubernetes, hosts,
EKS) -> `ingest` (parsers) -> `collectors` (cloud, Kubernetes, Linux and Windows hosts, web, images, code, intel,
logs) / `remediations` (proposals and executors) -> `exports` (report, dashboard, SARIF, OCSF, Sigma, AI-BOM) ->
`redteam` (lab-only fuzzers and targets); the CLI and the orchestrator on top.

The loop: collectors and scanners -> findings -> triage (KEV, EPSS, exploits, exposure, attack paths, the team's
past decisions) -> drift -> proposals -> human approval for anything destructive -> execution (Cloud Custodian,
Kubernetes) with a dry run first and a verification after -> report and notifications.

Two rules the code holds everywhere: a scanner's output always becomes a finding in the one model, and a check that
could look at nothing says so (a `not-tested:` finding, exit code 2) instead of reading as a pass.

## The folders of the repository

- `aisec/`: the platform, one folder per layer above
- `tests/`: the pytest suite, with real scanner and cloud fixtures (`uv run pytest -q`)
- `policies/`: Cloud Custodian and Kyverno policies with their tests
- `lab/`: deliberately weak targets (mock AWS seed, GCP and Azure API labs, Kubernetes API server, Linux host, OpenAPI specs)
- `deploy/`: server image, units and Helm chart; `config/`: configuration examples; `docs/`: the guides and this wiki

Details and where new code goes: [docs/ARCHITECTURE.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/ARCHITECTURE.md).
