# Architecture

aisec is one Python package, `aisec/`, organized in layers. A package only imports the packages below it;
`tests/test_layers.py` checks every import, lazy ones included, so the layout cannot drift.

## The loop

```text
collectors / external scanners  ->  inventories and scanner outputs (JSON, SARIF, JSONL...)
        ingest                  ->  one Finding per issue (aisec.core.models)
        core                    ->  knowledge base, triage (KEV, EPSS, exposure, feedback), drift, accepted risks, VEX
        paths                   ->  attack paths from the inventories; findings on a path are ranked up
        remediations            ->  proposals; destructive ones wait for `aisec approvals approve`,
                                    then dry run -> execute -> verify (Cloud Custodian, Kubernetes)
        exports + core.notify   ->  Markdown / HTML report, SARIF, OCSF, AI-BOM; Slack / e-mail / webhook
```

`aisec run` does one cycle (`aisec/orchestrator.py`); `aisec watch` repeats it and lets the collectors fetch their
own inputs (`aisec/collect.py`).

## Layers

From the bottom up. "May import" lists the other packages a package may use; it can always import itself.

| Package | Contents | May import |
|---|---|---|
| `aisec/core/` | `models` (Finding, Proposal, Severity), `kb` (SQLite knowledge base and audit trail), `scope` (scope guard for active tests), `host_access` (what reaches a port of a host, who may replace a file there), `modules` (the table of modules, `aisec/data/modules.yaml`), `sanitize`, `llm`, `intel` (CISA KEV, EPSS), `osv` (OSV.dev client, CVSS v3 scores), `multilingual`, `deobfuscate`, `taxonomy` (OWASP LLM / agentic and MITRE ATLAS ids of AI rules), and the loop agents that only need findings: `triage`, `drift`, `feedback`, `accepted`, `vex`, `notify` | nothing |
| `aisec/ai/` | AI security: `mcp_scan` (MCP configurations and tool descriptions), `scan_docs` (hidden injections in RAG documents), `scan_model` (model files that run code on load), `scan_workflows` (AI agents in CI), `scan_agents` (agent framework switches), `workloads` (AI workload catalog), and the runtime defenses `guard`, `guard_review`, `mcp_gateway` | `core` |
| `aisec/paths/` | attack-path engine, imported as `aisec.paths`: `graph` (nodes, edges, cheapest paths, choke points, Mermaid), `aws` (IAM evaluation, AWS moves), `gcp` and `azure` (their IAM, firewall rules and the GKE / AKS moves), `kubernetes`, `host` (from a port of a Linux or Windows host to root), `eks` (one graph for a cluster, its account and its hosts), `netpol`, `kubehound` (KubeHound's moves laid over the Kubernetes graph), `remedies` (fixes for a step), `build` (inventory -> graph -> findings) | `core`, `ai` |
| `aisec/ingest/` | one parser per scanner output (Prowler, Semgrep, Trivy, Snyk, SARIF, Custodian, Falco, garak, promptfoo, PyRIT, nuclei, aisec inventories...) | `core`, `ai`, `paths` |
| `aisec/collectors/` | read-only collectors by target: `cloud/{aws, gcp, azure}`, `kubernetes/{recon, admission, policies}`, `host/linux`, `web/{recon, ai_services, advisories, nuclei, zap}`, `images/{sbom, research, trivy}`, `network/scan`, `github/posture`, `gitlab/posture`, `gitea/posture`, `azure_devops/posture`, `bitbucket/posture`, `harbor/posture`, `jenkins/posture`, `argocd/posture`, `nexus/posture`, `artifactory/posture`, `litellm/posture`, `open_webui/posture`, `mlflow/posture`, `wandb/posture`, `sast/semgrep`, `ai/scanners`, `logs/jsonl`, `tools/runners` (TruffleHog, Kubescape); `base` holds the `Collector` registry | `core`, `ai`, `paths`, `ingest` |
| `aisec/remediations/` | `proposals` (catalog `aisec/data/remediations.yaml` and attack-path fixes), `custodian` and `kubernetes` (executors behind the approval gate) | `core`, `ai`, `paths` |
| `aisec/exports/` | `report` (Markdown / HTML report) and `trends`, `sarif`, `ocsf`, `aibom` (CycloneDX 1.6), `bloodhound` (OpenGraph for BloodHound CE) | `core`, `ai`, `paths`, `ingest` |
| `aisec/redteam/` | lab-only: `llm/` and `api/` fuzzers, `runner`, `integrations/` (garak, promptfoo, PyRIT), `lab/` (vulnerable targets), `selftest`, `bench`, `guard_eval` | every package above |
| top-level modules and `aisec/commands/` | `cli` (parser assembly), `commands/` (one module per area: loop, config, recon, scan, exports, gateway, redteam), `orchestrator`, `settings` (the configuration: the main file and the fragments of `config.d/`, their checks, their schema), `catalogue` (the modules on this machine: what is on, what can run, what a look at the machine proposes; the files `aisec init` writes), `radar` (what runs here that no module watches yet: recommendations, proposals, and the few modules it may turn on alone), `collect`, `audit`, `demo`, `doctor`: the application layer that wires the packages together | anything |

Rules that follow from the table:

- `core` depends on nothing else: it can be reused or split out on its own.
- No package imports the application layer, and nothing outside it imports `redteam`: the attack tooling can be
  left out of a deployment that only defends.
- A collector only imports its own target folder and `collectors/base` (`collectors/kubernetes/recon` uses
  `collectors/kubernetes/admission`, never `collectors/cloud/aws`). It may use a parser to turn raw tool output
  into findings, but it always writes a file that `ingest` reads: that file is the contract, so a collector can also
  run elsewhere (a server, a CI job) and its output be ingested here.

## Where new code goes

| You add | Put it in | With |
|---|---|---|
| a parser for a scanner's output | `aisec/ingest/<tool>.py`, registered in `aisec/ingest/__init__.py` | a real (anonymized) sample in `tests/fixtures/` |
| a scheduled collector | `aisec/collectors/<target>/`: a function `scheduled(spec, ctx)` decorated with `@register("<kind>", keys={...})`, and the kind in `BUILTIN` of `aisec/collectors/base.py` | read-only access, scope guard for active checks (`SCOPE_KEYS`) |
| a collector in another package | an entry point in the `aisec.collectors` group, named after the kind, pointing at the module that registers it | the same contract |
| an AI-specific scanner or runtime control | `aisec/ai/` | positive and negative cases |
| a new attacker move | `aisec/paths/aws.py`, `gcp.py`, `azure.py`, `kubernetes.py`, `host.py` or `eks.py` (the fix in `remedies.py` when it can be automated) | the fix that removes the edge |
| a fix | `aisec/data/remediations.yaml` (Custodian policies must pass `custodian validate`) | verification steps |
| an output format | `aisec/exports/` | a schema check in the tests |
| an attack case or a lab target | `aisec/redteam/` | a harmless, measurable goal (marker, canary, tool call) |
| a command | `aisec/commands/<area>.py` (`register(sub)` adds its parser) | the docs in `docs/GETTING-STARTED.md` |

## Safety boundaries in the code

- Active checks (fuzzers, nuclei, web checks, remote MCP servers) call `aisec.core.scope.check_target`: only lab
  hosts, unless a host is listed and `--authorized` confirms written permission.
- Executors only run proposals approved in the knowledge base, with a dry run before and a verification after.
- Untrusted text (scanner output, model replies) goes through `aisec.core.sanitize` before any human-facing
  channel; `aisec fuzz self` attacks the platform's own agents to prove it.
- Inventories keep names, types and fingerprints, never secret values.
