# Changelog

All notable changes to this project. Versions follow [semantic versioning](https://semver.org/); before 1.0, a
minor version may change Python import paths, never the command line without a note here.

## v0.2.0 - 2026-12-21

Architecture refactor: the platform is organized in layers that only depend downward. The command line, its
options and its outputs do not change.

### Changed

- `aisec/` is split into packages, from the bottom layer up: `core` (findings, knowledge base, scope guard,
  triage, drift, notifications), `ai` (MCP, documents, models, CI agents, guard, MCP gateway), `paths` (attack
  paths), `ingest` (parsers), `collectors` (cloud, Kubernetes, hosts, web, images, code, AI scanners, logs),
  `remediations` (proposals and executors), `exports` (report, SARIF, OCSF, AI-BOM), `redteam` (lab-only fuzzers,
  targets, self-test, bench). `tests/test_layers.py` checks every import, lazy ones included. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). (#63, #70)
- Scheduled collectors register themselves (`@register(kind, keys)` in `aisec/collectors/base.py`); `collect.py`
  only schedules them. (#67, #71)
- **Configuration**: an unknown kind or key in a `collect:` entry is now an error when the configuration loads
  (it used to be ignored, which silently turned a collector off). (#67)
- `aisec/cli.py` only assembles the parser; each area's commands live in `aisec/commands/`. The attack-path
  engine is split into `graph`, `aws`, `kubernetes`, `eks`, `remedies` and `build`, imported as `aisec.paths`.
  (#68, #89)
- The input guard no longer depends on the lab or the attack corpus: de-obfuscation moved to
  `aisec.core.deobfuscate`, `aisec guard eval` to `aisec.redteam.guard_eval`. (#63)

### Added

- Collectors from other packages through the `aisec.collectors` entry-point group. (#67)
- Apache License 2.0. (#64, #65)

### Fixed

- aisec failed to load on Python 3.11 (an f-string only valid since 3.12), although 3.11 is supported. (#90, #91)
- SARIF export: duplicate rule tags made code scanning reject the upload. (#66)

### Moved Python modules (for code that imports aisec)

| v0.1.0 | v0.2.0 |
|---|---|
| `aisec.models`, `kb`, `scope`, `sanitize`, `llm`, `intel`, `multilingual`, `feedback`, `accepted`, `vex` | `aisec.core.<same name>` |
| `aisec.agents.triage`, `drift`, `notify` | `aisec.core.triage`, `drift`, `notify` |
| `aisec.agents.reporting`, `aisec.trends` | `aisec.exports.report`, `aisec.exports.trends` |
| `aisec.mcp_scan`, `mcp_gateway`, `scan_docs`, `scan_model`, `scan_workflows`, `guard`, `guard_review` | `aisec.ai.<same name>` |
| `aisec.ai_workloads` | `aisec.ai.workloads` |
| `aisec.attack_path`, `aisec.netpol` | `aisec.paths` (public names), `aisec.paths.netpol` |
| `aisec.agents.recon`, `recon_k8s`, `recon_host`, `recon_web`, `research` | `aisec.collectors.cloud.aws`, `kubernetes.recon`, `host.linux`, `web.recon`, `images.research` |
| `aisec.admission`, `aisec.fuzz.k8s` | `aisec.collectors.kubernetes.admission`, `policies` |
| `aisec.scan_nuclei`, `sbom_sources`, `sast` | `aisec.collectors.web.nuclei`, `images.sbom`, `sast.semgrep` |
| `aisec.agents.remediation`, `executor`, `executor_k8s` | `aisec.remediations.proposals`, `custodian`, `kubernetes` |
| `aisec.export_sarif`, `export_ocsf`, `aibom` | `aisec.exports.sarif`, `ocsf`, `aibom` |
| `aisec.fuzz.llm`, `fuzz.api`, `fuzz.runner`, `fuzz.selftest`, `integrations`, `lab`, `bench` | `aisec.redteam.llm`, `api`, `runner`, `selftest`, `integrations`, `lab`, `bench` |
| `findings_document` (in `aisec.fuzz.llm`) | `aisec.core.models.findings_document` |
| `running_images` (in `aisec.agents.recon_host`) | `aisec.ingest.host.running_images` |

## v0.1.0 - 2026-12-20

First public release: attack paths for AWS, Kubernetes and EKS; read-only collectors for cloud, clusters, Linux
hosts and websites; AI security scanners (MCP, RAG documents, model files, CI agents), input guard and MCP gateway;
ingestion of the main open-source scanners; triage with CISA KEV, EPSS and attack paths; remediation proposals
behind a human approval gate with Cloud Custodian and Kubernetes executors; reports, SARIF, OCSF and AI-BOM; lab-only
LLM, API and policy fuzzers.
