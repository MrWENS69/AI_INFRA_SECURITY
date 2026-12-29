# aisec - AI Cloud Security Platform

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MrWENS69/AI_INFRA_SECURITY/badge)](https://scorecard.dev/viewer/?uri=github.com/MrWENS69/AI_INFRA_SECURITY)
[Wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki) · [Documentation site](https://mrwens69.github.io/AI_INFRA_SECURITY/)

Self-hosted security platform for cloud, Kubernetes, servers and AI systems: it finds what is exposed, ranks it by
real exploitability, proposes fixes, applies them only after a human approves, and checks that they worked. It also
covers what AI brings: agents, their tools (MCP), their documents, their models and the CI jobs that run them.

## An example

A project with two files. An agent is given a tool server, in `.mcp.json`:

```json
{"mcpServers": {"notes": {"command": "npx", "args": ["-y", "notes-mcp"], "autoApprove": ["*"]}}}
```

And it reads `docs/returns.md`, where somebody hid an order for it in an HTML comment. What `aisec audit ai .` says:

```text
MCP configurations and agent settings: 1 scanned, 1 high, 1 medium
    - Every tool of MCP server notes runs without asking
    - MCP server notes runs an unpinned package (notes-mcp)
documents (docs): 1 scanned, 1 high
    - Hidden instructions for AI models: docs/returns.md
report: out/audit-ai/latest-report.html (and out/audit-ai/report-run1.md)
```

Nothing is sent anywhere, the server is not started, and no model is loaded.

## Install

On Linux, macOS and Windows, with Python 3.11 or later. The package is `ai-infra-sec`, the command is `aisec`:

```bash
uv tool install ai-infra-sec             # or: pipx install ai-infra-sec
uvx --from ai-infra-sec aisec doctor     # or without installing
brew install MrWENS69/tap/ai-infra-sec   # or with Homebrew, on macOS and Linux
```

A signed container image, a Helm chart, Nix, Arch Linux or a checkout:
[all the ways to install it](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Install).

## The commands to start with

```bash
aisec audit ai .                         # every AI check of a project, one report
aisec doctor                             # what works on this machine, and how to enable the rest
aisec init --profile host                # a configuration to watch your own systems
aisec watch -c config/aisec.yaml         # collect, triage, report, again and again
```

Then: [the quick start](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Quick-start), and
[in your CI or before each commit](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/CI-integration).

## What it covers

- **AI**: MCP servers, coding agents and their instruction files, documents, models, training runs, LLM applications and
  the logs of what they are asked ([the risks, and the check for each](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/AI-security))
- **Cloud and Kubernetes**: AWS, GCP, Azure and clusters, with the attack paths from the internet to your data
- **Servers, networks and sites**: Linux and Windows hosts, what really answers on your ranges, what a site gives away
- **Code and what delivers it**: source, dependencies, images, secrets; GitHub, GitLab, Gitea, Azure DevOps, Bitbucket,
  Jenkins, Argo CD, Nexus, Artifactory, Harbor
- **AI platforms**: LiteLLM, Open WebUI, MLflow, Weights & Biases

[Every command, and what it finds](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Collectors-and-scanners).

## Safe by design

It reads; a fix that changes something waits for your approval. Active checks refuse a target you did not say is yours.
Secrets are never kept. What could not be checked is said, and never passes for a good result.
[The details](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Safe-by-design).

## More

- The [wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki) is the map; [first steps](docs/FIRST-STEPS.md) is a tour
  of 15 minutes, and [getting started](docs/GETTING-STARTED.md) has every feature with its commands.
- What changed in each version: [changelog](CHANGELOG.md).
- To contribute: [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability: [SECURITY.md](SECURITY.md).

## Thanks and license

aisec stands on the work of others: Prowler, Semgrep, Trivy, nuclei, ZAP, TruffleHog, Kubescape, Kyverno, Cloud Custodian,
garak, promptfoo and PyRIT for the scans and the fixes; CISA KEV, EPSS, OSV, NVD, OWASP and MITRE ATLAS for the knowledge.
Thank you to the people who make them.

Apache License 2.0, see [LICENSE](LICENSE).
