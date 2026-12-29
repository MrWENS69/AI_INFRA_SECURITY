# aisec - AI Cloud Security Platform

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MrWENS69/AI_INFRA_SECURITY/badge)](https://scorecard.dev/viewer/?uri=github.com/MrWENS69/AI_INFRA_SECURITY)
[Documentation site](https://mrwens69.github.io/AI_INFRA_SECURITY/) · [Wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki)

Self-hosted security platform for cloud, Kubernetes, servers and AI systems: it finds what is exposed, ranks it by
real exploitability, proposes fixes, applies them only after a human approves, and checks that they worked. It also
covers the new attack surface that AI brings: agents, their tools (MCP), their documents, their models and the CI
jobs that run them.

## Install

Six ways, each one exercised by the CI of this repository.

From [PyPI](https://pypi.org/project/ai-infra-sec/), on Linux, macOS and Windows, with Python 3.11 or later. The
package is `ai-infra-sec`, the command is `aisec`:

```bash
uv tool install ai-infra-sec             # or: pipx install ai-infra-sec
aisec doctor                             # what works on this machine
uvx --from ai-infra-sec aisec doctor     # or without installing; always with --from, the command is not the package
```

With [Homebrew](https://brew.sh/), on macOS and Linux:

```bash
brew install MrWENS69/tap/ai-infra-sec
```

On Windows, the first block is the native way, in PowerShell or Windows Terminal, once
[uv](https://docs.astral.sh/uv/) is there (`pip install ai-infra-sec` works too, in a virtual environment). The
container image below runs with Docker Desktop, and everything on this page runs in WSL2; those two are not run
on Windows by the CI.

From a checkout, with Python 3.11 or later and [uv](https://docs.astral.sh/uv/). It is what the quick start
below uses, and what you need to work on aisec:

```bash
git clone https://github.com/MrWENS69/AI_INFRA_SECURITY.git && cd AI_INFRA_SECURITY
uv sync
```

As a container, for amd64 and arm64. The image of each release is signed and carries its SBOM and its build
provenance; [how to check it, and how to run it on a server](docs/DEPLOY.md):

```bash
podman pull ghcr.io/mrwens69/aisec:latest             # or: docker pull
podman run --rm ghcr.io/mrwens69/aisec:latest doctor  # what is available inside the image
```

A smaller image, without the external scanners, has tags that end in `-light` (`latest-light`). On Arch Linux, each
release carries a `PKGBUILD` for [`makepkg`](docs/GETTING-STARTED.md#on-arch-linux).

In a Kubernetes cluster, with the Helm chart of this repository. It runs the same image and scans the cluster it
runs in, read-only; [its settings](docs/DEPLOY.md):

```bash
helm install aisec deploy/helm/aisec --namespace aisec --create-namespace
```

With [Nix](https://nixos.org/), from the flake of this repository, with nothing to install first. It takes the
branch in development, and its Python packages are those of nixpkgs, not the ones the project is tested with:
[the versions, and what is checked](docs/GETTING-STARTED.md#with-nix).

```bash
nix run github:MrWENS69/AI_INFRA_SECURITY -- doctor
```

In a CI job, [the GitHub Action](#in-your-ci-and-before-each-commit) needs no installation.

## Quick start

```bash
uv sync                                   # Python dependencies (uv only: docs/GETTING-STARTED.md)
uv run aisec audit ai .                   # every AI check of a project, one report
uv run aisec doctor                       # what works on this machine, and how to enable the rest
```

`aisec audit ai` writes `out/audit-ai/latest-report.html`: MCP configurations and agent settings, AI agents in
GitHub Actions, documents meant for a RAG pipeline, model files. Nothing is sent anywhere, no model is loaded.

To watch your own systems, start from a profile (`host`, `containers`, `ai-agents`, `web`, `k8s`, `cloud`, `code`) and
turn on one module at a time; [the modules, and what each one needs](docs/MODULES.md):

```bash
uv run aisec modules                       # what aisec can watch, and what is worth adding on this machine
uv run aisec doctor --suggest              # what runs here that no module of your configuration watches
uv run aisec init --profile host           # writes config/ and says which values to fill in: a server, a key file...
uv run aisec config check -c config/aisec.yaml   # is the file valid, and what is read in which order
uv run aisec collect -c config/aisec.yaml  # run the collectors that are due, once
uv run aisec watch -c config/aisec.yaml    # collect, triage, report, again and again
uv run aisec dashboard --kb data/aisec.db  # a local page: the last run, the open findings, the proposed fixes
```

The whole autonomous loop on local labs (nothing touches a real cloud):

```bash
MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]==5.2.7" moto_server -H 127.0.0.1 -p 15000 &
uv run aisec demo aws                     # attack paths -> proposal -> approval -> fix -> verification
```

`aisec lab` starts targets that are weak on purpose, on this machine only: a simulated agent (`llm-app`), a real local
model with tools (`llm-agent`, needs Ollama), an API (`api`), and a training run, clean or poisoned (`training`).

### In your CI and before each commit

```yaml
# .github/workflows/aisec.yml of any repository: AI checks, findings in code scanning and the job summary
jobs:
  aisec:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write}
    steps:
      - uses: actions/checkout@v7   # versions are shown to be readable: pin both actions to their commit SHA
      - uses: MrWENS69/AI_INFRA_SECURITY@v0.8.2
        with: {fail-on: high}
```

The same checks as pre-commit hooks (`aisec-scan-workflows`, `aisec-scan-mcp`, `aisec-scan-docs`,
`aisec-scan-model`): see `.pre-commit-hooks.yaml` and [the guide](docs/GETTING-STARTED.md#in-ci-and-before-each-commit).
For GitLab CI, `ci/gitlab/aisec.gitlab-ci.yml` is a job template that writes a GitLab SAST report.

## What it covers

| Area | Commands | What it finds |
|---|---|---|
| AI agents and MCP | `aisec scan mcp`, `aisec scan agents`, `aisec scan agent-config`, `aisec mcp-gateway` | unpinned or poisoned MCP servers, secrets in configs, tool descriptions with hidden instructions, descriptions that change after approval, auto-approved tools; CrewAI / LangChain / AutoGen agents that run code on the host, get a shell or loop without a limit; code or npm packages that start a coding agent with its approvals off; a gateway that only lets approved tools through, screens tool results for prompt injection and can ask the user before a call. AI findings carry their OWASP (LLM and agentic applications) and MITRE ATLAS identifiers |
| AI supply chain | `aisec scan docs`, `aisec scan model` (files and `hf:` repositories), `aisec scan workflows`, `aisec scan training` | hidden instructions in RAG documents (CSS, comments, invisible Unicode, five languages besides English; office documents, PDF, the metadata of images and, with an OCR engine, the text they show), model files that run code on load, CI agents anyone can steer through an issue; in a training run, against the record you approved: new rows that share a new word and one label (a planted trigger), rows relabelled or removed, a training setting or a code file that changed, a quality number that fell; an agent that learns from an environment made to teach it something (`--traces`), and a participant of a federated learning that sends a multiplied or copied update (`--rounds`) |
| LLM applications | `aisec sast --profile llm`, `aisec sast --profile mcp`, `aisec fuzz llm`, `aisec fuzz training-data` | model output reaching eval / a shell / SQL / HTML, agents with a shell or a REPL; a lab fuzzer (OWASP LLM 2025) with garak, promptfoo and PyRIT bridges, input guards; a fine-tuned model whose answers give away what its training data is made of |
| Cloud | `aisec recon aws`, `aisec recon gcp`, `aisec recon azure`, `aisec paths`, `aisec export bloodhound` | the cheapest attack path from the internet to admin, data and secrets (AWS: IAM evaluated like AWS; GCP: role definitions, firewall rules, service accounts; Azure: role assignments, security groups, managed identities), SageMaker / Bedrock posture, the single fix that cuts most paths; the graph for BloodHound CE |
| Cloud and network logs | `aisec ingest` | who ran which model on Amazon Bedrock (CloudTrail, invocation logs), Google Vertex AI (Cloud Audit Logs) or changed an Azure AI account (Activity log), and what is new against the days before; a log of an AWS account stopped or deleted; workloads that talk to model providers (DNS query logs), AI services reached from outside (VPC Flow Logs) |
| Kubernetes | `aisec recon k8s`, `aisec fuzz k8s`, `aisec scan kubescape` | exposed services, service-account tokens, RBAC escalation, privileged pods, EKS paths into the AWS account, exposed AI workloads (Ray, Jupyter, MLflow, model servers, vector databases); Kyverno policies checked against risky pod shapes, NSA / CIS / MITRE frameworks (Kubescape) |
| Servers and sites | `aisec recon host`, `aisec recon web`, `aisec recon net`, `aisec recon vault`, `aisec scan nuclei`, `aisec scan zap`, `aisec scan network` | Linux: SSH, patching, Nginx / TLS, backups, containers, accounts, sudo, cron; Windows: services, shares, Remote Desktop, firewall, Defender, missing security updates (read-only, over SSH or on the machine itself); the attack path from an open port to root (`aisec paths`), through the cloud account when the host is one of its instances; HashiCorp Vault or OpenBao: TLS, seal state, audit; what really answers on the ranges you own; what the internet gets from a site: TLS, headers, exposed `.git` / `.env`, API keys in JavaScript, open Ollama / model APIs and MCP servers, Jupyter / Ray / MLflow / LiteLLM / vector databases answering without credentials, WordPress / Drupal / Joomla versions and plugins with their known vulnerabilities, xmlrpc, debug tools left on |
| Code and dependencies | `aisec sast`, `aisec scan image`, `aisec scan iac`, `aisec scan secrets`, `aisec research sbom`, `aisec research versions`, `aisec research gaps` | Semgrep profiles (PHP with Laravel / Symfony / WordPress, JavaScript / TypeScript, Go, Java, shell, LLM apps and model loading, MCP servers, AI infrastructure in Terraform, AI container images; `--profile auto`), OSV advisories for SBOMs, images, lockfiles and every version an inventory shows, secrets in the git history (TruffleHog); newly exploited CVEs: do they run here, can aisec detect them |
| Source control | `aisec recon github` | default branch rules and bypasses, what the Actions token may do, deploy keys that can push, webhooks in clear or unsigned, open secret / Dependabot / code-scanning alerts |
| Source control: GitLab | `aisec recon gitlab` | on gitlab.com or your own server: who can push to the default branch, which branches receive the CI secrets, the job token, runners, webhooks, deploy keys and tokens that write, never expire or are unused |
| Source control: Gitea, Forgejo | `aisec recon gitea` | on your server: which branch rule really applies and what it holds back, tags, deploy keys that can push, webhooks and mirrors in clear, variables that should be secrets |
| Source control: Azure DevOps | `aisec recon azure-devops` | branches without a required policy, who may bypass the policies, approvals that do not hold, what the token of a pipeline reaches, secrets given to pull requests from forks, variables and service connections open to every pipeline |
| Source control: Bitbucket Cloud | `aisec recon bitbucket` | main branches every writer can push to, merge checks that only warn, variables that are not secured, webhooks, forks of private repositories |
| Build server: Jenkins | `aisec recon jenkins` | on your server: what anyone reads or runs without an account, whether every account is an administrator, builds on the server itself, jobs that run what a stranger writes in a pull request, keys written in jobs, plugins with a published warning |
| Deployment: Argo CD | `aisec recon argocd` | on your server: what anyone sees or deploys without an account, projects that take any repository and deploy anywhere, tokens that never end, clusters and repositories that are not checked, keys written in applications, the version's known vulnerabilities |
| Image registries of the clouds | `aisec recon aws`, `aisec recon azure`, `aisec recon gcp`, `aisec recon github` | Amazon ECR, Azure Container Registry, Google Artifact Registry, ghcr.io: who can push or pull without being one of yours, tags that can be put on another image, images that nobody scans or signs |
| Package repository: Sonatype Nexus | `aisec recon nexus` | on your server: what anyone downloads or replaces without an account, public packages that can take the place of yours, versions that can be replaced, accounts that reach every repository, sign-in by a header |
| Package repository: JFrog Artifactory | `aisec recon artifactory` | on your server: what anyone downloads or replaces without an account, access tokens that never end, public packages that can take the place of yours, accounts that can change every repository |
| Image registry: Harbor | `aisec recon harbor` | on your server: who pulls without an account, which tags can be replaced by another image, whether images are scanned, signed and held back, robot accounts that reach every project, open sign-up |
| LLM gateway: LiteLLM | `aisec recon litellm` | on your server: what anyone uses without a key, a provider's key that a caller can have sent elsewhere, accounts that become administrators, keys without an end or a budget, providers and tools that are not checked, the version's known vulnerabilities |
| LLM front end: Open WebUI | `aisec recon open-webui` | on your server: what a stranger is told without signing in, who becomes an administrator, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on any path, LDAP without TLS |
| Model registry: MLflow | `aisec recon mlflow` | on your server: who can replace a model production loads, models that run code when they are loaded, models of unknown origin, keys left in tags and parameters |
| Experiment tracking: Weights & Biases | `aisec recon wandb` | projects anybody can open, their models with them; teams that can make one public; webhooks over plain HTTP |
| Runtime | Falco log, MCP gateway log, LLM gateway log, OpenTelemetry GenAI traces, audit log of Open WebUI, Linux audit log on the model files, web proxy log on the Hugging Face Hub, access log of a web or model server, `aisec export sigma` | runtime alerts grouped per workload, raised when the workload is on an attack path, with a quarantine proposal for the pod |
| The loop | `aisec run`, `aisec watch`, `aisec approvals`, `aisec dashboard` | ingestion of Prowler, Semgrep, Trivy, Snyk, SARIF, Custodian, garak, promptfoo, PyRIT, OSV...; triage by CISA KEV, EPSS, exposure, attack paths and the team's past decisions; drift; proposals; approval gate; Cloud Custodian / Kubernetes execution with verification; Markdown / HTML report with trends, a local web page to read the findings and decide on the fixes, SARIF, GitLab SAST and OCSF export, AI bill of materials (CycloneDX 1.6) and what changed between two (`aisec aibom diff`), Slack / e-mail / webhook |

## Up to date every day

A scheduled run refreshes the threat intelligence every morning (CISA KEV, EPSS, public exploits from Metasploit,
Exploit-DB and nuclei, NVD records, GitHub advisories) and opens or updates one `daily-intel` issue when a CVE of an
open finding enters KEV, gets a weaponized exploit or becomes likely to be exploited, and one `detection-gap`
issue for each newly exploited CVE that aisec cannot detect yet (closed once it can). An hour later the whole pipeline
runs with the latest scanner rules (Semgrep registry, Trivy database, nuclei templates), the live labs and the LLM red
team, so a regression or a new risk shows up the same day. `aisec watch` does the same on your own systems.

## Safe by design

- **Scope guard**: active checks (fuzzers, nuclei, web checks, remote MCP servers) only target lab hosts unless a
  host is listed and `--authorized` confirms written permission.
- **Human approval**: destructive remediations are proposals; they run only after `aisec approvals approve`, with a
  dry run first and a verification after.
- **Nothing executed that you did not write**: stdio MCP servers are never started by the scanners, model files are
  decoded without being loaded, workflows and documents are parsed, never run.
- **No secret kept**: inventories hold variable and header names, key types and fingerprints, never values; command
  lines and tool results are not logged.
- **Supply chain of its own**: GitHub Actions pinned by commit SHA, downloaded binaries checked against SHA-256, uv
  lockfile, and the CI runs aisec on this repository.

## Documentation

The [wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki) is the map; the guides below are the reference.

- [First steps](docs/FIRST-STEPS.md): install, a first report and the whole loop on local labs in about 15 minutes.
- [Getting started](docs/GETTING-STARTED.md): every feature with the commands to run it, by section.
- [Field testing](docs/FIELD-TESTING.md): the checks still to do on real systems, and what to report back.
- [Deploy on a server or in a cluster](docs/DEPLOY.md): rootless container (Podman quadlet), systemd timer, or the Helm chart.
- [Notifications](docs/NOTIFICATIONS.md): Slack, e-mail, webhook.
- [Architecture](docs/ARCHITECTURE.md): the package layers, what may import what, and where new code goes.
- [Design notes, measured results and opinions](docs/AUTONOMOUS-AGENTS-AND-LLM-FUZZING.md).
- [Changelog](CHANGELOG.md): what changed in each version, and the Python modules that moved.

## Project layout

- `aisec/`: the platform, in layers ([architecture](docs/ARCHITECTURE.md)): `core/` (findings, knowledge base,
  triage, drift, notifications), `ai/` (MCP, documents, models, CI agents, guard, MCP gateway), `paths/` (attack
  paths), `collectors/` (cloud, Kubernetes, hosts, web, images, code), `ingest/` (scanner parsers), `remediations/`
  (proposals and executors), `exports/` (report, SARIF, OCSF, AI-BOM), `redteam/` (lab-only fuzzers and targets)
- `tests/`: the pytest suite and real scanner / cloud fixtures (`uv run pytest -q`)
- `policies/`: Cloud Custodian and Kyverno policies with their tests
- `lab/`: deliberately weak lab targets (mock AWS seed, GCP and Azure API labs, Kubernetes API server, Linux host, OpenAPI specs)
- `deploy/`: server image and units; `config/`: configuration examples; `docs/`: documentation

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md); rules for AI coding agents are in [AGENTS.md](AGENTS.md). To report a
vulnerability, see [SECURITY.md](SECURITY.md). Everything in the repository is in English.

A public, read-only copy is on [GitLab](https://gitlab.com/MrWENS69/AI_INFRA_SECURITY); issues and pull requests are
handled here, on GitHub. To cite the project, see [CITATION.cff](CITATION.cff).

## License

Apache License 2.0, see [LICENSE](LICENSE).
