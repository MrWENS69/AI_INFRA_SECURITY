# Modules

<!-- Generated from aisec/data/modules.yaml by `aisec modules --markdown`. Do not edit by hand. -->

What aisec can watch, one module at a time: what each brings, what it needs, and the fragment that turns it
on. `aisec modules` shows the same table with the state of each module on your machine and in your
configuration; `aisec init --profile <name>` writes the fragments of a profile; `aisec modules enable <id>`
writes one.

## Profiles

| Profile | For | Modules it writes |
|---|---|---|
| `host` | A server: its services, accounts, updates and what it exposes | `intel`, `host` |
| `containers` | The container images that run, and their known vulnerabilities | `intel`, `containers` |
| `ai-agents` | What AI agents are given: MCP servers, instructions, models, documents | `intel`, `ai-agents`, `ai-data` |
| `web` | Your sites, seen from outside | `intel`, `web`, `web-nuclei` |
| `k8s` | A Kubernetes cluster and its attack paths | `intel`, `k8s` |
| `cloud` | AWS, GCP and Azure accounts and their attack paths | `intel`, `cloud-aws`, `cloud-gcp`, `cloud-azure` |
| `code` | Source code, infrastructure as code and repository settings | `intel`, `code`, `github` |

## The modules

| Module | What it covers | Collectors | Mode | Needs |
|---|---|---|---|---|
| [`intel`](#intel) | CISA KEV, EPSS and public exploits; an alert when an open finding's CVE becomes exploited | `intel` | read-only | - |
| [`host`](#host) | read-only checks over SSH: services and what they listen on, accounts, updates, hardening, containers, and the attack paths from an open port to root | `recon-host` | read-only | `ssh` |
| [`secret-store`](#secret-store) | HashiCorp Vault or OpenBao: the address it answers on, TLS, seal state, audit devices | `recon-vault` | active | - |
| [`containers`](#containers) | known vulnerabilities of the images that run on a host, and of lockfiles (OSV, Trivy) | `sbom` | read-only | `trivy` |
| [`images`](#images) | Trivy on the images you list: vulnerabilities, secrets, misconfigurations | `scan-image` | read-only | `trivy` |
| [`ai-agents`](#ai-agents) | MCP servers and their tool descriptions, the files that instruct coding agents, AI agents in CI | `scan-mcp`, `scan-agent-config`, `scan-workflows` | read-only | - |
| [`ai-data`](#ai-data) | model files that run code when loaded, Hugging Face repositories, hidden instructions in RAG documents, what changed in a training run (data, configuration, measurements), what an agent learns from, the updates of a federated learning | `scan-model`, `hf-models`, `scan-docs`, `scan-training` | read-only | - |
| [`ai-traffic`](#ai-traffic) | logs of the MCP gateway, of an LLM gateway, OpenTelemetry GenAI traces, audit log of Open WebUI: injections, secrets, tools, changed chat histories | `mcp-gateway-log`, `llm-gateway-log`, `otel-genai-log`, `open-webui-log` | read-only | - |
| [`model-files`](#model-files) | the audit log of Linux (auditd) on the folders of the models: who looked for them, who copied the weights | `linux-audit-log` | read-only | `auditd` |
| [`hub-traffic`](#hub-traffic) | the access log of a web proxy that opens TLS (Squid): a repository of the Hub used as a mailbox for orders and results, writes to repositories that are not yours | `hub-proxy-log` | read-only | - |
| [`ai-scans`](#ai-scans) | the access log of a web server (nginx, Apache, Caddy, Traefik), of Ollama or of uvicorn (vLLM, LiteLLM): an AI service that was found from the Internet, addresses that look for one, a client that tries the names of webhooks | `access-log` | read-only | - |
| [`web`](#web) | TLS, redirects, headers, cookies, exposed files, AI services that answer, CMS versions (GET only) | `recon-web` | active | - |
| [`web-nuclei`](#web-nuclei) | the community's templates for known flaws and exposures, without the intrusive ones | `scan-nuclei` | active | `nuclei` |
| [`web-zap`](#web-zap) | ZAP's passive scan of a site, in its pinned image | `zap-baseline` | active | `docker` or `podman` |
| [`network`](#network) | a TCP connect scan of the ranges you own; ports that answer though the cloud says they are closed | `scan-network` | active | - |
| [`k8s`](#k8s) | read-only inventory of a cluster and its attack paths; admission policies that do not hold | `recon-k8s` | read-only | - |
| [`k8s-kubescape`](#k8s-kubescape) | the NSA and CIS frameworks on a cluster, results kept on this machine | `scan-kubescape` | read-only | `kubescape` |
| [`runtime-falco`](#runtime-falco) | the new lines of a Falco JSON log at each cycle | `falco-log` | read-only | - |
| [`cloud-aws`](#cloud-aws) | read-only inventory of an AWS account, its image registry included, and the paths to its administrators and data | `recon-aws` | read-only | `boto3` (Python) |
| [`cloud-gcp`](#cloud-gcp) | read-only inventory of a GCP project, its image registry included, and its attack paths | `recon-gcp` | read-only | - |
| [`cloud-azure`](#cloud-azure) | read-only inventory of an Azure subscription, its image registries and Microsoft Entra ID included, and its attack paths | `recon-azure` | read-only | - |
| [`cloud-logs`](#cloud-logs) | AWS CloudTrail for Amazon Bedrock, the Azure Activity log, Google Cloud Audit Logs for Vertex AI, DNS query logs and VPC Flow Logs synced to a folder: what is new or odd | `cloud-logs` | read-only | - |
| [`code`](#code) | Semgrep profiles on a project, Trivy on Dockerfiles, Kubernetes manifests, Helm charts and Terraform | `sast`, `scan-iac` | read-only | `uvx`, `trivy` |
| [`code-secrets`](#code-secrets) | TruffleHog on every commit of a repository; a raw secret is never kept | `scan-secrets` | read-only | `trufflehog` |
| [`github`](#github) | branch rules, the Actions token, deploy keys, webhooks, security alerts, container images | `github-posture` | read-only | - |
| [`gitlab`](#gitlab) | protected branches and tags, CI/CD variables, the job token, runners, webhooks, keys and tokens, on gitlab.com or on your server | `gitlab-posture` | read-only | - |
| [`gitea`](#gitea) | branch and tag protection, webhooks, deploy keys, Actions variables, mirrors, on your Gitea or Forgejo server | `gitea-posture` | read-only | - |
| [`harbor`](#harbor) | public projects, tags that can be replaced, image scans and signatures, robot accounts, webhooks, sign-up, on your Harbor server | `harbor-posture` | read-only | - |
| [`mlflow`](#mlflow) | who can replace a model production loads, models that run code when they are loaded, models of unknown origin, keys left in tags and parameters, on your MLflow server | `mlflow-posture` | read-only | - |
| [`nexus`](#nexus) | what is open without an account, packages that can be replaced, a stranger's package that can take the place of yours, accounts, sign-in by a header, on your Nexus server | `nexus-posture` | read-only | - |
| [`artifactory`](#artifactory) | what is open without an account, tokens that never end, a stranger's package that can take the place of yours, accounts that can change every repository, on your Artifactory server | `artifactory-posture` | read-only | - |
| [`azure-devops`](#azure-devops) | branch policies and who may bypass them, what the token of a pipeline reaches, secrets given to pull requests from forks, variables, service connections, service hooks, in your Azure DevOps organization | `azure-devops-posture` | read-only | - |
| [`bitbucket`](#bitbucket) | branch restrictions, merge checks that only warn, variables that are not secured, webhooks, forks of private repositories, in your Bitbucket workspace | `bitbucket-posture` | read-only | - |
| [`wandb`](#wandb) | projects anybody can open, teams that can make one public, webhooks over plain HTTP, at Weights & Biases | `wandb-posture` | read-only | - |
| [`jenkins`](#jenkins) | what is open without an account, who is an administrator, builds on the server itself, jobs that run a stranger's code, keys written in jobs, on your Jenkins server | `jenkins-posture` | read-only | - |
| [`argocd`](#argocd) | what a stranger can see or deploy, projects that hold nothing back, tokens that never end, clusters and repositories that are not checked, keys written in applications, on your Argo CD server | `argocd-posture` | read-only | - |
| [`litellm`](#litellm) | what anybody can use without a key, a provider's key that can be sent elsewhere, who becomes an administrator, keys without an end or a budget, providers and tools that are not checked, on your LiteLLM gateway | `litellm-posture` | read-only | - |
| [`open-webui`](#open-webui) | what a stranger is told without signing in, accounts that get too much, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on any path, LDAP and SSO, on your Open WebUI server | `open-webui-posture` | read-only | - |
| [`known-vulnerabilities`](#known-vulnerabilities) | every product version in your inventories against OSV, and new CISA KEV entries against what runs | `version-match`, `kev-match` | read-only | - |

**Mode.** `read-only`: it reads files, an API or a host with read commands. `active`: it sends requests to
a target you name. An active collector, and any collector that reaches a host that is not a lab host,
needs `authorized: true`: you own the target, or you have written permission. No fragment is ever written
with it.

**The radar.** `aisec doctor --suggest` says which of these modules are worth adding on a machine, and
why. It only recommends, unless `radar: enable-read-only` is set in `aisec.yaml`: it may then turn on, by
itself, `runtime-falco` and `known-vulnerabilities`, which read what aisec
already has or a local file, reach no target and need no credential. Every other module is turned on by a
person.

## Writing a fragment, by hand or with a tool

A fragment is a YAML file of `config.d/`, beside `aisec.yaml`. The rules are the same for a person and for
a program or an LLM that writes one after looking at a machine:

1. It holds entries of `collect`, `scope`, `vex`, `crown_jewels` and `fuzz`, and nothing else. A single value
   (the knowledge base, the model, the threshold) is set in `aisec.yaml` alone.
2. Each collector entry has a `kind` and, when the same kind is used twice, a `name` of its own. Its settings
   and their types are in the schema: [`config.d.schema.json`](config.d.schema.json), or
   `aisec config schema --fragment`.
3. No secret in a value. A setting whose name ends in `_env` takes the NAME of an environment variable.
4. Never `authorized: true` from a tool: write `authorized: false` and leave the decision to the owner.
5. A file is named `<two digits>-<what it watches>.yaml`; files are read in the byte order of their names,
   and collectors run in that order (an inventory before what reads it).
6. What a tool proposes goes to `config.d/proposed/`, which is never read: a person moves it up a folder.
7. `aisec config check -c aisec.yaml` is the judge: exit 0 when the whole configuration is valid.

## intel

**Threat intelligence.** CISA KEV, EPSS and public exploits; an alert when an open finding's CVE becomes exploited.

- Collectors: `intel`
- Mode: read-only
- Profiles: `host`, `containers`, `ai-agents`, `web`, `k8s`, `cloud`, `code`
- Reads `NVD_API_KEY`: optional, with `nvd: true`: the NVD answers faster. Least permission: a free key, no right on anything.
- Reads `GITHUB_TOKEN`: optional, with `ghsa: true`: more than 60 requests an hour to the GitHub advisories. Least permission: none: the advisories are public.

`config.d/05-intel.yaml`:

```yaml
collect:
  - kind: intel
    every_hours: 24
    # nvd: true           # + CVE records (CVSS, CWE) of open findings
    # ghsa: true          # + GitHub reviewed advisories
```

## host

**Linux and Windows hosts.** Read-only checks over SSH: services and what they listen on, accounts, updates, hardening, containers, and the attack paths from an open port to root.

- Collectors: `recon-host`
- Mode: read-only (`authorized: true` for a target that is not a lab host)
- Profiles: `host`
- Needs the program `ssh`
- On the host: an unprivileged user with your public key. No sudo, nothing is written on it.

`config.d/10-host.yaml`:

```yaml
collect:
  - kind: recon-host
    name: <server name>
    target: ssh://<user>@<host>                # or `local`: the machine aisec runs on, not in a container
    identity: <path to a private key file>     # or leave out: keys of the SSH agent
    known_hosts: <path to a known_hosts file>  # host keys are always checked
    authorized: false     # true once you own this host or may inspect it (not needed for a lab host)
    # private_interfaces: [wg0, "tailscale*"]  # a sensitive service that listens elsewhere is reported
    # cloud_instance: i-0123456789abcdef0      # the cloud instance it is: attack paths through both
    every_hours: 24
```

## secret-store

**Vault-compatible secret store.** HashiCorp Vault or OpenBao: the address it answers on, TLS, seal state, audit devices.

- Collectors: `recon-vault`
- Mode: active (`authorized: true` for a target that is not a lab host)
- Profiles: none: `aisec modules enable secret-store`
- Reads `VAULT_AUDIT_TOKEN`: optional: to list the audit devices. Least permission: read and sudo on sys/audit, nothing else.

`config.d/15-secret-store.yaml`:

```yaml
collect:
  - kind: recon-vault
    name: <store name>
    url: https://127.0.0.1:8200
    token_env: VAULT_AUDIT_TOKEN   # the NAME of the variable, never the token
    # ca_cert: <authority.pem>     # for a certificate signed by your own authority
    # scope: [<store host>]        # a store that is not on this machine: listed here...
    # authorized: false            # ...and true once you may inspect it
    every_hours: 24
```

## containers

**Running containers.** Known vulnerabilities of the images that run on a host, and of lockfiles (OSV, Trivy).

- Collectors: `sbom`
- Mode: read-only
- Profiles: `containers`
- Needs the program `trivy`
- It reads the containers found by a `recon-host` collector: add the module `host` first.

`config.d/20-containers.yaml`:

```yaml
collect:
  - kind: sbom
    name: runtime
    images_from: <server name>    # the name of your recon-host collector: every container it found
    # platform: linux/arm64       # on arm64 servers
    every_hours: 24
```

## images

**Container images by name.** Trivy on the images you list: vulnerabilities, secrets, misconfigurations.

- Collectors: `scan-image`
- Mode: read-only
- Profiles: none: `aisec modules enable images`
- Needs the program `trivy`

`config.d/25-images.yaml`:

```yaml
collect:
  - kind: scan-image
    images: [<registry>/<image>:<tag>]
    every_hours: 24
```

## ai-agents

**What AI agents are given.** MCP servers and their tool descriptions, the files that instruct coding agents, AI agents in CI.

- Collectors: `scan-mcp`, `scan-agent-config`, `scan-workflows`
- Mode: read-only (`authorized: true` for a target that is not a lab host)
- Profiles: `ai-agents`
- The project can be mounted read-only. The approved state of the agent files is written once, by you: `aisec scan agent-config <project folder> --write-baseline <file>`.

`config.d/30-ai-agents.yaml`:

```yaml
collect:
  - kind: scan-mcp
    name: agents-mcp
    paths: [<project folder>]
    every_hours: 24
  - kind: scan-agent-config
    name: agents-settings
    path: <project folder>
    baseline: <approved state file>
    every_hours: 24
  - kind: scan-workflows
    name: agents-ci
    paths: [<project folder>]
    every_hours: 24
```

## ai-data

**Models, documents and training data given to AI.** Model files that run code when loaded, Hugging Face repositories, hidden instructions in RAG documents, what changed in a training run (data, configuration, measurements), what an agent learns from, the updates of a federated learning.

- Collectors: `scan-model`, `hf-models`, `scan-docs`, `scan-training`
- Mode: read-only
- Profiles: `ai-agents`
- Reads `HF_TOKEN`: optional: gated or private Hugging Face repositories. Least permission: read.

`config.d/32-ai-data.yaml`:

```yaml
collect:
  - kind: scan-model
    name: models
    paths: [<models folder>]
    every_hours: 24
  - kind: hf-models
    name: hub-models
    repos: [<org>/<name>]
    every_hours: 24
  - kind: scan-docs
    name: rag-documents
    paths: [<documents folder>]
    every_hours: 24
  - kind: scan-training
    name: training-run
    data: [<training data file>]
    code: [<training code and configuration folder>]
    metrics: [<measurements file>]
    # traces: [<file of what an agent did and is trained on>]
    # rounds: [<folder of federated rounds>]
    baseline: <approved record file>
    every_hours: 24
```

## ai-traffic

**AI gateways and traces.** Logs of the MCP gateway, of an LLM gateway, OpenTelemetry GenAI traces, audit log of Open WebUI: injections, secrets, tools, changed chat histories.

- Collectors: `mcp-gateway-log`, `llm-gateway-log`, `otel-genai-log`, `open-webui-log`
- Mode: read-only
- Profiles: none: `aisec modules enable ai-traffic`

`config.d/34-ai-traffic.yaml`:

```yaml
collect:
  - kind: mcp-gateway-log
    path: <mcp gateway log>.jsonl
    every_hours: 1
  - kind: llm-gateway-log
    path: <llm gateway log>.jsonl
    every_hours: 1
  - kind: otel-genai-log
    path: <traces>.jsonl
    every_hours: 1
  - kind: open-webui-log
    path: <data folder of Open WebUI>/audit.log
    every_hours: 24
```

## model-files

**Who opens the model files of a Linux server.** The audit log of Linux (auditd) on the folders of the models: who looked for them, who copied the weights.

- Collectors: `linux-audit-log`
- Mode: read-only
- Profiles: none: `aisec modules enable model-files`
- Needs the program `auditd`
- On the machine that holds the models: one audit rule on their folders, and the right to read the log (root, or the group log_group names in auditd.conf).

`config.d/36-model-files.yaml`:

```yaml
collect:
  - kind: linux-audit-log
    path: /var/log/audit/audit.log
    every_hours: 1
```

## hub-traffic

**What the machines do on the Hugging Face Hub.** The access log of a web proxy that opens TLS (Squid): a repository of the Hub used as a mailbox for orders and results, writes to repositories that are not yours.

- Collectors: `hub-proxy-log`
- Mode: read-only
- Profiles: none: `aisec modules enable hub-traffic`
- The proxy has to open TLS to huggingface.co (ssl_bump in Squid): without it the log holds the name of the site only, and aisec says so. The right to read the log (group proxy on Debian and Ubuntu).

`config.d/37-hub-traffic.yaml`:

```yaml
collect:
  - kind: hub-proxy-log
    path: /var/log/squid/access.log
    # namespaces: [<your organisation on the Hub>]
    every_hours: 1
```

## ai-scans

**Who looks for AI services on your servers.** The access log of a web server (nginx, Apache, Caddy, Traefik), of Ollama or of uvicorn (vLLM, LiteLLM): an AI service that was found from the Internet, addresses that look for one, a client that tries the names of webhooks.

- Collectors: `access-log`
- Mode: read-only
- Profiles: none: `aisec modules enable ai-scans`
- The right to read the log (group adm on Debian and Ubuntu). Behind a load balancer, the log has to hold the address of the client and not the one of the balancer: aisec says so when it does not.

`config.d/38-ai-scans.yaml`:

```yaml
collect:
  - kind: access-log
    path: /var/log/nginx/access.log
    every_hours: 6
```

## web

**Sites seen from outside.** TLS, redirects, headers, cookies, exposed files, AI services that answer, CMS versions (GET only).

- Collectors: `recon-web`
- Mode: active (`authorized: true` for a target that is not a lab host)
- Profiles: `web`

`config.d/40-web.yaml`:

```yaml
collect:
  - kind: recon-web
    name: <site name>
    urls: [https://<site>/]
    scope: [<site host>]
    authorized: false     # true once you own this site or have written permission to test it
    advisories: true      # known vulnerabilities of the CMS and AI service versions seen
    every_hours: 24
```

## web-nuclei

**nuclei templates on your sites.** The community's templates for known flaws and exposures, without the intrusive ones.

- Collectors: `scan-nuclei`
- Mode: active (`authorized: true` for a target that is not a lab host)
- Profiles: `web`
- Needs the program `nuclei`

`config.d/42-web-nuclei.yaml`:

```yaml
collect:
  - kind: scan-nuclei
    name: nuclei
    urls: [https://<site>/]
    scope: [<site host>]
    authorized: false     # true once you own this site or have written permission to test it
    # templates: data/nuclei-templates   # a writable folder, updated at most once a day (this is the default)
    every_hours: 24
```

## web-zap

**OWASP ZAP baseline.** ZAP's passive scan of a site, in its pinned image.

- Collectors: `zap-baseline`
- Mode: active (`authorized: true` for a target that is not a lab host)
- Profiles: none: `aisec modules enable web-zap`
- Needs the program `docker` or `podman`

`config.d/44-web-zap.yaml`:

```yaml
collect:
  - kind: zap-baseline
    name: zap
    urls: [https://<site>/]
    scope: [<site host>]
    authorized: false     # true once you own this site or have written permission to test it
    minutes: 1
    every_hours: 24
```

## network

**What really answers on your ranges.** A TCP connect scan of the ranges you own; ports that answer though the cloud says they are closed.

- Collectors: `scan-network`
- Mode: active (`authorized: true` for a target that is not a lab host)
- Profiles: none: `aisec modules enable network`

`config.d/46-network.yaml`:

```yaml
collect:
  - kind: scan-network
    name: network
    targets: [<CIDR or host>]
    scope: [<CIDR or host>]
    authorized: false     # true once these ranges are yours or you have written permission to scan them
    max_hosts: 256
    every_hours: 24
```

## k8s

**Kubernetes cluster.** Read-only inventory of a cluster and its attack paths; admission policies that do not hold.

- Collectors: `recon-k8s`
- Mode: read-only
- Profiles: `k8s`
- Reads `KUBECONFIG`: optional: the kubeconfig to use when the fragment names none. Least permission: get and list; secrets are read as names only.

`config.d/50-k8s.yaml`:

```yaml
collect:
  - kind: recon-k8s
    name: <cluster name>
    kubeconfig: <path to a kubeconfig>   # or `in_cluster: true` when aisec runs in the cluster
    every_hours: 6
```

## k8s-kubescape

**Kubescape frameworks.** The NSA and CIS frameworks on a cluster, results kept on this machine.

- Collectors: `scan-kubescape`
- Mode: read-only
- Profiles: none: `aisec modules enable k8s-kubescape`
- Needs the program `kubescape`

`config.d/52-k8s-kubescape.yaml`:

```yaml
collect:
  - kind: scan-kubescape
    frameworks: [nsa]
    kubeconfig: <path to a kubeconfig>
    every_hours: 24
```

## runtime-falco

**Falco runtime alerts.** The new lines of a Falco JSON log at each cycle.

- Collectors: `falco-log`
- Mode: read-only
- Profiles: none: `aisec modules enable runtime-falco`

`config.d/54-runtime-falco.yaml`:

```yaml
collect:
  - kind: falco-log
    path: /var/log/falco/events.json
    every_hours: 1
```

## cloud-aws

**AWS account.** Read-only inventory of an AWS account, its image registry included, and the paths to its administrators and data.

- Collectors: `recon-aws`
- Mode: read-only
- Profiles: `cloud`
- Needs the Python package `boto3`
- Reads `AWS_PROFILE`: or any other source of the AWS credential chain (SSO, OIDC, an instance role). Least permission: the SecurityAudit managed policy (read-only).

`config.d/60-cloud-aws.yaml`:

```yaml
collect:
  - kind: recon-aws
    name: <account name>
    region: <region>
    every_hours: 24
```

## cloud-gcp

**GCP project.** Read-only inventory of a GCP project, its image registry included, and its attack paths.

- Collectors: `recon-gcp`
- Mode: read-only
- Profiles: `cloud`
- Reads `AISEC_GCP_TOKEN`: an access token; without it the gcloud CLI, when it is installed, is asked for one. Least permission: Viewer and Security Reviewer on the project.

`config.d/62-cloud-gcp.yaml`:

```yaml
collect:
  - kind: recon-gcp
    name: <project name>
    project: <project id>
    every_hours: 24
```

## cloud-azure

**Azure subscription.** Read-only inventory of an Azure subscription, its image registries and Microsoft Entra ID included, and its attack paths.

- Collectors: `recon-azure`
- Mode: read-only
- Profiles: `cloud`
- Reads `AISEC_AZURE_TOKEN`: an access token for Azure management; without it the Azure CLI, when it is installed, is asked for one. Least permission: Reader on the subscription.
- Reads `AISEC_GRAPH_TOKEN`: optional: a token for Microsoft Graph, to read Microsoft Entra ID (`entra: false` leaves it out). Least permission: Application.Read.All and RoleManagement.Read.Directory.

`config.d/64-cloud-azure.yaml`:

```yaml
collect:
  - kind: recon-azure
    name: <subscription name>
    subscription: <subscription id>
    every_hours: 24
```

## cloud-logs

**Cloud logs.** AWS CloudTrail for Amazon Bedrock, the Azure Activity log, Google Cloud Audit Logs for Vertex AI, DNS query logs and VPC Flow Logs synced to a folder: what is new or odd.

- Collectors: `cloud-logs`
- Mode: read-only
- Profiles: none: `aisec modules enable cloud-logs`
- A folder that a bucket of logs is synced to. Keep at least four days of files: what is new is told against the days before.

`config.d/66-cloud-logs.yaml`:

```yaml
collect:
  - kind: cloud-logs
    name: <trail name>
    path: <folder the logs are synced to>
    every_hours: 6
```

## code

**Source code and infrastructure as code.** Semgrep profiles on a project, Trivy on Dockerfiles, Kubernetes manifests, Helm charts and Terraform.

- Collectors: `sast`, `scan-iac`
- Mode: read-only
- Profiles: `code`
- Needs the program `uvx`
- Needs the program `trivy`

`config.d/70-code.yaml`:

```yaml
collect:
  - kind: sast
    name: code
    path: <project folder>
    profile: auto         # or php, js, go, java, shell, llm, mcp, terraform, docker
    every_hours: 24
  - kind: scan-iac
    name: iac
    paths: [<project folder>]
    every_hours: 24
```

## code-secrets

**Secrets in the git history.** TruffleHog on every commit of a repository; a raw secret is never kept.

- Collectors: `scan-secrets`
- Mode: read-only
- Profiles: none: `aisec modules enable code-secrets`
- Needs the program `trufflehog`

`config.d/72-code-secrets.yaml`:

```yaml
collect:
  - kind: scan-secrets
    paths: [<repository>]
    verify: false         # true: ask the providers whether a credential still works (it goes online)
    every_hours: 24
```

## github

**GitHub repository settings.** Branch rules, the Actions token, deploy keys, webhooks, security alerts, container images.

- Collectors: `github-posture`
- Mode: read-only
- Profiles: `code`
- Reads `GITHUB_TOKEN`: the settings of a repository are not public (`GH_TOKEN` is read too); without a token, what a public repository shows to anyone. Least permission: fine-grained, read access to Administration, Webhooks, and the secret scanning, Dependabot and code scanning alerts.

`config.d/74-github.yaml`:

```yaml
collect:
  - kind: github-posture
    repos: [<owner>/<name>]
    every_hours: 24
```

## gitlab

**GitLab project and group settings.** Protected branches and tags, CI/CD variables, the job token, runners, webhooks, keys and tokens, on gitlab.com or on your server.

- Collectors: `gitlab-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable gitlab`
- Reads `GITLAB_TOKEN`: the settings of a project are not public; without a token, what a public project shows to anyone. Least permission: scope `read_api`, role Maintainer on the projects and Owner on the groups.

`config.d/75-gitlab.yaml`:

```yaml
collect:
  - kind: gitlab-posture
    projects: [<group>/<project>]
    # groups: [<group>]          # its settings, the groups under it, and all their projects
    # api: https://<your GitLab server>
    every_hours: 24
```

## gitea

**Gitea and Forgejo repository settings.** Branch and tag protection, webhooks, deploy keys, Actions variables, mirrors, on your Gitea or Forgejo server.

- Collectors: `gitea-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable gitea`
- Reads `GITEA_TOKEN`: the server shows the rules, the webhooks, the keys and the variables to administrators only. Least permission: scopes `read:repository` and `read:organization`, of an administrator of the repositories or an owner of the organizations.

`config.d/76-gitea.yaml`:

```yaml
collect:
  - kind: gitea-posture
    api: https://<your Gitea or Forgejo server>
    organizations: [<organization>]     # its settings, and all its repositories
    # repos: [<owner>/<name>]
    every_hours: 24
```

## harbor

**Harbor registry settings.** Public projects, tags that can be replaced, image scans and signatures, robot accounts, webhooks, sign-up, on your Harbor server.

- Collectors: `harbor-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable harbor`
- Reads `HARBOR_USERNAME`: the account that reads: the server shows the robot accounts and its own settings to few. Least permission: a robot account of the system with every right to list and to read, on the system and on all projects.
- Reads `HARBOR_PASSWORD`: its secret. Least permission: none of its own.

`config.d/77-harbor.yaml`:

```yaml
collect:
  - kind: harbor-posture
    api: https://<your Harbor server>   # every project the account sees
    # projects: [<project>]
    every_hours: 24
```

## mlflow

**MLflow model registry.** Who can replace a model production loads, models that run code when they are loaded, models of unknown origin, keys left in tags and parameters, on your MLflow server.

- Collectors: `mlflow-posture`
- Mode: read-only (`authorized: true` for a target that is not a lab host)
- Profiles: none: `aisec modules enable mlflow`
- Reads `MLFLOW_TRACKING_USERNAME`: the account that reads: the server shows the rights of the others and the webhooks to its administrators only. Least permission: an administrator of MLflow; an ordinary account reads the models it is shown.
- Reads `MLFLOW_TRACKING_PASSWORD`: its password. Least permission: none of its own.

`config.d/78-mlflow.yaml`:

```yaml
collect:
  - kind: mlflow-posture
    api: https://<your MLflow server>   # every model the account sees
    # models: [<model>]
    every_hours: 24
```

## nexus

**Sonatype Nexus Repository settings.** What is open without an account, packages that can be replaced, a stranger's package that can take the place of yours, accounts, sign-in by a header, on your Nexus server.

- Collectors: `nexus-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable nexus`
- Reads `NEXUS_USERNAME`: the account that reads: the server shows its settings to an account only. Least permission: a role with nx-repository-admin-*-*-read, nx-repository-view-*-*-browse, nx-settings-read, nx-users-read, nx-roles-read, nx-privileges-read, nx-capabilities-read.
- Reads `NEXUS_PASSWORD`: its password. Least permission: none of its own.

`config.d/79-nexus.yaml`:

```yaml
collect:
  - kind: nexus-posture
    api: https://<your Nexus server>   # every repository the account sees
    # repos: [<repository>]
    every_hours: 24
```

## artifactory

**JFrog Artifactory settings.** What is open without an account, tokens that never end, a stranger's package that can take the place of yours, accounts that can change every repository, on your Artifactory server.

- Collectors: `artifactory-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable artifactory`
- Reads `ARTIFACTORY_TOKEN`: the access token that reads: the server shows the settings of its repositories to an administrator only. Least permission: applied-permissions/admin; without it, what is not read is listed.

`config.d/80-artifactory.yaml`:

```yaml
collect:
  - kind: artifactory-posture
    api: https://<your Artifactory server>   # every repository the token is shown
    # repos: [<repository>]
    every_hours: 24
```

## azure-devops

**Azure DevOps project settings.** Branch policies and who may bypass them, what the token of a pipeline reaches, secrets given to pull requests from forks, variables, service connections, service hooks, in your Azure DevOps organization.

- Collectors: `azure-devops-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable azure-devops`
- Reads `AZURE_DEVOPS_TOKEN`: Azure DevOps sends its sign-in page instead of the settings to a request without an account. Least permission: scopes Code, Build, Variable Groups, Service Connections, Project and Team, all of them (read); Security (manage) to see who may bypass the policies.

`config.d/81-azure-devops.yaml`:

```yaml
collect:
  - kind: azure-devops-posture
    api: https://dev.azure.com/<organization>   # every project the token sees
    # projects: [<project>]
    every_hours: 24
```

## bitbucket

**Bitbucket Cloud settings.** Branch restrictions, merge checks that only warn, variables that are not secured, webhooks, forks of private repositories, in your Bitbucket workspace.

- Collectors: `bitbucket-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable bitbucket`
- Reads `BITBUCKET_TOKEN`: Bitbucket shows the branch restrictions to an administrator of the repository only. Least permission: scopes read:repository:bitbucket, admin:repository:bitbucket, read:pipeline:bitbucket and read:webhook:bitbucket.

`config.d/82-bitbucket.yaml`:

```yaml
collect:
  - kind: bitbucket-posture
    workspace: <workspace>   # every repository the token sees
    # repos: [<repository>]
    every_hours: 24
```

## wandb

**Weights & Biases projects.** Projects anybody can open, teams that can make one public, webhooks over plain HTTP, at Weights & Biases.

- Collectors: `wandb-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable wandb`
- Reads `WANDB_API_KEY`: W&B lists the projects and the settings of a team to its members. Least permission: the key of a member of the team, or of a service account of the team.

`config.d/83-wandb.yaml`:

```yaml
collect:
  - kind: wandb-posture
    entities: [<team>]       # or your own user name
    # url: https://<your W&B server>
    every_hours: 24
```

## jenkins

**Jenkins settings.** What is open without an account, who is an administrator, builds on the server itself, jobs that run a stranger's code, keys written in jobs, on your Jenkins server.

- Collectors: `jenkins-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable jenkins`
- Reads `JENKINS_USERNAME`: the account that reads: without one, only what a stranger sees is read. Least permission: Overall/Read, Overall/System Read, Job/Read, Job/Extended Read; the plugin extended-read-permission adds the two that only read settings.
- Reads `JENKINS_TOKEN`: an API token of this account. Least permission: none of its own.

`config.d/84-jenkins.yaml`:

```yaml
collect:
  - kind: jenkins-posture
    api: https://<your Jenkins server>   # every job the account sees
    # jobs: [<folder>/<job>]
    every_hours: 24
```

## argocd

**Argo CD settings.** What a stranger can see or deploy, projects that hold nothing back, tokens that never end, clusters and repositories that are not checked, keys written in applications, on your Argo CD server.

- Collectors: `argocd-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable argocd`
- Reads `ARGOCD_AUTH_TOKEN`: a token of the account that reads: without one, only what a stranger sees is read. Least permission: role:readonly, given in policy.csv of argocd-rbac-cm.

`config.d/85-argocd.yaml`:

```yaml
collect:
  - kind: argocd-posture
    api: https://<your Argo CD server>   # every application the account sees
    # applications: [<application>]
    every_hours: 24
```

## litellm

**LiteLLM gateway settings.** What anybody can use without a key, a provider's key that can be sent elsewhere, who becomes an administrator, keys without an end or a budget, providers and tools that are not checked, on your LiteLLM gateway.

- Collectors: `litellm-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable litellm`
- Reads `LITELLM_PROXY_API_KEY`: a key of the gateway: without one, only what a stranger is answered is read. Least permission: an account whose role is proxy_admin_viewer: it reads every setting and changes nothing.

`config.d/86-litellm.yaml`:

```yaml
collect:
  - kind: litellm-posture
    api: https://<your LiteLLM gateway>
    # config: <copy of its configuration file>   # for the settings the gateway does not show
    every_hours: 24
```

## open-webui

**Open WebUI server settings.** What a stranger is told without signing in, accounts that get too much, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on any path, LDAP and SSO, on your Open WebUI server.

- Collectors: `open-webui-posture`
- Mode: read-only
- Profiles: none: `aisec modules enable open-webui`
- Reads `OPEN_WEBUI_API_KEY`: an administrator's key (Settings, Account, API keys): without one, only what a stranger is told is read. Least permission: an administrator of the server: it reads the settings and changes nothing.

`config.d/87-open-webui.yaml`:

```yaml
collect:
  - kind: open-webui-posture
    api: https://<your Open WebUI server>
    # env_file: <copy of the server's environment>   # for the settings its API keeps out (passthrough, local web fetch, audit log)
    every_hours: 24
```

## known-vulnerabilities

**Known vulnerabilities of what the inventories show.** Every product version in your inventories against OSV, and new CISA KEV entries against what runs.

- Collectors: `version-match`, `kev-match`
- Mode: read-only
- Profiles: none: `aisec modules enable known-vulnerabilities`
- It reads the last inventories of the collectors you name (recon-host, recon-k8s, recon-web): it comes last.

`config.d/90-known-vulnerabilities.yaml`:

```yaml
collect:
  - kind: version-match
    inventories_from: [<names of your inventory collectors>]
    every_hours: 24
  - kind: kev-match
    inventories_from: [<names of your inventory collectors>]
    days: 30
    every_hours: 24
```

