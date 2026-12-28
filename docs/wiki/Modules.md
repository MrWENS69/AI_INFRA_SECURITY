# Modules

What aisec watches is turned on one module at a time. A module is a group of collectors with what it needs and the
few lines of configuration that turn it on.

```bash
aisec modules                       # every module, its state in your configuration and on this machine
aisec modules show containers       # what it covers and needs, and its fragment
aisec modules enable secret-store   # writes one file in config.d/ (never over a file that exists)
aisec init --profile host           # a first configuration from a profile
aisec doctor --suggest -c config/aisec.yaml    # the radar: what is now worth adding here, with the evidence
```

| Module | What it covers |
|---|---|
| `intel` | CISA KEV, EPSS and public exploits; an alert when an open finding's CVE becomes exploited |
| `known-vulnerabilities` | every product version in your inventories against OSV, and new CISA KEV entries against what runs |
| `host` | read-only checks over SSH, Linux and Windows: services, accounts, updates, hardening, containers |
| `containers`, `images` | known vulnerabilities of the images that run and of lockfiles; Trivy on the images you list |
| `secret-store` | HashiCorp Vault or OpenBao: the address it answers on, TLS, seal state, audit devices |
| `ai-agents` | MCP servers and their tool descriptions, the files that instruct coding agents, AI agents in CI |
| `ai-data` | model files that run code when loaded, Hugging Face repositories, hidden instructions in RAG documents, what changed in a training run |
| `ai-traffic` | logs of the MCP gateway, of an LLM gateway and OpenTelemetry GenAI traces |
| `hub-traffic` | the log of a web proxy: a repository of the Hugging Face Hub used as a mailbox, writes to repositories that are not yours |
| `ai-scans` | the access log of a web server, of Ollama or of uvicorn: an AI service found from the Internet, who looks for one, who tries the names of webhooks |
| `model-files` | the audit log of a Linux server on the folders of the models: who looked for them, who copied the weights |
| `web`, `web-nuclei`, `web-zap` | your sites seen from outside; nuclei templates; ZAP's passive scan |
| `network` | a TCP connect scan of the ranges you own |
| `k8s`, `k8s-kubescape` | a cluster and its attack paths, admission policies that do not hold; the NSA and CIS frameworks |
| `runtime-falco` | the new lines of a Falco log at each cycle |
| `cloud-aws`, `cloud-gcp`, `cloud-azure` | read-only inventory of an account, a project, a subscription, its image registries, and its attack paths |
| `cloud-logs` | AWS CloudTrail for Amazon Bedrock, the Azure Activity log, Google Cloud Audit Logs for Vertex AI, DNS query logs and VPC Flow Logs synced to a folder |
| `code`, `code-secrets` | Semgrep profiles and Trivy on infrastructure as code; TruffleHog on every commit |
| `github` | branch rules, the Actions token, deploy keys, webhooks, security alerts, container images |
| `gitlab` | protected branches and tags, CI/CD variables, the job token, runners, webhooks, keys and tokens |
| `gitea` | branch and tag protection, webhooks, deploy keys, Actions variables, mirrors, on a Gitea or a Forgejo server |
| `azure-devops` | branch policies and who may bypass them, pipelines and their token, secrets given to forks, variables, service connections, service hooks, on Azure DevOps |
| `bitbucket` | branch restrictions, merge checks, variables, webhooks, forks, on Bitbucket Cloud |
| `jenkins` | what is open without an account, who is an administrator, builds on the server itself, jobs that run a stranger's code, keys written in jobs, on a Jenkins server |
| `argocd` | what a stranger can see or deploy, projects that hold nothing back, tokens that never end, clusters and repositories that are not checked, keys written in applications, on an Argo CD server |
| `nexus` | what is open without an account, packages that can be replaced, a stranger's package that can take the place of yours, accounts, on a Sonatype Nexus Repository |
| `artifactory` | what is open without an account, tokens that never end, a stranger's package that can take the place of yours, accounts, on a JFrog Artifactory |
| `harbor` | public projects, tags that can be replaced, image scans and signatures, robot accounts, webhooks, on a Harbor registry |
| `litellm` | what is open without a key, a provider's key that can be sent elsewhere, who becomes an administrator, keys without an end or a budget, providers and tools that are not checked, on a LiteLLM gateway |
| `open-webui` | what a stranger is told without signing in, who becomes an administrator, an ordinary account that runs code on the server or reaches the inside of the network, a provider's key lent on any path, LDAP without TLS, on an Open WebUI server |
| `mlflow` | who can replace a model, models that run code when they are loaded, models of unknown origin, keys next to them, on an MLflow server |
| `wandb` | projects anybody can open, teams that can make one public, webhooks over plain HTTP, at Weights & Biases |

**Read-only or active.** A read-only module reads files, an API or a host with read commands. An active one sends
requests to a target you name, and needs `authorized: true`: you own the target, or you have written permission.
No fragment is ever written with it.

**Nothing is installed for you.** A module that needs Trivy or boto3 says the command, or the build argument of the
image, that brings it.

The full table, each module's needs and its fragment: [docs/MODULES.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/MODULES.md) (generated from
the code). How to start: [`aisec init`](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#start-from-aisec-init),
[modules](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#modules-what-else-aisec-can-watch),
[the radar](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#the-module-radar-what-runs-here-that-nothing-watches-yet).
