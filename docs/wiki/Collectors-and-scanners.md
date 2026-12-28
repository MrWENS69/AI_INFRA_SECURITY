# Collectors and scanners

Read-only collectors fetch an inventory or run a scanner; every output becomes findings in one model, triaged
together. In `aisec watch` and `aisec collect` they run on a schedule (`collect:` in the configuration, or one file
per module in `config.d/`: see [[Modules]]).

| Target | Command / collector | What it finds |
|---|---|---|
| AWS | `aisec recon aws` / `recon-aws` | the cheapest attack paths from the internet to admin, data and secrets (IAM evaluated like AWS), crown jewels first, proven step by step on the labs (`aisec paths --validate`), SageMaker / Bedrock posture; explore them in BloodHound CE with `aisec export bloodhound` |
| GCP | `aisec recon gcp` / `recon-gcp` | role definitions, firewall rules and policies, service accounts, and the paths they open ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#gcp-projects-aisec-recon-gcp)) |
| Azure | `aisec recon azure` / `recon-azure` | role assignments, security groups, managed identities, Microsoft Entra ID included ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#azure-subscriptions-aisec-recon-azure)) |
| Kubernetes | `aisec recon k8s` / `recon-k8s`, `aisec scan kubescape`, `aisec fuzz k8s` | exposed services, service-account tokens, RBAC escalation, node escape, admission policies that do not hold, NetworkPolicies, exposed AI workloads; EKS paths into the AWS account; the NSA / CIS frameworks (Kubescape); Kyverno policies checked against risky pod shapes |
| Linux hosts | `aisec recon host` / `recon-host`, over SSH or on the machine itself (`--local`) | SSH, patching, Nginx / TLS, backups, containers, and the host's own hardening: accounts, sudo, cron, kernel settings, set-user-ID programs no package installed (read-only, no `sudo`); the attack paths from an open port to root, through the cloud account when the host is one of its instances (`aisec paths`) |
| Windows hosts | `aisec recon host --local`, or over SSH | services, shares, SMB, WinRM, Remote Desktop, firewall, credential and elevation settings, Microsoft Defender, scheduled tasks; the security updates that are missing, from Microsoft's own documents ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#windows-hosts-the-inventory)) |
| Networks | `aisec recon net`, `aisec scan network` / `scan-network` | what really answers on authorized ranges and what it is (TCP connect, scope-guarded), ports the security groups do not open, added to the attack graph |
| Websites | `aisec recon web` / `recon-web`, `aisec scan nuclei`, `aisec scan zap` | TLS, headers, exposed `.git` / `.env`, keys in JavaScript, open model APIs and MCP servers, AI services that answer without credentials, CMS versions and their known vulnerabilities, nuclei templates, ZAP's passive scan |
| Code | `aisec sast` / `sast`, `aisec scan iac`, `aisec scan secrets` | Semgrep profiles (PHP with Laravel / Symfony / WordPress, JavaScript / TypeScript, Go, Java, shell, LLM applications, MCP servers, AI infrastructure in Terraform, AI container images; `auto` picks them); Trivy on Dockerfiles, manifests, Helm charts and Terraform; TruffleHog on every commit (a raw secret is never kept) |
| Dependencies, images | `aisec research sbom` / `sbom`, `aisec scan image` / `scan-image` | OSV and Trivy advisories for SBOMs, lockfiles and the images that run; releases recorded as malicious |
| Everything that has a version | `aisec research versions` / `version-match` | each product version an inventory shows (a site, a pod, a host's packages, a Windows build) looked up in OSV or in the vendor's own data: the safety net over the targeted checks ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#known-vulnerabilities-of-everything-that-has-a-version-aisec-research-versions)) |
| New exploited CVEs | `aisec research gaps` / `kev-match` | KEV entries of the last 30 days that match what runs, and what aisec cannot detect yet |
| Threat intelligence | `aisec intel update` / `intel` | CISA KEV, EPSS, public exploits (Metasploit, Exploit-DB, nuclei), NVD, GitHub advisories |
| Source control | `aisec recon github` / `github-posture` | default branch rules and bypasses, what the Actions token may do, deploy keys that can push, webhooks in clear or unsigned, open security alerts |
| Source control: GitLab | `aisec recon gitlab` / `gitlab-posture` | gitlab.com or your own server: protected branches and tags, CI/CD variables given to every branch, the job token, runners, webhooks, keys and tokens |
| Source control: Gitea, Forgejo | `aisec recon gitea` / `gitea-posture` | your server: the branch rule that applies, tag rules, webhooks, deploy keys, Actions variables, mirrors |
| Source control: Azure DevOps | `aisec recon azure-devops` / `azure-devops-posture` | branch policies and who may bypass them, what the token of a pipeline reaches, secrets given to pull requests from forks, variables, service connections, service hooks |
| Source control: Bitbucket Cloud | `aisec recon bitbucket` / `bitbucket-posture` | branch restrictions, merge checks that only warn, variables that are not secured, webhooks, forks of private repositories |
| Build server: Jenkins | `aisec recon jenkins` / `jenkins-posture` | your server: what is open without an account, who is an administrator, builds on the server itself, jobs that trust every fork, keys written in jobs, plugins with a published warning |
| Deployment: Argo CD | `aisec recon argocd` / `argocd-posture` | your server: what a stranger sees or deploys, projects that hold nothing back, tokens that never end, clusters and repositories that are not checked, keys written in applications |
| Image registries of the clouds | `aisec recon aws`, `recon azure`, `recon gcp`, `recon github` | Amazon ECR, Azure Container Registry, Google Artifact Registry, ghcr.io: who can push or pull, tags that can be moved, scans and signatures ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#image-registries-of-the-clouds-and-of-github)) |
| Package repository: Sonatype Nexus | `aisec recon nexus` / `nexus-posture` | your server: what is open without an account, versions that can be replaced, public packages that can take the place of yours, accounts, sign-in by a header |
| Package repository: JFrog Artifactory | `aisec recon artifactory` / `artifactory-posture` | your server: what is open without an account, tokens that never end, public packages that can take the place of yours, accounts that can change every repository |
| Image registry: Harbor | `aisec recon harbor` / `harbor-posture` | your server: public projects, tags that can be replaced, scans and signatures, robot accounts, webhooks, open sign-up |
| LLM gateway: LiteLLM | `aisec recon litellm` / `litellm-posture` | your server: what is open without a key, a provider's key that can be sent elsewhere, who becomes an administrator, keys without an end or a budget, providers and tools that are not checked |
| LLM front end: Open WebUI | `aisec recon open-webui` / `open-webui-posture` | your server: what a stranger is told without signing in, who becomes an administrator, an ordinary account that runs code or reaches the inside of the network, a provider's key lent on any path, LDAP without TLS |
| Model registry: MLflow | `aisec recon mlflow` / `mlflow-posture` | your server: who can replace a model, models that run code when they are loaded, models of unknown origin, keys left in tags and parameters |
| Experiment tracking: Weights & Biases | `aisec recon wandb` / `wandb-posture` | projects anybody can open, asked for again without the key; teams that can make one public; webhooks over plain HTTP |
| Secret stores | `aisec recon vault` / `recon-vault` | HashiCorp Vault or OpenBao: the address it answers on, TLS, seal state, audit devices |
| Cloud and network logs | `aisec ingest <file or folder>` / `cloud-logs` | AWS CloudTrail for Amazon Bedrock, the Azure Activity log, Google Cloud Audit Logs for Vertex AI, Bedrock model invocation logs, DNS query logs, VPC Flow Logs: who ran which model, what is new or odd, and a log of an AWS account that was stopped or deleted ([guide](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#cloud-audit-logs-aws-cloudtrail-for-amazon-bedrock)) |
| Runtime | `falco-log`, `mcp-gateway-log`, `llm-gateway-log`, `otel-genai-log`, `open-webui-log`, `linux-audit-log`, `hub-proxy-log`, `access-log` | Falco alerts, the MCP gateway's decisions, LLM gateway traffic, OpenTelemetry GenAI traces, the audit log of Open WebUI, the Linux audit log on the model files, the web proxy's log on the Hugging Face Hub and the access log of a web or model server; the same attacks as Sigma rules for a SIEM (`aisec export sigma`) |

Other scanners' outputs are ingested as they are: Prowler, Semgrep, Trivy, Snyk, any SARIF, Cloud Custodian, garak,
promptfoo, PyRIT, nuclei, Kubescape, KubeHound, TruffleHog.

**No result is not a pass.** A command that could look at nothing says "nothing was looked at" and exits 2; what a
run could not check is reported as a `not-tested:` finding.

**Active checks** (fuzzers, nuclei, web checks, network scans, remote MCP servers) only target lab hosts unless a
host is listed in the scope **and** `--authorized` confirms written permission. Details:
[docs/GETTING-STARTED.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md).
