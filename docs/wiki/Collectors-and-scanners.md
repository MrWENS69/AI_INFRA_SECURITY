# Collectors and scanners

Read-only collectors fetch an inventory or run a scanner; every output becomes findings in one model, triaged
together. In `aisec watch` they run on a schedule (`collect:` in the configuration).

| Target | Command / collector | What it finds |
|---|---|---|
| AWS | `aisec recon aws` / `recon-aws` | the cheapest attack paths from the internet to admin, data and secrets (IAM evaluated like AWS), crown jewels first (`--crown-jewel`, `crown_jewels:`), proven step by step on the labs (`aisec paths --validate`), SageMaker / Bedrock posture; explore them in BloodHound CE with `aisec export bloodhound` |
| Kubernetes | `aisec recon k8s` / `recon-k8s` | exposed services, service-account tokens, RBAC escalation, node escape (admission control), NetworkPolicies, exposed AI workloads; EKS paths into the AWS account; Kubescape reports (NSA / CIS) read too |
| Linux hosts | `aisec recon host` / `recon-host` | SSH, patching, Nginx / TLS, backups, Docker and Podman containers (read-only over SSH) |
| Networks | `aisec scan network` / `scan-network` | what really answers on authorized ranges (TCP connect, scope-guarded), ports the security groups do not open, added to the attack graph |
| Websites | `aisec recon web`, `aisec scan nuclei` | TLS, headers, exposed `.git` / `.env`, keys in JavaScript, open model APIs and MCP servers, nuclei templates |
| Code | `aisec sast` / `sast` | Semgrep profiles (PHP with Laravel / Symfony / WordPress, JavaScript / TypeScript, Go, Java, shell, LLM applications, MCP servers; `auto` picks them) on a project in place; ShellCheck and TruffleHog (secrets in the git history) reports read too |
| Dependencies, images | `aisec research sbom` / `sbom` | OSV and Trivy advisories for SBOMs, lockfiles and the images that run |
| New exploited CVEs | `aisec research gaps` / `kev-match` | KEV entries of the last 30 days that match what runs, and what aisec cannot detect yet |
| Threat intelligence | `aisec intel update` / `intel` | CISA KEV, EPSS, public exploits (Metasploit, Exploit-DB, nuclei), NVD, GitHub advisories |
| Runtime | `falco-log`, `mcp-gateway-log`, `llm-gateway-log` | Falco alerts, the MCP gateway's decisions, LLM gateway traffic |

Other scanners' outputs are ingested as they are: Prowler, Semgrep, Trivy, Snyk, any SARIF, Cloud Custodian, garak,
promptfoo, PyRIT, nuclei.

Active checks (fuzzers, nuclei, web checks, remote MCP servers) only target lab hosts unless a host is listed in the
scope **and** `--authorized` confirms written permission. Details: [docs/GETTING-STARTED.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md).
