# Attack paths (network / infra / servers) and defense

AI attacker point of view (machine-speed): every direction an AI would take to break open a network, an infrastructure or servers.

Platform goal: **detect, explain, propose a fix, verify, prove**.

## 1. Reconnaissance & Exposure

| Vector | What the AI looks for | Defense (Prowler / Custodian) |
|---------|---------------------|----------------------------------|
| Ports open to 0.0.0.0/0 | SSH, RDP, DB, K8s API, management, SMB | SG / NSG restrictions, deny public |
| Unnecessary public services | Load balancers, APIs, dashboards, bastions | Inventory + block public + documented exceptions |
| Metadata endpoints | IMDSv1, Azure/GCP metadata | Force IMDSv2, restrict access |
| Forgotten public assets | Old VMs, buckets, projects, disks | Drift detection + cleanup policies |
| Exposed DNS / subdomains | Forgotten services, admin panels | External attack surface monitoring |

## 2. Initial access

- Leaked long-lived keys (repos, laptops, CI, images)
- Secrets in code / logs / env variables
- Public RDP/SSH
- APIs without auth or with weak auth
- Supply chain (malicious dependencies, compromised CI/CD)
- Phishing / credential stuffing on SSO

**Defense**: rotation, short-lived credentials, secret scanning (Gitleaks/Trivy), least privilege, network isolation, MFA everywhere.

## 3. Privilege escalation

Classic paths (IAM, RBAC, service accounts):
- PassRole + RunInstances / CreateFunction / Lambda
- Overly broad policies (`*`)
- Misconfigured trust policies (confused deputy)
- Container escape / privileged pods
- K8s service accounts mapped to broad roles
- Group membership / policy attachment self-escalation

**Defense**: Prowler privilege escalation checks + Custodian policies that block dangerous combinations + continuous least privilege.

## 4. Lateral movement

- Network scan from a compromised machine
- Credential reuse
- Poorly isolated shared services
- Overly broad cross-account / cross-cloud trusts
- Shared storage / databases

**Defense**: network segmentation, least privilege, monitoring of AssumeRole / token usage, workload isolation.

## 5. Persistence & Exfiltration

- New roles / users / keys / policies
- Backdoors on compute (cron, user data, images)
- Public or misconfigured buckets
- Exposed databases
- Hijacking of AI resources (Bedrock, Vertex, Azure OpenAI)
- Cryptomining / resource hijacking

**Defense**: continuous monitoring, public access blocks, encryption at rest/transit, anomaly detection, resource quotas.

## 6. AI-specific (2026)

- LLM Jacking (abuse of keys to invoke models → huge bills)
- Over-permissive AI agents (prompt injection → cloud actions)
- Exposed self-hosted Ollama / Open WebUI / Gradio
- SSRF to metadata from AI services
- Model weights / data exfiltration
- MCP / tool-calling abuse

## 7. Servers & Compute

- Unpatched VMs / containers
- Privileged containers
- User data with secrets
- Unnecessary public IPs
- Missing IMDSv2 / equivalent

## Platform principle

For each path:
1. **Detection** (scan / continuous / event)
2. **Explanation** (why it is dangerous, real impact, MITRE)
3. **Proposal** (policy, config, concrete remediation)
4. **Verification** (re-scan, dry-run, report)
5. **Proof** (history, logs, artifacts)

Nothing is left to chance. Every vector above must have an associated control.
