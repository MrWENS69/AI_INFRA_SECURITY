# Coverage matrix - Nothing left to chance

Goal: cover **all** the attack angles an AI (or a human) could exploit, continuously.

## 1. Multi-cloud & platforms

| Platform | Prowler | Custodian | PentAGI | Priority |
|------------|---------|-----------|---------|----------|
| AWS | Yes | Yes | Lab | High |
| Azure | Yes | Yes | Lab | High |
| GCP | Yes | Yes | Lab | High |
| Kubernetes | Yes | Partial | Yes | High |
| Microsoft 365 | Yes | Limited | - | Medium |
| GitHub / GitLab | Yes | - | - | High |
| IaC (Terraform, etc.) | Yes | - | - | High |

## 2. Attack vectors to cover systematically

### Identity & Access
- Overly permissive IAM / RBAC (`*`, Administrator, PassRole, broad AssumeRole)
- Missing MFA
- Unrotated long-lived access keys
- Poorly scoped service accounts / managed identities
- Privilege escalation paths

### Network & Exposure
- Security Groups / NSG open (0.0.0.0/0) on sensitive ports
- Unnecessary public load balancers / APIs
- Public endpoints on databases, caches, queues
- Missing Network Policies (K8s)

### Data & Secrets
- Public storage (S3, Blob, GCS)
- Plaintext secrets (env, code, logs, images)
- Encryption disabled or weak keys
- Untagged / unclassified sensitive data

### Compute & Services
- Instances / VMs with overly broad profiles
- Over-permissive serverless functions (Lambda, Functions)
- Privileged containers / pods
- Unscanned images (known vulnerabilities)

### AI services (new critical vector)
- Bedrock / Vertex AI / Azure OpenAI: overly broad policies
- Exposed LLM API keys
- Poorly isolated custom models
- AI logs containing secrets or sensitive data

### Supply Chain & CI/CD
- Secrets in repos / pipelines
- Vulnerable dependencies
- Overly broad permissions on runners
- Unsigned artifacts

### Compliance & Drift
- CIS, NIST, SOC2, PCI-DSS, ISO 27001, etc.
- Drift from the baseline
- Missing logging / monitoring (CloudTrail, Activity Log, Audit Logs)

### Other
- Unencrypted / untested backups
- Missing DDoS / WAF protection on public surfaces
- Orphaned accounts / abandoned resources

## 3. Continuous coverage loop

1. **Detection** (daily Prowler + custom checks)
2. **Enforcement** (Custodian pull + event-driven)
3. **Validation** (PentAGI on the lab to confirm real exploitability)
4. **Report** (summary + evidence)
5. **Proposed remediation** (policies or concrete actions)
6. **Improvement** (new policies / checks via coding AI)

## 4. What must never be left to chance

- An undocumented open port
- A public bucket
- A role with `*`
- A secret in a repo
- An AI service without network isolation
- A drift undetected for more than 24h
- A critical finding without a remediation plan

Everything else is noise. We prioritize these paths.
