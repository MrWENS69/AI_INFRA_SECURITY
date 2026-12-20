# How an AI "blows up" a cloud (and how we counter it)

## Priority attack vectors an AI uses first

1. **Chainable misconfigurations**
   - Public S3 / Blob / GCS + overly permissive IAM + plaintext secrets in environment variables or repos.
   - An AI can scan → find → exploit in a few minutes.

2. **Security Groups / NSG open to the world**
   - SSH (22), RDP (3389), databases (5432, 3306, 27017, 6379) on 0.0.0.0/0.
   - Combined with weak passwords or exposed keys.

3. **IAM / RBAC privilege escalation**
   - Policies that allow `iam:PassRole`, overly broad `sts:AssumeRole`, or `*` on sensitive services.
   - An AI easily generates the minimal policies to escalate.

4. **Secrets and credentials**
   - AWS/Azure/GCP keys in code, logs, Docker images, CI variables.
   - Exposed LLM / Bedrock API tokens.

5. **Misconfigured managed services**
   - Public RDS / Cloud SQL, EKS/AKS without strict RBAC, Lambda with overly broad roles.
   - Bedrock / Vertex AI / Azure OpenAI with overly permissive policies (new AI vector).

6. **Drift and lack of continuous control**
   - Someone opens a port or disables MFA → late detection.

## Countermeasures the platform must apply first

| Vector | Tool | Action |
|---------|-------|--------|
| Misconfig + drift | **Prowler** | Continuous scan + posture score |
| Real-time enforcement | **Cloud Custodian** | Policies that close SGs, disable public access, notify |
| Autonomous exploration | **PentAGI** (or custom agent) | Simulate what an attacking AI would do, on an authorized lab |
| Secrets | Trivy / Gitleaks + Custodian | Detection + forced rotation |
| AI services | Custom Custodian policies | Isolate Bedrock / etc. |

## Principle
**Secure first.** We do not pentest for fun: we detect, we force remediation, we block the attack paths an AI would use first.
