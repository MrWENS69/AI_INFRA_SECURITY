# Specific Countermeasures

Concrete, prioritized countermeasures against the attack paths and adversarial AI techniques documented in the platform.

## Identity & Privilege

- Enforce MFA on all human privileged access
- Remove unused permissions and roles (least privilege)
- Block PassRole + RunInstances and similar escalation chains
- Require conditions on trust policies (confused deputy protection)
- Short-lived credentials only
- Regular access reviews automated by agents

## Network & Exposure

- Default-deny security groups / NSGs
- No 0.0.0.0/0 on management or data ports
- Private endpoints for databases, caches, queues
- Kubernetes NetworkPolicies on all namespaces
- WAF + rate limiting on public APIs

## Data & Secrets

- Block public storage by policy
- Encrypt everything at rest and in transit
- Secrets management (no secrets in code, env, user-data, images)
- Automated secret scanning in repos and pipelines
- Vector DB network isolation and strong auth

## Compute & Kubernetes

- IMDSv2 only
- No privileged pods
- Non-root containers
- Read-only root filesystem where possible
- Image scanning in CI
- Admission controllers (Kyverno / Gatekeeper)

## AI Services & Agents

- Least privilege on Bedrock / Vertex / Azure OpenAI
- Network isolation of custom models and self-hosted LLMs
- Input/output filtering and prompt injection defenses
- Audit logging of all AI API calls
- Separate credentials for AI workloads

## Detection & Response

- Continuous Prowler + drift detection
- Event-driven Custodian policies
- Slack alerting on critical drift
- Agent-generated remediation proposals
- Lab validation before high-impact changes

## Supply Chain & CI/CD

- Pin dependencies and scan them
- OIDC with least privilege for runners
- Branch protection and required reviews
- Signed artifacts

## Implementation Priority

1. Public exposure and open management ports
2. Over-privileged IAM / RBAC
3. Public data stores
4. Missing MFA and long-lived keys
5. Privileged Kubernetes workloads
6. AI service over-permissions

All countermeasures are expressed as Custodian / Kyverno policies or checks wherever possible, versioned in Git, and continuously enforced.
