# Specific Attack Vectors

Concrete attack vectors the platform must detect and block, especially those an AI-assisted attacker would prioritize.

## Identity & Privilege Escalation

- PassRole + RunInstances / Lambda / ECS
- Confused deputy via overly permissive trust policies
- Unused but highly privileged roles
- Cross-account trust without conditions
- Kubernetes RBAC cluster-admin bindings
- Service account token theft

## Network Exposure

- Security groups / NSGs with 0.0.0.0/0 on SSH, RDP, databases, Kubernetes API
- Public load balancers or API gateways without WAF
- Exposed management interfaces (etcd, Kubernetes dashboard, Redis, Elasticsearch)
- Missing NetworkPolicies in Kubernetes

## Data Exposure

- Public S3 / storage buckets
- Publicly accessible databases or caches
- Secrets in code, images, user-data, environment variables, logs
- Unencrypted snapshots or backups
- Vector database endpoints without authentication

## Compute & Container

- IMDSv1 enabled
- Privileged pods or containers
- hostPath, hostNetwork, hostPID mounts
- Running as root
- Vulnerable base images with known RCE

## Supply Chain & CI/CD

- Over-privileged GitHub Actions / GitLab runners
- Secrets in workflow logs
- Unsigned or unpinned dependencies
- Compromised build pipelines

## AI-Specific

- Over-privileged access to Bedrock / Vertex / Azure OpenAI
- Prompt injection against internal agents
- Exposed model endpoints or vector stores
- Training data or embedding leakage

## Detection & Blocking

Each vector is mapped to:
- Prowler or custom checks
- Custodian / Kyverno policies
- Semgrep / Trivy / Snyk rules where applicable
- Agent prioritization and remediation proposals

These are the paths an attacker (human or AI) will try first. The platform focuses on closing them continuously.
