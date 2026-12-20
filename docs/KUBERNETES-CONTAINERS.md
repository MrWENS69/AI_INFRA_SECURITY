# Kubernetes Containers Security

Examination of container-level risks in Kubernetes and how the platform addresses them.

## High-Risk Container Configurations

- `privileged: true`
- `runAsUser: 0` or missing `runAsNonRoot`
- `allowPrivilegeEscalation: true`
- Dangerous capabilities (SYS_ADMIN, NET_ADMIN, etc.)
- `hostNetwork`, `hostPID`, `hostIPC`
- `hostPath` mounts (especially sensitive paths)
- Read-write root filesystem
- Missing resource limits
- Images running as root by default
- Vulnerable base images

## Detection

- Prowler Kubernetes checks
- Kyverno / Gatekeeper policies
- Trivy image and manifest scanning
- Custom Semgrep rules on YAML
- kube-linter / kube-score
- Admission controller logs

## Enforcement

- Kyverno policies that block or mutate:
  - Privileged containers
  - Root containers
  - hostPath
  - Missing securityContext
- Image scanning gates in CI
- Runtime policies (where available)

## Agent Integration

- Vulnerability Agent prioritizes privileged or exposed containers
- Remediation Agent generates corrected manifests and Kyverno policies
- Research Agent tracks new container escape techniques
- Continuous Improvement Agent updates rules from new CVEs affecting runtimes

## Best Practices Enforced

- Non-root
- Read-only root filesystem
- Drop all capabilities
- No privileged
- Minimal images
- Resource limits
- NetworkPolicies

Kubernetes container security is a core focus because a single privileged container can compromise the node and cluster.
