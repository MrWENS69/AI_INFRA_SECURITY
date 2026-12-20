# SAST Scanning Tools

Static Application Security Testing integrated into the platform for code, IaC and configuration.

## Recommended Tools

### Code SAST
- Semgrep (fast, custom rules, excellent for security)
- CodeQL (GitHub Advanced Security)
- Bandit (Python)
- Gosec (Go)
- SpotBugs / FindSecBugs (Java)

### IaC & Config SAST
- Checkov
- tfsec / Trivy
- KICS
- Terrascan

### Secrets
- Gitleaks
- TruffleHog
- detect-secrets

### Kubernetes & Manifests
- Kube-score
- Kube-linter
- Polaris
- Trivy

## Integration Points

- CI/CD pipelines (GitHub Actions, GitLab CI)
- Pre-commit hooks
- Scheduled scans of repositories
- Agents consume SAST results alongside Prowler findings
- Custom Semgrep rules for organization-specific patterns

## High-Value Rules

- Hardcoded secrets
- SQL / command injection patterns
- Insecure deserialization
- Overly permissive IAM in Terraform
- Privileged Kubernetes manifests
- Missing encryption configurations

## Platform Usage

1. Run SAST in CI on every pull request
2. Store results as JSON
3. Vulnerability Agent correlates with cloud findings
4. Remediation Agent proposes fixes
5. Research Agent suggests new custom rules from recent CVEs

SAST closes the gap between infrastructure posture and application code.
