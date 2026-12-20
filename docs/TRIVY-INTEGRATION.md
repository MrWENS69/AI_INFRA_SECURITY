# Trivy Integration

Trivy provides fast vulnerability, misconfiguration and secret scanning for containers, filesystems and IaC.

## Coverage

- Container images (OS packages + language dependencies)
- Filesystem and repository scanning
- Infrastructure as Code (Terraform, Kubernetes, etc.)
- Secrets
- SBOM generation

## GitHub Actions

Workflow: `.github/workflows/trivy.yml`

Scans the repository and can be extended to scan built images.

## Recommended Usage

- Run on every pull request and on main
- Fail on critical/high vulnerabilities (configurable)
- Upload SARIF or JSON results
- Correlate findings with Snyk and Semgrep in the Vulnerability Agent

## Complementary Tools

- Semgrep → code patterns
- Snyk → dependency advisories
- Trivy → images, IaC and filesystem
- Prowler → cloud posture

Together they give broad coverage from code to runtime images and infrastructure.

## Best Practices

- Scan images before pushing to registry
- Keep base images minimal and updated
- Use Trivy in CI and optionally as an admission controller later
- Store results for trending and agent consumption

Trivy strengthens container and IaC security in the pipeline.
