# Snyk Integration

Snyk complements Semgrep and Prowler with dependency, container and IaC vulnerability scanning.

## Coverage

- Open-source dependencies (SCA)
- Container images
- Infrastructure as Code
- License compliance

## GitHub Actions

Workflow skeleton: `.github/workflows/snyk.yml`

Requires a `SNYK_TOKEN` secret.

## Recommended Usage

- Run on pull requests and main branch
- Fail on high/critical vulnerabilities (configurable)
- Upload results as artifacts
- Feed findings to the Vulnerability Agent for correlation with cloud posture

## Complementary to Existing Tools

- Semgrep → code patterns and custom rules
- Snyk → known vulnerabilities in dependencies and images
- Prowler → cloud configuration
- Together they cover code, supply chain and infrastructure

## Best Practices

- Pin and regularly update dependencies
- Monitor for new advisories
- Use Snyk in addition to, not instead of, Semgrep and Prowler
- Keep the token in GitHub Secrets

Snyk strengthens the supply-chain and dependency security layer of the platform.
