# Custom Semgrep Rules

## Location

Custom rules live in `.semgrep/custom-rules.yml` (or multiple files under `.semgrep/`).

## Example Rules Included

- Hardcoded AWS keys
- Privileged Kubernetes containers
- Public S3 ACL
- Weak MD5 usage

## Usage in CI

Update the workflow to include local rules:

```yaml
semgrep scan \
  --config auto \
  --config p/security-audit \
  --config p/secrets \
  --config .semgrep/ \
  --json \
  --output semgrep-results.json
```

## Writing Rules

- Use the Semgrep playground or CLI to test
- Prefer high-signal, low-false-positive rules
- Version rules in Git
- Agents can propose new rules based on recent findings or CVEs

## Best Practices

- Start small and expand
- Review findings regularly
- Combine with cloud and IaC scanning
- Document why each custom rule exists

Custom rules let the platform enforce organization-specific security requirements directly in code.
