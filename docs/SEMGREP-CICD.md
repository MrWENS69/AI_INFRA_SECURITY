# Semgrep in CI/CD

## GitHub Actions

Workflow added: `.github/workflows/semgrep.yml`

- Runs on pull requests, pushes to main, and weekly
- Uses official Semgrep container
- Configs: `auto`, `p/security-audit`, `p/secrets`
- Outputs JSON artifact
- Fails the job on findings (configurable)

## Customization

- Add organization-specific rules in `.semgrep/` or `semgrep.yml`
- Adjust `--config` flags
- Integrate with Slack notification on high-severity findings
- Feed JSON results to the Vulnerability Agent

## Local Usage

```bash
docker run --rm -v "${PWD}:/src" semgrep/semgrep semgrep scan --config auto /src
```

## Best Practices

- Start with `--config auto` + security-audit
- Add custom rules gradually
- Run in PR checks to block risky code
- Store results for agent consumption and trending

Semgrep provides fast, customizable SAST directly in the development workflow.
