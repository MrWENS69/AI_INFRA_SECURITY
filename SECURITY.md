# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security** tab of the repository, then **Report a
vulnerability** (https://github.com/MrWENS69/AI_INFRA_SECURITY/security/advisories/new). Do not open a public issue.

Include what you found, how to reproduce it, the version (commit) and the impact you see. You will get an answer
within a few days; once a fix is released, the advisory is published with credit to you unless you prefer not.

## In scope

- The `aisec` package and its CLI: the scanners, the agents and the orchestrator, the MCP gateway, the executors
  that apply approved changes, the report generation.
- Ways around the safety rules: the scope guard (active checks on a host that was not authorized), the approval gate
  (a change applied without approval), secret values reaching an inventory, a log or a report, scanner or tool
  output that injects markup or commands into a report, a terminal or an approval.
- The CI workflows and the server image of this repository.

## Out of scope

- The lab targets are vulnerable on purpose: `aisec/redteam/lab/`, `lab/`, `tests/fixtures/`, `.semgrep/*-rules.{php,py,js}`
  and `policies/kubernetes/tests/`.
- Findings that aisec reports about other systems (that is its job), and issues in third-party tools it runs
  (report those to their projects).

## Supported versions

Only the latest commit of the default branch is supported.
