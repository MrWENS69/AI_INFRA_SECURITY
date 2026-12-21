# CI integration

## GitHub Action

```yaml
jobs:
  aisec:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write}
    steps:
      - uses: actions/checkout@<commit sha>
      - uses: MrWENS69/AI_INFRA_SECURITY@<commit sha>   # a release tag also works; a SHA is safer
        with: {fail-on: high}
```

Every AI check of the repository (MCP configurations, AI agents in workflows, agent frameworks, documents, model
files, AI-BOM); findings in code scanning (SARIF) and the job summary. Inputs: `path`, `fail-on`, `upload-sarif`,
`sarif-category`, `out-dir`, `exclude` (globs, one per line, such as deliberately vulnerable `tests/fixtures/*`);
outputs: `findings`, `sarif`, `report`.

## pre-commit

```yaml
- repo: https://github.com/MrWENS69/AI_INFRA_SECURITY
  rev: <tag or sha>
  hooks: [{id: aisec-scan-workflows}, {id: aisec-scan-mcp}, {id: aisec-scan-docs}, {id: aisec-scan-model}]
```

On the staged files only, nothing written, failing on high or critical findings.

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/MrWENS69/AI_INFRA_SECURITY/<tag or sha>/ci/gitlab/aisec.gitlab-ci.yml
variables:
  AISEC_IMAGE: ghcr.io/mrwens69/aisec:<version>@sha256:<digest>
  AISEC_FAIL_ON: high
  AISEC_EXCLUDE: "tests/fixtures/*"
```

The `aisec-ai-security` job runs `aisec audit ai` in the published image, writes `gl-sast-report.json` (GitLab SAST
report 15.2.5: security dashboards and the merge request widget) and keeps the HTML report as an artifact. Elsewhere:
`aisec export gitlab-sast` after any `aisec run`.
