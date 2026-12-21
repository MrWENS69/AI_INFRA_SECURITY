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

GitLab: planned ([issue #98](https://github.com/MrWENS69/AI_INFRA_SECURITY/issues/98)).
