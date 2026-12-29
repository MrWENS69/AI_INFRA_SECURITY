# Safe by design

- **Scope guard**: active checks (fuzzers, nuclei, web checks, remote MCP servers) only target lab hosts unless a
  host is listed in `scope` and `--authorized` confirms written permission.
- **Human approval**: destructive remediations are proposals. They run only after `aisec approvals approve`, with a
  dry run first and a verification after.
- **Nothing executed that you did not write**: stdio MCP servers are never started by the scanners, model files are
  decoded without being loaded, workflows and documents are parsed, never run.
- **No secret kept**: inventories hold variable and header names, key types and fingerprints, never values; command
  lines and tool results are not logged.
- **No result is not a pass**: a check that could look at nothing says so and exits 2.
- **Supply chain of its own**: GitHub Actions pinned by commit SHA, downloaded binaries checked against SHA-256, a uv
  lockfile, signed images with their SBOM and build provenance, and the CI runs aisec on its own repository.

A vulnerability in aisec: [SECURITY.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/SECURITY.md), never in a public issue.
