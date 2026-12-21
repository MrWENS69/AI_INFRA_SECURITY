# Install

Two ways: from source with [uv](https://docs.astral.sh/uv/) (the only Python tool the project uses), or the
published container image.

## From source

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
git clone https://github.com/MrWENS69/AI_INFRA_SECURITY.git && cd AI_INFRA_SECURITY
uv sync --extra aws            # exact locked versions in .venv/ (extras: aws, mcp, guard, anthropic)
uv run aisec doctor            # what works on this machine, and the one command that enables the rest
```

Python 3.11 to 3.14 are tested on every change.

## Container image

`ghcr.io/mrwens69/aisec:<version>` (amd64 and arm64; `latest`, `<major>.<minor>`, `edge` for main), scanned before
publication, signed with cosign, with its SBOM and build provenance. Verify it before running it:
[docs/DEPLOY.md, "Get the image"](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md#1-get-the-image).

## Optional tools

`aisec doctor` names them when a feature needs one: Cloud Custodian, Kyverno, Trivy, nuclei, Semgrep (through uvx),
garak, promptfoo. Pin them and check their SHA-256, as the CI does.
