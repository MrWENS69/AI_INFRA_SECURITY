# Install

Six ways, each one exercised by the CI of the repository. The package is `ai-infra-sec`, the command is `aisec`: with
`uvx`, always write `--from ai-infra-sec`.

| Way | Command | Where |
|---|---|---|
| [PyPI](https://pypi.org/project/ai-infra-sec/) | `uv tool install ai-infra-sec` (or `pipx install ai-infra-sec`); without installing: `uvx --from ai-infra-sec aisec doctor` | Linux, macOS, Windows; Python 3.11 or later |
| [Homebrew](https://brew.sh/) | `brew install MrWENS69/tap/ai-infra-sec` | macOS, Linux |
| a checkout | `git clone https://github.com/MrWENS69/AI_INFRA_SECURITY.git && cd AI_INFRA_SECURITY && uv sync` | what you need to work on aisec |
| container image | `podman pull ghcr.io/mrwens69/aisec:latest` (or `docker pull`) | amd64 and arm64 |
| Helm chart | `helm install aisec deploy/helm/aisec --namespace aisec --create-namespace` | a Kubernetes cluster, which it scans read-only |
| [Nix](https://nixos.org/) | `nix run github:MrWENS69/AI_INFRA_SECURITY -- doctor` | the branch in development, with the Python packages of nixpkgs |

Then, whatever the way:

```bash
aisec doctor            # what works on this machine, and the one command that enables the rest
```

- **Windows**: the PyPI line is the native way, in PowerShell or Windows Terminal, once
  [uv](https://docs.astral.sh/uv/) is there (`pip install ai-infra-sec` works too, in a virtual environment).
  The container image runs with Docker Desktop and everything runs in WSL2; those two are not run on Windows by the CI.
- **Arch Linux**: a `PKGBUILD` is kept in the repository and attached to each release:
  [how to build it](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#on-arch-linux).
- **Nix**: [the versions, and what is checked](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#with-nix).
- **PyPI and Homebrew** in detail: [without a checkout](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#without-a-checkout-pypi-and-homebrew).
- **In a CI job**: the GitHub Action needs no installation, see [[CI integration]].

## Container images

`ghcr.io/mrwens69/aisec:<version>` for each release (`latest` for the newest, `<major>.<minor>` for the newest patch,
`edge` for the last commit of `main`), scanned before publication, signed with cosign, with its SBOM and build
provenance. A smaller image for a host, its containers and what AI agents are given, without the AWS
client, the Claude client and nuclei: `ghcr.io/mrwens69/aisec:<version>-light` (also `latest-light` and `light`).
Verify an image before running it: [docs/DEPLOY.md, "Get the image"](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md#1-get-the-image).

## Optional tools

Nothing is installed by aisec. `aisec doctor` and `aisec modules` name what a feature needs and the command that
brings it: Cloud Custodian, Kyverno, Trivy, nuclei, Semgrep (through uvx), TruffleHog, Kubescape, garak, promptfoo,
an OCR engine for the text images show. Pin them and check their SHA-256, as the CI does.
