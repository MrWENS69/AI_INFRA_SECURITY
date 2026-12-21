# aisec

Self-hosted security platform for cloud, Kubernetes, servers and AI systems: it finds what is exposed, ranks it by
real exploitability (CISA KEV, EPSS, public exploits, attack paths), proposes fixes, applies them only after a human
approves, and checks that they worked. It also covers the attack surface that AI brings: agents, their tools (MCP),
their documents, their models and the CI jobs that run them.

## Start here

- [First steps](FIRST-STEPS.md): install with uv and run the demos in about 15 minutes.
- [Getting started](GETTING-STARTED.md): every command, collector and scanner, section by section.
- [Deploy](DEPLOY.md): a server (Podman, systemd), a cluster (Helm chart) or the published image.
- [Architecture](ARCHITECTURE.md): the package layers and where new code goes.

## Elsewhere

- Source, issues and releases: [github.com/MrWENS69/AI_INFRA_SECURITY](https://github.com/MrWENS69/AI_INFRA_SECURITY)
- The wiki keeps short task-oriented pages: [wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki)
- Security reports: see `SECURITY.md` in the repository.

The **Background notes** section keeps the early exploration documents of the project. They describe ideas and
tools, not always what aisec does today: the guides and the design pages are the reference.
