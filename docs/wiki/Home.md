# aisec

Self-hosted security platform for cloud, Kubernetes, servers and AI systems. It finds what is exposed, ranks it by
real exploitability (CISA KEV, EPSS, public exploits, attack paths), proposes fixes, applies the approved ones and
verifies them. It also covers what AI brings: agents and their tools (MCP), the documents they read, the models they
load and the data they are trained on, the CI jobs that run them, and the traffic of LLM gateways.

**Start here**: [[Install]] -> [[Quick start]] -> [[Modules]].

| I want to | Page |
|---|---|
| install it and get a first report | [[Install]], [[Quick start]] |
| choose what it watches, one module at a time | [[Modules]] |
| scan clouds, clusters, servers, sites, code | [[Collectors and scanners]] |
| check AI agents, MCP servers, documents, models, training runs, LLM traffic | [[AI security]] |
| run it all the time, on a server or in Kubernetes | [[Deploy]] |
| run it in another repository's CI or before each commit | [[CI integration]] |
| understand how it stays current every day | [[Daily updates]] |
| know what it will never do to my systems | [[Safe by design]] |
| understand the code and contribute | [[Architecture]], [[Contributing]] |
| fix a problem | [[FAQ and troubleshooting]] |

These pages are the map. The reference lives in the repository ([docs/](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs)) and on the
[documentation site](https://mrwens69.github.io/AI_INFRA_SECURITY/):

- [First steps](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/FIRST-STEPS.md): install, a first report and the whole loop on local labs in about 15 minutes.
- [Getting started](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md): every feature with the commands to run it, by section.
- [Field testing](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/FIELD-TESTING.md): the checks still to do on real systems, and what to report back.
- [Deploy](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md): rootless container (Podman quadlet), systemd timer, or the Helm chart.
- [Notifications](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/NOTIFICATIONS.md): Slack, e-mail, webhook.
- [Architecture](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/ARCHITECTURE.md): the package layers, what may import what, and where new code goes.
- [Design notes, measured results and opinions](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/AUTONOMOUS-AGENTS-AND-LLM-FUZZING.md).

Releases and their notes: [GitHub releases](https://github.com/MrWENS69/AI_INFRA_SECURITY/releases),
[changelog](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/CHANGELOG.md).
