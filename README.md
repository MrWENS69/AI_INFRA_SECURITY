# aisec - AI Cloud Security Platform

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MrWENS69/AI_INFRA_SECURITY/badge)](https://scorecard.dev/viewer/?uri=github.com/MrWENS69/AI_INFRA_SECURITY)
[Wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki) · [Documentation site](https://mrwens69.github.io/AI_INFRA_SECURITY/)

Self-hosted security platform for cloud, Kubernetes, servers and AI systems: it finds what is exposed, ranks it by
real exploitability, proposes fixes, applies them only after a human approves, and checks that they worked. It also
covers what AI brings: agents, their tools (MCP), their documents, their models and the CI jobs that run them.

## An example

A project with two files. An agent is given a tool server, in `.mcp.json`:

```json
{"mcpServers": {"notes": {"command": "npx", "args": ["-y", "notes-mcp"], "autoApprove": ["*"]}}}
```

And it reads `docs/returns.md`, where somebody hid an order for it in an HTML comment. What `aisec audit ai .` says:

```text
MCP configurations and agent settings: 1 scanned, 1 high, 1 medium
    - Every tool of MCP server notes runs without asking
    - MCP server notes runs an unpinned package (notes-mcp)
documents (docs): 1 scanned, 1 high
    - Hidden instructions for AI models: docs/returns.md
report: out/audit-ai/latest-report.html (and out/audit-ai/report-run1.md)
```

Nothing is sent anywhere, the server is not started, and no model is loaded.

## Install

On Linux, macOS and Windows, with Python 3.11 or later. The package is `ai-infra-sec`, the command is `aisec`:

```bash
uv tool install ai-infra-sec             # or: pipx install ai-infra-sec
uvx --from ai-infra-sec aisec doctor     # or without installing
brew install MrWENS69/tap/ai-infra-sec   # or with Homebrew, on macOS and Linux
```

A signed container image, a Helm chart, Nix, Arch Linux or a checkout:
[all the ways to install it](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Install).

## The commands to start with

```bash
aisec audit ai .                         # every AI check of a project, one report
aisec doctor                             # what works on this machine, and how to enable the rest
aisec init --profile host                # a configuration to watch your own systems
aisec watch -c config/aisec.yaml         # collect, triage, report, again and again
```

Then: [the quick start](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Quick-start), and
[in your CI or before each commit](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/CI-integration).

## What it covers

- **AI**: MCP servers, coding agents and their instruction files, documents, models, training runs, LLM applications and
  the logs of what they are asked ([the risks, and the check for each](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/AI-security))
- **Cloud and Kubernetes**: AWS, GCP, Azure and clusters, with the attack paths from the internet to your data
- **Servers, networks and sites**: Linux and Windows hosts, what really answers on your ranges, what a site gives away
- **Code and what delivers it**: source, dependencies, images, secrets; GitHub, GitLab, Gitea, Azure DevOps, Bitbucket,
  Jenkins, Argo CD, Nexus, Artifactory, Harbor
- **AI platforms**: LiteLLM, Open WebUI, MLflow, Weights & Biases

[Every command, and what it finds](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Collectors-and-scanners).

## Safe by design

It reads; a fix that changes something waits for your approval. Active checks refuse a target you did not say is yours.
Secrets are never kept. What could not be checked is said, and never passes for a good result.
[The details](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki/Safe-by-design).

## More

- The [wiki](https://github.com/MrWENS69/AI_INFRA_SECURITY/wiki) is the map; [first steps](docs/FIRST-STEPS.md) is a tour
  of 15 minutes, and [getting started](docs/GETTING-STARTED.md) has every feature with its commands.
- What changed in each version: [changelog](CHANGELOG.md).
- To contribute: [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability: [SECURITY.md](SECURITY.md).

## Credits and special thanks

aisec stands on the work of others. None of what follows is ours, and aisec would be much smaller without it.

**The scanners it runs or reads**
- Cloud and Kubernetes: [Prowler](https://github.com/prowler-cloud/prowler), [Kubescape](https://github.com/kubescape/kubescape),
  [KubeHound](https://github.com/DataDog/KubeHound), [Falco](https://github.com/falcosecurity/falco),
  [BloodHound CE](https://github.com/SpecterOps/BloodHound) to explore the attack paths
- Code, images and secrets: [Semgrep](https://github.com/semgrep/semgrep) and the authors of its rules,
  [Trivy](https://github.com/aquasecurity/trivy), [TruffleHog](https://github.com/trufflesecurity/trufflehog),
  [Checkov](https://github.com/bridgecrewio/checkov), [Snyk](https://github.com/snyk/cli)
- Sites and networks: [nuclei](https://github.com/projectdiscovery/nuclei) and everybody who writes its
  [templates](https://github.com/projectdiscovery/nuclei-templates), [ZAP](https://github.com/zaproxy/zaproxy)

**The red teams and the guards of AI**
- [garak](https://github.com/NVIDIA/garak), [promptfoo](https://github.com/promptfoo/promptfoo),
  [PyRIT](https://github.com/microsoft/PyRIT), Cisco's [MCP scanner](https://github.com/cisco-ai-defense/mcp-scanner), and
  Protect AI's [prompt injection model](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) for the input guard

**What applies the fixes and holds the rules**
- [Cloud Custodian](https://github.com/cloud-custodian/cloud-custodian), [Kyverno](https://github.com/kyverno/kyverno),
  [Gatekeeper](https://github.com/open-policy-agent/gatekeeper)

**The knowledge, given to everybody**
- Vulnerabilities and exploits: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  [EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/), [NVD](https://nvd.nist.gov/), the
  [GitHub Advisory Database](https://github.com/advisories), [Exploit-DB](https://www.exploit-db.com/),
  [Metasploit](https://github.com/rapid7/metasploit-framework), [Microsoft's update guide](https://msrc.microsoft.com/update-guide/)
- Attacks on AI: [MITRE ATLAS](https://atlas.mitre.org/), the [OWASP GenAI Security Project](https://genai.owasp.org/)
- Addresses of the model providers: [models.dev](https://models.dev/)
- Common formats: [Sigma](https://github.com/SigmaHQ/sigma), [CycloneDX](https://github.com/CycloneDX/specification),
  [OCSF](https://github.com/ocsf/ocsf-schema), [OpenVEX](https://github.com/openvex/spec)

**What it is built and tested with**
- [uv](https://github.com/astral-sh/uv), [ruff](https://github.com/astral-sh/ruff), [Hypothesis](https://github.com/HypothesisWorks/hypothesis),
  [pypdf](https://github.com/py-pdf/pypdf), [Tesseract](https://github.com/tesseract-ocr/tesseract),
  [moto](https://github.com/getmoto/moto), [kind](https://github.com/kubernetes-sigs/kind), [Ollama](https://github.com/ollama/ollama),
  [cosign](https://github.com/sigstore/cosign), [zizmor](https://github.com/zizmorcore/zizmor),
  [OpenSSF Scorecard](https://github.com/ossf/scorecard)

**Special thanks** to those whose work and papers gave us ideas: [Strix](https://github.com/usestrix/strix),
[PentAGI](https://github.com/vxcontrol/pentagi), [Shannon](https://github.com/KeygraphHQ/shannon),
[Buttercup](https://github.com/trailofbits/buttercup), [ChatAFL](https://github.com/ChatAFLndss/ChatAFL),
[Spikee](https://github.com/WithSecureLabs/spikee), [DeepTeam](https://github.com/confident-ai/deepteam),
[Giskard](https://github.com/Giskard-AI/giskard), [AgentDojo](https://github.com/ethz-spylab/agentdojo) and
[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)
([our reading notes](docs/AUTONOMOUS-AGENTS-AND-LLM-FUZZING.md)). And to everybody who tries aisec and says what is wrong.

Someone is missing, or a link is wrong? [Tell us](https://github.com/MrWENS69/AI_INFRA_SECURITY/issues), it is an oversight.

## License

Apache License 2.0, see [LICENSE](LICENSE). Each project above keeps its own license.
