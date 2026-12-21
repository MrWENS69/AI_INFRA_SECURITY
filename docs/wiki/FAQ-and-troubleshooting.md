# FAQ and troubleshooting

**Does aisec send my data anywhere?** No. Scanners run locally; only package identifiers go to OSV.dev for advisories,
and the intel feeds are downloads. An LLM is optional (Ollama locally, or Claude) and only words explanations.

**Will it change my systems?** Collectors are read-only. Fixes that change resources are proposals that run only
after `aisec approvals approve`, with a dry run first and a verification after.

**A command refuses a target.** That is the scope guard: list the host in `scope` and confirm with `--authorized`
that you own it or have written permission.

**`aisec run` says "unknown keys" for a collector.** A typo in a `collect:` entry; the message lists the accepted
keys.

**A finding is wrong.** Open an issue with the "False positive or missed detection" form; remove account ids,
hostnames, IP addresses and secrets first. To silence it meanwhile: accepted risks as code (`.aisec/accepted.yaml`)
or an OpenVEX statement.

**Something else.** `uv run aisec doctor`, then [docs/GETTING-STARTED.md, Troubleshooting](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#troubleshooting).
