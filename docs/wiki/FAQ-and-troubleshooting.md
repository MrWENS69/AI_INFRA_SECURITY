# FAQ and troubleshooting

**Does aisec send my data anywhere?** No. Scanners run locally; only package identifiers go to OSV.dev for advisories,
and the intel feeds are downloads. An LLM is optional (Ollama locally, or Claude) and only words explanations.

**Will it change my systems?** Collectors are read-only. Fixes that change resources are proposals that run only
after `aisec approvals approve`, with a dry run first and a verification after.

**A command refuses a target.** That is the scope guard: list the host in `scope` and confirm with `--authorized`
that you own it or have written permission.

**`aisec run` says "unknown keys" for a collector.** A typo in a `collect:` entry; the message lists the accepted
keys.

**A command exits 2 and says "nothing was looked at".** It could read none of what it was given (a path that does
not exist, a target that did not answer, a record that cannot be read). That is on purpose: no result is not a
pass. The message names what was not read.

**The report shows `not-tested:` findings.** They list what a run could not check (a tool that is not installed, a
file without the fields a rule needs, a part of a host that did not answer). They are information, not alarms.

**`aisec watch` wrote no new report after I changed something.** A collector runs when it is due (`every_hours`,
24 by default), not at every cycle. Each cycle says in a line what ran, or which collector is next and in how
long; `aisec collect --force` runs them all now.

**`aisec watch` says "this cycle is late".** The machine was asleep or paused, or its clock was changed: nothing was
watched in between, and the line says for how long. For cycles on time, run it on a machine that stays up.

**`aisec export sarif` or `gitlab-sast` exits 2 and says "nothing was exported".** The scan found something in files,
and the export finds none of them: give `--root` the root of the repository and run it from the folder the scan was run
from. No file is written, because an empty one closes the open alerts once uploaded.

**A scan found something high and exits 0.** Most `aisec scan` commands report and exit 0; `--fail-on high` makes
them fail on it (`scan docs` and `scan model` fail by themselves). A command that exits 0 on a high finding says
so on the error stream.

**`permission denied: ... cannot be written`.** The command may not write where it was pointed. In the container
image it runs as uid 10001: give the mounted folder to that user (rootless Podman:
`--userns keep-id:uid=10001,gid=10001`, as the unit files in `deploy/` do).

**Which optional tool do I lack?** `aisec doctor` for this machine, `aisec modules` per module: each names the
command that brings what is missing.

**A finding is wrong.** Open an issue with the "False positive or missed detection" form; remove account ids,
hostnames, IP addresses and secrets first. To silence it meanwhile: `aisec risk accept <fingerprint> --reason "..."`,
accepted risks as code (`.aisec/accepted.yaml`) or an OpenVEX statement. `aisec learn` shows what the triage learned from
such decisions.

**Something else.** `uv run aisec doctor`, then [docs/GETTING-STARTED.md, Troubleshooting](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md#troubleshooting).
