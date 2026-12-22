# Contributing

Contributions are welcome, from people and from AI coding assistants. AI coding agents: read `AGENTS.md` first.

## Setup

```bash
uv sync --extra aws --extra mcp --extra guard   # uv only: never pip or a manual venv
uv run pytest -q                                # must stay green; labs and optional tools are skipped when absent
uvx ruff@0.17.8 check aisec tests --select E,F,W --ignore E501,E741
```

A test that only runs when a tool, a lab or a variable is there must run somewhere. In the CI's full run a test
skipped for a reason that `tests/conftest.py` does not declare fails the job: wire the tool or the variable into
a job, or add the reason to `SKIPPED_IN_THE_FULL_RUN` with the job that runs the test instead (or why none can).
`tests/test_ci_gates.py` checks that every `AISEC_*` variable the tests read is set by a workflow.

Add a dependency with `uv add <pkg>` (`--dev`, `--optional <extra>`) and commit `uv.lock` with `pyproject.toml`.
The labs that the tests use when they are running (mock AWS, a Kubernetes API server, a weak Linux host, local
models) are described in `docs/GETTING-STARTED.md` with the environment variables that enable their tests.

## How to contribute

Where code goes and what each package may import: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (checked by
`tests/test_layers.py`).

1. **Scanner parsers** (`aisec/ingest/`): every output becomes an `aisec.core.models.Finding`; add a real output sample
   in `tests/fixtures/` (anonymized) and a test. Never keep secret values, command lines or tool results.
2. **Detections** (scanners, Semgrep rules, guard patterns): give positive and negative cases, and measure the noise
   on a real corpus before proposing; say how in the pull request.
3. **Remediations** (`aisec/data/remediations.yaml`): one entry per kind of finding, with verification steps; place
   specific entries before the generic ones (the first match wins). Custodian policies must pass
   `custodian validate`.
4. **Kyverno** (`policies/kubernetes/`): run `uv run aisec fuzz k8s` (0 gaps) and regenerate the test suite with
   `uv run aisec fuzz k8s --write-tests policies/kubernetes/tests`. It takes a Kyverno CLI of 1.17 or later (the
   CI uses 1.20.0): the policies are `ValidatingPolicy` objects, one per control. `policies/kubernetes/legacy/` holds the same
   controls as a `ClusterPolicy` for Kyverno 1.19 and older; it is frozen (a control that changes there changes
   in both, and `tests/test_policies.py` keeps their names and messages the same).
5. **Fuzzers** (`aisec/redteam/`): new attack cases need a harmless, measurable goal (marker, canary, tool call) and a
   lab target behaviour that proves the oracle works. Fuzzers only target lab hosts unless written authorization
   exists (`aisec/core/scope.py`); do not weaken this.
6. **Documentation** (`docs/`): update it with the capability, in English. A new page goes into the `nav` of `mkdocs.yml` (a test checks it); `uvx --from mkdocs==1.6.1 --with mkdocs-material==9.8.3 mkdocs build --strict` must pass.

## Tickets and labels

Every change starts from an issue (the forms ask what to remove before posting). Pull requests carry a batch of
5 to 10 tickets, one commit per ticket, and close them all (`Closes #n` for each): the full CI, labs included, runs
once per batch instead of once per ticket. A blocking bug fix may go alone.

| Label | Values |
|---|---|
| `type:` | `feature`, `bug`, `chore`, `refactor` |
| `priority:` | `critical`, `high`, `medium`, `low` |
| `status:` | `to-do` -> `in-progress` -> `done`; `blocked` (with a comment saying on what) |
| topic | `security`, `kubernetes` |

Milestones group the tickets of the next version.

## Dependencies and pinned tools

- Python packages, GitHub Actions and base images: Dependabot, weekly and grouped (`.github/dependabot.yml`).
- Scanners pinned in workflows and `deploy/Containerfile`: `uv run --no-project --with requests python
  scripts/update_pins.py` reports newer releases, `--write` applies them (a release is taken once it is 3 days old,
  with the checksum from the project's published file; known-bad releases are denied). The weekly
  `pinned-tools` workflow does it and delivers the update as a patch, in an issue labelled `dependencies` and as
  an artifact of the run: the token of a job may not change a workflow file, and most pins live in one. Apply
  it on a branch (`gh run download <run> -n pinned-tools-patch && git apply pinned-tools.patch`) and open a
  pull request: the CI checks every new version.

## Releasing

Versions: each pull request adds its entry to the `Unreleased` section of `CHANGELOG.md`; a release (the next
patch version, v0.3.x) groups several merged tickets, in its own pull request. A minor version groups a larger
change, announced in its own ticket.

1. In a pull request: bump the version in `pyproject.toml` and `aisec/__init__.py`, run `uv lock`, and add the
   `## vX.Y.Z - <date> - <title>` section at the top of `CHANGELOG.md`.
2. Merge it. `.github/workflows/release.yml` builds the sdist and wheel, checks the installed command, attests the
   build provenance, creates the annotated tag `vX.Y.Z` and the GitHub release with the changelog section as notes.
   Every tag gets its release; the workflow does nothing when the tag already exists.
3. Check an artifact: `gh attestation verify <file> --repo MrWENS69/AI_INFRA_SECURITY`; each release also carries
   the attestation's Sigstore bundle (`aisec-<version>.sigstore.json`) for offline checks
   (`gh attestation verify <file> --bundle aisec-<version>.sigstore.json --repo MrWENS69/AI_INFRA_SECURITY`).

## Rules

- Never commit secrets; webhooks and API keys come from environment variables or CI secrets.
- Nothing about a person or an environment in the repository: use placeholders (`wens`, `example.com`,
  `123456789012`, RFC 5737 addresses). `tests/test_public_hygiene.py` checks the generic part.
- Destructive remediations are never auto-applied: they go through `aisec approvals`.
- Pin GitHub Actions to commit SHAs and verify downloaded binaries with SHA-256.
- One change per pull request, linked to its issue; the CI (tests, Semgrep, zizmor, Trivy, aisec's own triage) must
  pass.
