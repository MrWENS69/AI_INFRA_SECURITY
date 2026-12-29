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

Where to post what:

- a bug, or a detection that is wrong or missing: an issue, with its form;
- an idea for a feature, or a question: [Discussions](https://github.com/MrWENS69/AI_INFRA_SECURITY/discussions).
  The maintainer turns an idea that is taken into an issue;
- a vulnerability in aisec: privately, as [SECURITY.md](SECURITY.md) says, never in an issue or a discussion.

**Which system runs when.** The checks are split by system, so that none holds the others back:

| System | For a pull request | On `main`, on a schedule, by hand |
|---|---|---|
| Linux | always: the tests, the scanners, the live labs, and the two checks `main` requires | yes |
| Windows | when the pull request changes Windows' own files (`windows-probe.yml`), or the install lines (`published.yml`) | yes, for the files Windows shares with Linux too, and the everyday commands and the whole test suite (`windows.yml`) |
| macOS | never: one of GitHub's macOS machines can wait for hours | yes, in a workflow of its own (`macos.yml`): the flake, the formula, the published packages |

A macOS job that GitHub gives no machine is cancelled after about fifteen minutes, and its run then reads as failed
although nothing of the repository failed. So everything that needs a macOS machine is in one workflow, "macOS"
(`macos.yml`), which calls the workflows of the formula, the flake and the published packages for macOS alone: a
run that is red for lack of a machine is a run of that name, and never one that also holds Linux or Windows jobs.
Its last job (`scripts/macos_verdict.py`) says which it was: a macOS job that got no machine, whose checks are
then not verified for that run, or one that ran and did not pass.

The unit tests of the Windows rules run on Linux, on recorded answers of real machines, for every pull request.
To run the test suite on a Windows machine, set `PYTHONUTF8` first (`$env:PYTHONUTF8 = "1"`): the tests write files
without naming an encoding. aisec does name it (`tests/test_text_encoding.py`). A test that starts a shell script is
marked `@pytest.mark.posix("why")` and is skipped there.
What a system finds on `main` after a merge is fixed forward.

The branch of a pull request does not stay behind: GitHub deletes it when a person merges the pull request, and
`.github/workflows/branch-cleanup.yml` deletes it when the pull request is closed without being merged (a branch
of this repository only; "Restore branch" on the page of the pull request brings it back). GitHub does not delete
the branch of a pull request merged with the token of a workflow: the workflow that merges the packaging pull
request of a release starts `branch-cleanup.yml` for it. That workflow can be started by hand too, with the number
of a closed pull request whose branch was left behind (Actions, "Branch cleanup", "Run workflow"): it deletes the
branch only if the pull request is closed, comes from this repository, and the branch has not moved since. Four times
a day it looks by itself for such branches: those of Dependabot's pull requests, merged by a workflow too, stay behind.
A branch that never had a pull request is left alone.

A pull request from a fork is welcome. It is merged by the maintainer, after their review: `main` requires it
(an approving review, and the checks). Only Dependabot's own updates are approved by a workflow, and
they still wait for the same rules. Two pull requests are opened by workflows of this repository
([below](#pull-requests-a-workflow-opens)): one of them is approved by its workflow, once checked again.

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

- `flake.lock`: the weekly job of the Nix flake workflow updates it, checks the flake and runs the command with
  it, and opens or updates one pull request (branch `sync/flake-lock`) that changes that file alone.

### Pull requests a workflow opens

Two synchronisations arrive as pull requests that a workflow opens: `flake.lock` when nixpkgs moves (above), and
the formula and the `PKGBUILD` kept in the repository after a release ([Homebrew](#homebrew)). A pull request
opened with the default token of a workflow starts no CI, so these are opened with the token of a GitHub App
installed on the repository for that purpose. What holds it:

- the App may write contents and pull requests, and has no right on workflow files;
- its private key is a secret of the repository, named in the two jobs that open these pull requests and nowhere
  else. Those jobs do not run for a pull request, and not in a fork;
- the token is made in the job, for this repository, and is given to one step: `scripts/open_sync_pr.py`, which
  commits the given files on a `sync/` branch through the API and opens or updates one pull request. It refuses
  a workflow file. Nothing approves or merges with it;
- `tests/test_ci_gates.py` refuses a workflow that uses the secret or the token in any other way.

**The one of a release is approved and merged by its own workflow** (#501), with the token of the job, never
the App's, and only when every condition holds, read again at that moment (`scripts/approve_sync_pr.py`):

- it comes from a branch of this repository, never a fork, and its head is the one commit the workflow created,
  verified, on top of `main`;
- the formula and the `PKGBUILD` are, byte for byte, the two files of the release, downloaded again; the changelog
  gets its one line; nothing else changes;
- every check of that commit is finished and none failed, the two required ones and those that install the formula
  and build the package among them.

A condition that does not hold: nothing is approved, the job fails with the reason, and the pull request waits for
a person. To check one by hand, download `ai-infra-sec.rb` and `PKGBUILD` from the release and compare them with
the two files of the branch (`cmp`).

**The one of `flake.lock` is not**: there is nothing to compare its content with. An agent of the project merges it, as the
other pull requests of the project itself (`AGENTS.md`), once it is seen that it changes this file alone, that the revision
is one nixpkgs published, and that every check passed. A pull request from a contributor waits for the maintainer.

## Releasing

Work goes in sprints: one ticket lists the changes and the tests to do, the changes are merged as they are ready, and
**one version is published at the end**, when each line is done or moved out with the reason. Between two sprints,
`main` is ahead of the published version. Only a fault that cannot wait (a vulnerability in aisec, a command that
damages something) gets a version of its own.

Versions: each pull request adds its entry to the `Unreleased` section of `CHANGELOG.md`; a release (the next patch
version) groups what the sprint merged, in its own pull request. A minor version groups a larger change, announced in
its own ticket.

1. In a pull request: bump the version in `pyproject.toml` and `aisec/__init__.py`, run `uv lock`, and add the
   `## vX.Y.Z - <date> - <title>` section at the top of `CHANGELOG.md`.
2. Merge it. `.github/workflows/release.yml` builds the sdist and wheel, checks them as PyPI does and by running
   the installed command, attests the build provenance, creates the annotated tag `vX.Y.Z` and the GitHub release
   with the changelog section as notes. Every tag gets its release; the workflow does nothing when the tag
   already exists.
3. Check an artifact: `gh attestation verify <file> --repo MrWENS69/AI_INFRA_SECURITY`; each release also carries
   the attestation's Sigstore bundle (`ai_infra_sec-<version>.sigstore.json`) for offline checks
   (`gh attestation verify <file> --bundle ai_infra_sec-<version>.sigstore.json --repo MrWENS69/AI_INFRA_SECURITY`).

The distribution is named `ai-infra-sec` (the command and the Python package stay `aisec`): the files of a release
are `ai_infra_sec-<version>-py3-none-any.whl` and `ai_infra_sec-<version>.tar.gz`. Releases up to v0.5.1 hold
`aisec-<version>...`.

### PyPI (set up once, by a maintainer)

A release goes to PyPI through *trusted publishing*: PyPI trusts the identity of the release workflow, and no token
is stored in the repository or anywhere else. Until it is set up, the job `Publish to PyPI` is skipped and a
release is what it was.

1. On pypi.org, signed in: *Publishing*, then add a **pending publisher** for a project that does not exist yet.
   PyPI project name `ai-infra-sec`, owner `MrWENS69`, repository `AI_INFRA_SECURITY`, workflow `release.yml`,
   environment `pypi`.
2. In this repository, *Settings*, *Environments*: create the environment `pypi`. Under *Deployment branches and
   tags*, allow `main` only: the release workflow can also be started by hand from any branch, and only a run on
   `main` should be able to publish. A required reviewer there makes each publication wait for an approval
   (optional).
3. *Settings*, *Secrets and variables*, *Actions*, *Variables*: add the repository variable `PYPI_PUBLISH` with the
   value `true`.

The next release is then published. PyPI keeps a version for good: a version that was published cannot be
published again, even after it is deleted.

Do steps 1 to 3 and a release close together: the name is not kept for the project in between. PyPI's
documentation: a pending publisher "does not create a project or reserve a project's name until it is actually
used to publish", and it is invalidated if someone else registers the name first.

Only once a version is on PyPI, add the install lines to `README.md` (`uv tool install ai-infra-sec`,
`pipx install ai-infra-sec`): not before, they would not work. To run it without installing, the command is
`uvx --from ai-infra-sec aisec`, never `uvx aisec`: that one would fetch whatever package is named `aisec`.

### Homebrew

`scripts/homebrew_formula.py` writes the formula of a version: aisec in a virtual environment of its own, from
the source archive of the release and from the source archive of each package it needs at run time, with the
versions and the SHA-256 that `uv.lock` holds. The release workflow attaches the formula of each release to it
(`ai-infra-sec.rb`). `.github/workflows/homebrew.yml` installs the formula of a commit with Homebrew itself and
runs the command: on Linux for a pull request, and on macOS too once the commit is on `main`. A job that needs one
of GitHub's macOS machines never runs for a pull request: such a machine can wait for hours, and the pull request
would carry a check that never starts. The same holds for the Nix flake and for the published packages.

`Formula/ai-infra-sec.rb` in this repository is the formula of the last release. It cannot be in the release's
own pull request: the SHA-256 of the archive is known once the release is built. Once it has published a
version, the release workflow therefore starts `.github/workflows/sync-packaging.yml`, which opens a pull request
(branch `sync/packaging-v<version>`) that replaces the formula and `packaging/arch/PKGBUILD` with the two files
of that release (`scripts/sync_packaging.py`, then
[a pull request a workflow opens](#pull-requests-a-workflow-opens)). It can be started by hand for a version
(`gh workflow run sync-packaging.yml -f version=<version>`). The release workflow itself names no secret. By
hand, the formula is:

```bash
curl -fsSLo Formula/ai-infra-sec.rb \
  https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/latest/download/ai-infra-sec.rb
```

The Homebrew workflow then downloads the archive it names and each of its packages, and compares them with
their SHA-256.

To offer `brew install MrWENS69/tap/ai-infra-sec`, a maintainer creates the repository `MrWENS69/homebrew-tap` and
puts the formula of the latest release in its `Formula` directory:

```bash
curl -fsSLo Formula/ai-infra-sec.rb \
  https://github.com/MrWENS69/AI_INFRA_SECURITY/releases/latest/download/ai-infra-sec.rb
```

Since Homebrew 6, a tap that is not Homebrew's own must be trusted: installing by the full name, as above, trusts
that formula only (Homebrew's "Tap Trust" page). Add the line to `README.md` once the tap exists.

## Rules

- Never commit secrets; webhooks and API keys come from environment variables or CI secrets.
- Nothing about a person or an environment in the repository: use placeholders (`wens`, `example.com`,
  `123456789012`, RFC 5737 addresses). `tests/test_public_hygiene.py` checks the generic part.
- Destructive remediations are never auto-applied: they go through `aisec approvals`.
- Pin GitHub Actions to commit SHAs and verify downloaded binaries with SHA-256.
- One change per pull request, linked to its issue; the CI (tests, Semgrep, zizmor, Trivy, aisec's own triage) must
  pass.
