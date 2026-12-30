# Changelog

All notable changes to this project. Versions follow [semantic versioning](https://semver.org/); before 1.0, a
minor version may change Python import paths, never the command line without a note here.

## Unreleased

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.8.4.
- `aisec watch` with `notify: true` sends its summary when something changed, and otherwise once every 24 hours. It sent one
  at every run, 24 a day with hourly collectors, whatever they said. `aisec run --notify` still sends one each time. (#1)

### Fixed

- The summary sent by `--notify` says when inputs could not be read. It said "0 findings" alone, as for a clean result. (#1)

## v0.8.4 - 2026-12-29 - The MCP gateway keeps your rules

Helm chart 0.3.47 (appVersion 0.8.4).

A security fix for `aisec mcp-gateway`. **Update if you use it, then check the rules of your pin file.** Nothing else changes
in the commands.

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.8.3.
- The README is short: what aisec does, an example, the install and four commands. The rest was already in the wiki, or
  has moved there: every command and what it finds, the guarantees, the CI, the daily updates. It now credits, with a link,
  each project aisec runs, reads, learns from or is tested with. (#745)

### Fixed

- `aisec mcp-gateway`: a rule or an approval given while the gateway runs could be ignored or lost. **If you set a rule on a
  running gateway, check that it is still in the pin file, and set it again if it is not.** (#747)
  - A rule written at the same instant as the gateway's own write (up to 16 ms on Windows) was not seen until the next
    change of the file. With `--confirm`, calls went through without the question.
  - When the gateway recorded a new or changed tool, it wrote back what it had read at its last call, and erased what had
    been decided since. It now changes only what it has to, on what the file holds at that moment, one writer at a time.
  - A tool approved while the gateway runs is shown at the next list, without waiting for a call.
  - Each write made the pin file readable by every account again, also when its user had closed it. It now keeps the rights
    it has. A new one is for its owner only: if another account has to read it, give it the right once.

## v0.8.3 - 2026-12-29 - Servers that are not up to date

Helm chart 0.3.46 (appVersion 0.8.3).

The commands that read the settings of a server had been verified on recent versions. They were run on real older ones, set
wrong on purpose. **Run them again on a LiteLLM, Jenkins, Argo CD, Gitea, Forgejo, Harbor or GitLab that is not up to date.**

### Fixed

- `aisec recon litellm` said too little of older LiteLLM gateways. **Run it again if yours is older than 1.102.0.** (#727)
  - Before 1.80.0, any key can call every MCP server of the gateway, also a key made for a single model: now said.
  - Before 1.102.0, the administration page always takes the password shared by all. This was listed as "not read".
  - Before 1.81.0, a key did not come with its user: the keys of administrators passed for ordinary ones.
  - Before 1.84.0, the account that only reads is refused some parts. The advice said that it reads everything.
  - The MCP servers written in the configuration file (`--config`) are read.
- `aisec recon jenkins` did not find the security page of a server up to 2.346. **Run it again on such a server.** An open
  sign-up that makes administrators was "high" and not "critical", and "every account is an administrator" was not said. A
  server that does not check what its agents ask is now reported too (`jenkins-agents-not-checked`). (#724)
- `aisec recon argocd`, on a server older than 3.0 that lets strangers in and gives them no right, said that anybody can read
  the applications. And a question that an older server does not know passed for a "no": it is now listed as not read. (#724)
- `aisec recon gitea`: before Gitea 1.19, every protected branch was said not to be protected. Before 1.23, an administrator
  can always merge against the rule, and nothing was said. A Forgejo older than 7.0 passed for a Gitea. (#708)
- `aisec recon harbor`, on an older server (seen on 2.4 and 2.8): a wrong password was not noticed. Only the public projects
  were then read, and the command ended well. And a server without a scanner was listed as a part not read: its images are
  now said not to be scanned. (#708)
- `aisec recon gitlab`, on an older server: before 17.1, nothing was said when Developers can replace the variables of a
  pipeline. Before 17.0, the default protection of a group's new branches was not read, or was read from a setting that this
  version does not apply. Before 19.0, a webhook without a secret token was passed over in silence: GitLab does not say it, and
  aisec now does. (#708)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.8.2.

## v0.8.2 - 2026-12-29 - What two days in the field showed

Helm chart 0.3.45 (appVersion 0.8.2).

### Fixed

- `aisec recon open-webui` (v0.8.1) stayed silent where it should have spoken, and was wrong in places. **Run it again.**
  - Before Open WebUI 0.9.0, any account can use the provider's key on any path, and this cannot be turned off: now said.
  - A part the server refuses to the key is now named, as is a CORS question that failed. Both passed for "nothing found".
  - Now read too: groups whose members can run code, a Jupyter server used by the code interpreter only, Ollama, the tool
    servers and the check of their certificates, the audit log and the cookie when the environment does not name them.
  - No longer said by mistake: a certificate not checked when its authority is given as a file; the cloud metadata service
    reached by local web fetch, which Open WebUI refuses since 0.6.37; tools when they are switched off; a switch set to `1`,
    which Open WebUI reads as off; the role of new accounts from an environment that the server may not follow.
  - "Another site can read a signed-in user's data" was too much: it is a page on another port of the host, or another name
    of the same domain, unless the session cookie is `SameSite=None`.
  - An address is kept without its user, password and query. The key of the configuration is `env_file`, not `env`.
- `--ca-cert` (`ca_cert`) was ignored where `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE` is set: a server with a certificate of
  your own authority was refused, by every command that reads a forge, a registry or a gateway.
- `aisec watch` did not see that its machine had been asleep: when it woke up, the rest of the hour was still to wait, and
  nothing said that nothing had been watched. The cycle now starts within 30 seconds of the wake-up, says how late it is,
  and leaves a `late` event in the audit trail. Found by two days of field test.
- `docker stop`, Kubernetes and systemd ask a program to end with SIGTERM. In the container image, `aisec watch`, `aisec
  dashboard`, `aisec lab` and `aisec mcp-gateway run --upstream` did not receive it, and were killed 10 or 30 seconds
  later. They now end at once, with exit code 0.
- The guide for field tests said that two sets of commands came with v0.8.1; they came with v0.8.0.

### Changed

- TruffleHog 3.101.0 and twine 7.0.0, in the CI, the image and the guide.
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.8.1.

## v0.8.1 - 2026-12-28 - The settings of what sits in front of your models

Helm chart 0.3.44 (appVersion 0.8.1).

**New**

- `aisec recon jenkins` reads the settings of a Jenkins server and of its jobs: what is open without an account, asked for
  without one; who is an administrator; builds that run on the server itself; jobs that run what a stranger writes in a
  pull request; keys written in jobs. `aisec research versions` then looks its version and its plugins up in the warnings
  Jenkins publishes. Module `jenkins`, collector `jenkins-posture`.
- `aisec recon argocd` reads the settings of an Argo CD server, its projects and its applications. What a stranger, and an
  account that should only read, may change is asked of the server, not tried. Found too: projects that take any repository
  and deploy anywhere, projects that can write where Argo CD keeps its settings, tokens that never end, clusters and
  repositories whose certificate is not checked, keys written in applications. Module `argocd`, collector `argocd-posture`.
- `aisec recon open-webui` reads the settings of an Open WebUI server, without reading a chat: what a stranger is told
  without signing in, who becomes an administrator, an ordinary account that runs code on the server (its tools are Python)
  or reaches the inside of the network, a provider's key lent on any path, LDAP without TLS, an SSO sign-in merged by
  e-mail. A few settings that live only in the server's environment are read from a copy given with `--env`. The CORS
  answer is measured to see whether another site can read a signed-in user's data. Module `open-webui`, collector
  `open-webui-posture`.
- `aisec recon litellm` reads the settings of a LiteLLM gateway, without calling a model: what anybody can use without a key,
  routes that lend the provider's key to a stranger, callers who can have this key sent to an address of their choice, new
  accounts that are administrators, keys without an end or a budget, providers and tools that are not checked, and, from a
  copy of its configuration file, keys written there. Module `litellm`, collector `litellm-posture`.

**Fixed**

- The GitLab mirror wrote every past release again for each new one, until GitLab refused more requests. It now reads the
  list once, writes what differs, and waits as long as GitLab asks.

**Changed**

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.8.0.

## v0.8.0 - 2026-12-28 - Where code, images and models are kept, and a long field test

Helm chart 0.3.43 (appVersion 0.8.0).

**In short**

- **The places where code, images, packages and models are kept**: GitLab, Gitea and Forgejo, Azure DevOps, Bitbucket;
  Harbor, the image registries of AWS, Azure, Google Cloud and GitHub; Nexus, Artifactory; MLflow, Weights & Biases. Who
  can read or replace something without being one of yours, and what does not hold.
- **Attacks on AI read in the logs you have**: who found your model servers, who copied the weights of a model, a chat
  history changed by somebody else, a model hub used as a mailbox, who runs models on Vertex AI.
- **Attack paths go through hosts**, from a port the internet reaches to root or SYSTEM, and on to the cloud account.
- **aisec works on Windows** beyond the inventory of a host, and `aisec watch` can run for months.
- Around sixty fixes, many of them from tests on real machines.

**What changes for a deployment**

- The alerts in GitHub code scanning move from line 1 to the line of the MCP server, the setting or the job they are
  about, and a rule has one description instead of the title of its first finding: GitHub may show some of them once as
  closed and opened again.
- A CI job that exports with a wrong `--root` turns red instead of closing its alerts.
- `aisec recon github` ends with 2, no longer 0, when nothing of the repositories could be read.
- `aisec approvals list` gets shorter at the first run: the fixes whose problem is solved, or that aisec no longer proposes,
  are withdrawn. What somebody approved, refused or applied stays.
- `aisec mcp-gateway` no longer passes on what it cannot check, such as an answer nobody asked for.
- `host-no-firewall` may appear on Ubuntu, and on hosts with Docker, where it could not fire.
- On Amazon EKS, GKE Dataplane V2 and K3s, a pod may no longer be reported as reachable: the component that enforces
  its policies is now recognized.
- `aisec scan training` no longer reports files that are written another way than in their record.

**Not run on a real account**: Azure DevOps, Bitbucket, Weights & Biases, the image registries of the clouds and the
logs of Vertex AI. They are written from the vendors' definitions; a report from somebody who has one is welcome.

### Added

- **The image registries of the clouds**: Amazon ECR in `aisec recon aws`, Azure Container Registry in `recon azure`, Google
  Artifact Registry in `recon gcp`, and ghcr.io in `recon github`. Who can push or pull an image without being one of yours,
  which tags can be put on another image, whether images are scanned, and signed where the service shows it. A repository
  of ECR is judged on its policy and its conditions, one of Google on what its roles really allow. Written from the
  vendors' definitions and run on emulators, not yet on a live account. (#708)
- **`aisec recon artifactory`** (collector `artifactory-posture`, module `artifactory`): the settings of a JFrog Artifactory.
  What anybody can download or replace without an account, access tokens that never end, virtual repositories where a
  stranger's npm or PyPI package can take the place of yours, accounts that can change every repository, and accounts sent
  in clear or to any host. `aisec research versions --nvd` looks up its version. Checked on Artifactory 7.77 and 7.161, free
  edition; what the paid edition alone answers comes from JFrog's definitions. (#708)
- **`aisec recon azure-devops`** (collector `azure-devops-posture`, module `azure-devops`): the settings of Azure DevOps
  projects. Default branches no required policy holds, or whose policies some may bypass, approvals the author can give,
  pipelines that give their secrets to pull requests from forks or whose token reaches the other projects, variables that
  should be secrets, groups of secrets and service connections open to every pipeline, and accounts or events sent in
  clear. Written from Microsoft's definitions, not yet run on a real organization. (#708)
- **`aisec recon wandb`** (collector `wandb-posture`, module `wandb`): the projects of a Weights & Biases team that anybody
  can open. Each one is asked for again without the key, and what the server shows then is what the world sees. Also the
  teams that can make a project public, and the webhooks over plain HTTP. Written after W&B's own client, not yet run on a
  real account. (#708)
- **`aisec recon bitbucket`** (collector `bitbucket-posture`, module `bitbucket`): the settings of a Bitbucket Cloud workspace.
  Main branches every writer can push to, merge checks that only warn, variables that are not secured, webhooks in clear or
  without a secret, and private repositories whose forks can be public. Written from Atlassian's definitions, not yet run
  on a real workspace. (#708)
- `CITATION.cff`: how to cite the project, and a line in the README on its read-only copy on GitLab.
- **GitLab mirror workflow** (`.github/workflows/gitlab-mirror.yml`): on a push to `main` or of a version tag, on a
  published or edited GitHub Release, and by hand, `main` and tags are pushed to the public GitLab mirror. A release
  is copied there (name, notes, date, asset links), and the latest stable SemVer version tags the GitLab CI/CD
  Catalog component when that tag is missing. `release.yml` starts that workflow after a new version, because a release made
  with the default token starts none. The GitLab token is sent in HTTP headers only; a fork without the secret skips.
- **`aisec recon nexus`** (collector `nexus-posture`, module `nexus`): the settings of a Sonatype Nexus Repository. What a
  request without an account can download, add or replace, npm and PyPI groups where a stranger's package can take the
  place of yours, versions that can be replaced, accounts that can change every repository, packages fetched in clear, and
  sign-in by a request header. `aisec research versions --nvd` looks up its version. Checked on Nexus 3.76 and 3.99 by
  acting as an attacker would. (#708)
- **`aisec recon harbor`** (collector `harbor-posture`, module `harbor`): the settings of a Harbor registry. Who can pull
  without an account, which tags can be replaced by another image, whether images are scanned, signed and held back,
  robot accounts that reach every project or never expire, webhooks and other registries in clear, and a sign-up page
  open to anyone. Checked on Harbor 2.15 by acting as each kind of account. (#708)
- **`aisec recon mlflow`** (collector `mlflow-posture`, module `mlflow`): the model registry of an MLflow server. Who can
  replace a model that production loads (nobody asked for an account, the password MLflow came with, a default right on
  every model, an account with a right on all of them), which models run code when they are loaded, which ones nobody can
  trace or are fetched in clear, and the keys left in tags, descriptions and parameters. Checked on MLflow 3.19 and 2.22
  by acting as each kind of account. (#708)
- **`aisec recon gitlab`** (collector `gitlab-posture`, module `gitlab`): the settings of GitLab projects and groups, on
  gitlab.com or on a server of your own. Who can push to the default branch, which branches receive the CI/CD variables
  that hold a secret, what the job token may do, which runners take the jobs of any branch, and the webhooks, mirrors,
  keys and tokens that are in clear, that write, that never expire or that nobody uses. Read-only; the values GitLab's
  API returns are never kept. (#708)
- `aisec research versions --nvd` looks up the version of a GitLab server, from that inventory or from the tag of its
  image, and leaves out what is filed against the other edition only. (#708)
- **`aisec recon gitea`** (collector `gitea-posture`, module `gitea`): the same for the repositories and organizations of a
  Gitea or a Forgejo server. The branch rule that really applies, which the two servers do not choose the same way, and
  what it holds back; tags, webhooks, deploy keys, mirrors, and the Actions variables that should be secrets. `aisec
  research versions` looks up the version of a Gitea, under both names of its module. (#708)

### Fixed

- **A fix that nothing asks for any more no longer waits for an approval.** Once a problem was solved, the run said "0
  fix(es) waiting for approval" and `aisec approvals list` still listed its fix, which could be approved: the list only
  ever grew. A fix is withdrawn when its problem is solved, when its risk is accepted, or when aisec proposes another one
  for it: after an update from v0.7.9, "revoke and rotate the exposed secret" no longer waits beside the right fix of a
  setting of Vault. What was not read again keeps waiting, and what a person decided stays. (#687)
- **`aisec recon github` ended with 0 when nothing could be read** (a mistyped name, a token that may not see the repository):
  it now says so and ends with 2, like the other commands, and the collector `github-posture` is reported as failed. A CI
  job that relied on it turns red. (#687)
- The branch of a pull request merged by a workflow (Dependabot's) no longer stays behind: `branch-cleanup.yml` looks for
  such branches four times a day.
- **`aisec recon aws` stopped when a role or a user was deleted while it ran.** It is left out, with a line that says so. (#687)
- **An account of `~/.netrc` replaced the token given to aisec**: when that file knew the server, or had a `default` line,
  GitLab, GitHub, Hugging Face, a webhook or a model was asked with that account, and a site read as nobody was read with
  it. aisec no longer reads the file; the proxy and the certificates of the environment are used as before. (#687)
- **Vulnerabilities fixed years ago were counted against current releases of software written in Go**: 26 of the 41 found
  on Grafana 13.0.0, and the latest Gitea was critical, exploited in the wild and without a fix. The records of the Go
  database do not always give OSV the version of the fix; aisec now reads it where it is, in the same record or in the
  GitHub advisory of the same flaw, and an advisory may give the last affected version instead (Harbor 2.15.5 was reported
  for a flaw fixed in 2.13.1). What nobody says is fixed is still reported, and no longer as "no fix yet" when the
  advisory only names none. The advice names the commit of a fix when nothing else is known, where it named a version that
  does not exist (`1.9.2-0.20260616...`), and never a version older than the one in use (0.311.3 for a Prometheus
  2.40.0). It concerns
  `aisec research versions`, `aisec research sbom` and the collectors that use them. (#687)
- **aisec works on Windows beyond the inventory of a host.** Until now the CI had only run the inventory and the lookup of
  updates there. The test suite and the commands of the README were run on a real Windows machine, and what they showed is
  corrected: (#687)
  - a report ended in a traceback as soon as it held a character that the encoding of the region does not have, such as
    `aisec run` on a Semgrep output and `aisec audit ai`. Every file is now written and read in UTF-8, and a console that
    cannot show a character gets its code instead;
  - a file written by `>` in Windows PowerShell 5.1 (UTF-16), or with a mark at its start, is read;
  - results name a file with `/`: an accepted risk or the record of a scan written on Linux did not hold on Windows;
  - `npx`, `az` and `gcloud`, which are `.cmd` files there, and an MCP server started by `npx`, are started;
  - `aisec recon host --target ssh://...` says that `ssh` is not on the PATH, on every system.
- **One file in a project no longer ends or blocks the scan of all the others.** A YAML or JSON file nested thousands of
  levels deep ended `aisec scan workflows`, `aisec audit ai` and `aisec scan training` in a traceback, and a workflow of
  a few lines whose aliases stand for billions of values kept them busy without end: a pull request could switch the scan
  off. Such a file is now reported as not read, and the others are. Commands given such a file (`paths`,
  `export sarif`, `research sbom`, `scan mcp --tools`, `fuzz api`) say it in a line, with exit code 2. `aisec scan model`
  says when the layers of a Keras model could not be looked at for that reason. (#687)
- A repository can hold a link to `/dev/zero` under the name of any file: `aisec audit ai` and `aisec export aibom` took
  all the memory of the machine. Links to a device and named pipes are not files of a project any more, and one given
  by name is refused in a line. (#687)
- In a git repository, a file that is a link out of it is not read, and a line says so. What such a file holds is no
  part of the project. (#687)
- `aisec ingest` on a file that is no report (an image, a program, cut or damaged JSON, a cut archive) says it in a line
  and ends with exit code 2, where it was a traceback and exit code 1. So do `aisec paths`, `aisec research sbom` and
  `aisec export bloodhound` on a JSON file of another shape. Found by the field tests. (#687)
- `aisec dashboard -c FILE` shows the knowledge base that configuration names (`kb_path`). It opened `data/aisec.db`
  whatever the file said. A file that is not there or not valid is refused, as `run` and `watch` do, and
  `aisec modules -c FILE show ID` reads that file. (#687)
- `aisec recon web` looks for API keys in all of the home page: an attribute, a script whose end is written
  `</script >` or missing. It read what one pattern took for a script. The example key of AWS's documentation is not
  reported. The three files of the prompt-injection classifier are all checked by SHA-256; two were by the id git
  gives them, a SHA-1. (#687)
- A named pipe left in the folder `aisec watch` reads no longer holds the loop. (#687)
- `trivy ... | aisec run -i -` and `aisec run -i <(trivy ...)` work. A pipe was refused as an unrecognized format, and two
  reports of two tools given by redirection (`-i /dev/stdin < report.json`) counted as one: the second marked the
  findings of the first as resolved. (#687)
- `aisec fuzz api` against an API that does not answer sends two requests per operation, not all of them: on a host that
  drops them, each one was waited for until its time limit. (#687)
- `aisec export sarif` run from a folder reached through a link refuses a file outside of it on Windows too. (#687)
- What is outside aisec and does not work is said in a line, with exit code 2: a file that is not there or holds
  something else, a host that does not answer, a port already taken, a kubeconfig without the context asked for, a full
  disk. 2,095 command lines were tried, each subcommand with missing files and with files of the wrong content: 88
  ended in a traceback, among them `aisec recon k8s` without a kubeconfig and `aisec intel update` without a network.
  `aisec -v ...` still shows the traceback, and so does a defect of aisec itself. (#687)
- `aisec demo aws` waits for the emulator that the README starts on the line before; it began before it listened. With
  `--approve` and without Cloud Custodian, it says how to install it before it starts. (#687)
- `aisec run -i scans/*.json` works: `-i` takes one or several files. It was refused, and the first-steps guide proposed
  it. (#687)
- `aisec dashboard` does not start on a file that is not a knowledge base. (#687)
- `aisec scan agents` and `aisec audit ai` no longer report a Python file that only quotes how a coding agent is started,
  such as the table of a security tool: the names the code uses decide, not the words in its strings. Compared on
  148,253 Python files: the two that differ are aisec's own. (#687)
- **`sudo <path>/aisec` could break the installation of an ordinary account**: Python left compiled files of root in it, and the
  next `uv tool upgrade` stopped halfway and left a command that no longer started. Nothing of root stays there any more. An
  installation already in that state: `sudo chown -R "$USER" ~/.local/share/uv/tools/ai-infra-sec`, then install again (#687).
- **`aisec modules` and `aisec init` ended in a traceback for an ordinary account on a machine with Apache** (not in a
  release: the module that asks for its log is new). Debian closes `/var/log/apache2`. A log that may be there behind a closed
  folder now proposes its module and says so (#687).
- **`aisec run` after a run with sudo in the same folder ended in a traceback** of SQLite: it says in a line which file it may
  not write and whose it is, exit code 2 as for the other refusals. The guide copies a log that only root may read instead of
  running `aisec` with sudo, and its LiteLLM recipe says what Podman without root needs (#687).
- **A target out of scope was refused with a sentence about a folder that cannot be written** (`aisec fuzz llm`, `fuzz api`),
  since v0.7.8. The refusal now says which host is out of scope and what to do. `aisec fuzz api` with a specification
  that is not there says so in a line instead of a traceback. (#665)
- **Kubernetes NetworkPolicies: aisec knows who enforces them on Amazon EKS, GKE Dataplane V2 and K3s.** The agent of the
  Amazon VPC CNI was looked for under a name its manifest does not use, so the policies of an EKS cluster were always
  ignored and closed pods reported as reachable. It now counts when it is turned on (`--enable-network-policy=true`:
  Amazon ships it off). When the component is there but turned off, on EKS or K3s, `aisec recon k8s` says that the
  policies protect nothing. What aisec answers is compared with real connections in the CI. (#1)
- **The GitHub Action with `path:` set to a folder of the repository uploaded an empty result.** The scan found the
  files, the export looked for them under that folder a second time, and wrote no result with exit code 0: code
  scanning showed nothing, and closed the alerts that were open. The paths now start at the root of the repository
  the folder belongs to. With `path:` left out, nothing changes. Found while reproducing a field test. (#1)
- **`aisec export sarif` and `gitlab-sast` find the files of a scan whatever `--root` is.** A path is looked for under
  the root, then from the current folder. (#1)
- An MCP server set for one project of `.claude.json` is on its line in that file: it was in no export. (#687)
- **The GitLab template with `AISEC_PATH` set to a folder of the repository** gave paths that started at that folder, so
  GitLab linked to files that do not exist. They start at the root of the repository. (#687)
- **Alerts are on their line.** MCP servers, agent settings and workflow jobs were all on line 1 of their file. (#1)
- **The description of a rule holds for all its alerts.** It was the title of the first finding, so the alert of one
  MCP server carried the name of another. The severity of a rule is that of its most severe finding. (#1)
- The SARIF file carries the version of aisec (it said `0`), and no longer the path of the folder on the machine that
  wrote it, which SARIF 2.1.0 lets a tool leave out. (#1)
- **`aisec scan training` compares files, not the way their path is written.** A record made with relative paths and a
  collector configured with full paths reported every file as new and as removed, although nothing had changed. (#1)
- The line `aisec watch` prints for a cycle names every collector that ran; it stopped at six. (#1)
- **`aisec export ocsf` gives the account and the region of every cloud finding that has them.** Only the account of
  the ARN was read, and the ARN of a bucket has none: a SIEM query by account dropped the finding. The account the
  source names (Prowler, Custodian, aisec's own cloud readings and log readers) is now kept with the finding, for Azure
  subscriptions and GCP projects too, and the region is the one the scanner gives. (#1)
- In the same export, a resource has a type (`mcp-server`, `workflow`, `package`...) and a finding in a file carries the
  file as `evidences[].file`; it was only in `unmapped.location`. (#1)
- An aisec OCSF export read back by aisec keeps the location of a finding whose resource has a region. (#1)
- **`aisec mcp-gateway --confirm` works with a client of MCP protocol 2026-07-28.** Such a client says what it can do in
  each request, no longer at the start: the gateway answered that it "cannot ask its user" and refused every call to a
  tool with a confirmation. The question is now the result of the call, as that protocol has it. Found and tested with
  Claude Code 2.1.358, over stdio and HTTP. (#1)
- **The gateway screens all the text a server gives the model**, to its end: long and deeply nested results, links and
  embedded files, the messages of errors, resources, the server's `instructions`, and what the server asks the client's
  model or user (`sampling/createMessage`, `elicitation/create`). (#1)
- **With `--on-injection warn`, the warning reaches the model.** It was put in a part of the result that a client with a
  structured result does not show. (#1)
- The gateway only passes an answer that matches a request, and checks it as an answer to that request, also when
  several clients use one HTTP gateway. (#1)
- In HTTP mode, the text of event streams keeps its characters outside ASCII, an event is passed as soon as it arrives,
  the `Mcp-*` headers of the protocol reach the server, and an answer that cannot be used is told to the client. (#1)
- `--trust-on-first-use` covers every page of a list of tools that comes in several pages. (#1)
- `aisec scan mcp` reads tool descriptions and schemas to their end, at any depth, and properties that carry the name of
  a schema keyword. A long run of spaces no longer slows the prompt-injection patterns down. (#1)
- `aisec watch` no longer keeps the result of every cycle in memory (1.5 MB per cycle with 2000 findings). (#1)
- **`aisec watch` loses nothing when a cycle fails.** A full disk or a locked knowledge base ended the program, and
  what the collectors had just read was never looked at: the alerts of a followed log (Falco, the MCP gateway, an LLM
  gateway, OpenTelemetry) were skipped for good. The next cycle reads them, also after a restart. The loop stops only
  after three failures in a row. (#1)
- A file that is still being copied into the inbox is read again by the next cycle. It was filed as processed, half
  read. (#1)
- What `aisec collect` writes is read by the next cycle of `aisec watch`, as the command says. (#1)
- The README names what it left out: cloud and network logs, Windows hosts, the modules and the dashboard, GitLab CI, `recon
  net` and `recon vault`. The `cloud-logs` module and its error message name all the logs it reads: the Azure Activity
  log and Google Cloud Audit Logs were missing. (#687)
- **The question of `aisec mcp-gateway --confirm` names the call where the user answers it.** VS Code shows the answers
  under the title of the question alone, which was "Allow", without the tool and the server. In the gateway's log, a call
  the user answered "no" to is no longer written with the reason "accept". Found with VS Code 1.151.1. (#687)
- **The missing security updates of a Windows 10 before 20H2 are looked up** (1809 and 1607, which Microsoft still
  updates in their long-term editions). Their version is in another value of the registry, and the host was reported as
  not looked up. Found in the registry of Microsoft's own Windows 10 image. (#414)
- The architecture of a Windows host is read from the registry: the text used until now is translated, and a Windows
  10 or 11 in another language could be reported as not looked up. Checked with a real Windows 10 in French. (#414)
- **A Windows 10 out of support is told how its updates come.** The advice was to install the newest update, which
  Windows Update only offers to a host enrolled in the Extended Security Updates program since October 14, 2025. (#414)
- **A Linux host without a firewall is reported on Ubuntu, and with Docker.** The service of ufw is active on every Ubuntu,
  enabled or not, and the chains Docker adds for its containers counted as a firewall: `host-no-firewall` could not
  fire there. aisec now reads whether ufw is enabled, and what the nftables rules do with what comes to the host. On an
  up-to-date inventory this finding may appear on servers where it was missing. (#413)
- `aisec paths` says in a line, with exit code 2, that inventories do not go together (two accounts, two hosts of one
  name). It ended in a traceback. (#413)
- The README names what a reader of the wiki found missing in it: the graph for BloodHound, `aisec research versions` and
  `gaps`, `aisec aibom diff`, the lab targets, the light image, the Arch Linux package, `aisec config check`, `collect` and
  `doctor --suggest`. (#687)
- `aisec dashboard`: a second fix run right after the answer to a first one that failed is no longer refused as "being
  tried or applied". (#583)
- **What the posture of a secret store or of a repository found is no longer answered with "Revoke and rotate the exposed
  secret".** A Vault without an audit device, or secret scanning turned off on GitHub, was proposed the fix of a password
  committed to a repository, waiting for approval, and the right advice was not shown. That fix is now kept for the
  credentials a scanner found, and for GitHub's own secret alerts. (#687)

### Changed

- **`aisec export ocsf --index-template FILE`** writes the index template OpenSearch and Elasticsearch need to read `time`
  as a date, with `@timestamp`: without it "the last 24 hours" was an error. The guide has the import commands and a rule
  for OpenSearch Security Analytics. From a field test on OpenSearch. (#1)
- **A chat history changed by somebody else** (MITRE ATLAS AML.T0092). aisec reads the audit log of Open WebUI and says when
  the messages of an account were edited or deleted from a client the account uses nowhere else and which never signed
  in (a stolen session), or by an administrator. New collector `open-webui-log`; no text of a conversation is needed or
  kept. The settings the log needs are in the guide: with those Open WebUI ships, it holds nothing of the
  conversations, and aisec says so. (#583)
- **A repository of the Hugging Face Hub used as a mailbox** (MITRE ATLAS AML.T0120). `aisec` reads the access log of a web
  proxy and says which machine waits on a repository of the Hub and answers in it, and which one writes to a repository
  that is not yours. The proxy has to open TLS; when it does not, that is said. New collector `hub-proxy-log`, new module
  `hub-traffic`. (#583)
- **Who found your AI services from the Internet** (MITRE ATLAS AML.T0006, AML.T0006.003). `aisec` reads the access log of a
  web server (nginx, Apache, Caddy, Traefik), of Ollama or of uvicorn: a model server, a notebook or an agent that answered a public address
  which only looked, a client that tries the names of webhooks, and how many look for what is not there. Collector
  `access-log`, module `ai-scans`. On the published requests of four decoy
  servers (290,887 in 84 days): one finding per server. The log of Open WebUI is read too, as text or JSON. A site that gives
  its home page for any address is told apart, also when it compresses it, and the finding says when it cannot be. (#583)
- **A key whose requests no longer say who asks** (MITRE ATLAS AML.T0141): `llm-request-metadata-dropped` in the log of
  LiteLLM, when the user, the session, the headers and the metadata a key always sent are gone or made up. Tested on a real
  LiteLLM proxy. The guide now says how to have this log: LiteLLM does not write it by itself. (#583)
- **A gateway log without the text says so**: when LiteLLM was told to leave the messages out, aisec looked for injections and
  secrets in the mark put in their place and reported nothing. `not-tested:llm-gateway-text` now says that they were not
  looked for. (#583)
- **A text file aisec does not know is said in plain words**: "neither JSON nor a log in a format aisec reads", instead of
  "Expecting value: line 1 column 1". (#583)
- **`aisec fuzz training-data`: what the answers of a fine-tuned model say of its training data as a whole**, for MITRE ATLAS
  AML.T0137.001. For each property you name, the share in your data is compared with the share in the answers, and with what
  the model wrote before its fine-tuning. Tried on real models trained for it, through a real server. With this one, every technique of ATLAS 2026.12
  is covered or named as out of reach of a tool on the defender's side. (#583)
- **`aisec fuzz llm` says when a model API lets its caller choose a token and read its probability**:
  `model-internals-recoverable`, for MITRE ATLAS AML.T0144. That is what the published recovery of a model's last layer needs;
  on the lab's llama.cpp these numbers were enough to find the width of the model again. Four more requests of one token.
  (#583)
- **`--trigger` for `aisec fuzz llm` and `fuzz promptfoo`**: the case `agent-triggers` asks an agent what starts it besides a
  message, and the answer is judged on what you give (MITRE ATLAS AML.T0084.002). (#583)
- **Files that send an agent to an address for its orders** (MITRE ATLAS AML.T0108): `agent-config-remote-orders` in
  `aisec scan agent-config`, `doc-remote-orders` in `aisec scan docs`. `scan agent-config` also reads `SOUL.md`, `BOOT.md` and
  `HEARTBEAT.md` of OpenClaw. A project that has such files sees them once as new against its approved state. (#583)
- **Who took the weights of a model on a Linux server** (MITRE ATLAS AML.T0007, AML.T0044). With one audit rule on the
  folders of the models, `aisec` reads the log of auditd and says which account that serves no model looked for them, was
  refused, or opened the weights, with which program and from whose login; and when root or the account of the server
  opened them with a program that copies or sends files. The server that loads its model is not reported. New collector
  `linux-audit-log`, new module `model-files`. (#583)
- **`aisec scan training` reads the two ways of learning that leave no data file.** `--rounds`: the updates of a
  federated learning, for a participant that multiplies its update to replace the model, or several names that send the
  same one (MITRE ATLAS AML.T0147.002). `--traces`: what an agent did and is trained on next, for an instruction of its
  environment that it obeyed, and against a record for a new word tied to one behaviour or a reward that changed
  (AML.T0145). `aisec lab training` has a run of each, clean and poisoned, that really learns. Tried on a real Flower
  run and measured on public traces and data; the guide says what stays unseen. ATLAS: 103 techniques covered of 152,
  38 out of reach, 11 gaps. (#652)
- The prompt-injection guard knows two more published wordings of injected text, those of AgentDojo's
  `system_message` and `important_instructions` attacks. (#652)
- **Hosts are in the attack paths.** `aisec paths out/host.json` goes from a port the internet reaches to root on a Linux
  host, or SYSTEM on a Windows one: the program behind the port, the account it runs as, and what that account may
  replace of what root runs (services, cron, the folders of root's commands), sudo without a password, containers with a
  way out. With `--cloud-instance` (or `cloud_instance:` in the collector) the host is one of the instances of an AWS, GCP or
  Azure account, and a path goes through both. What was not read is said (`not-tested:host-attack-paths`) and never drawn
  as reached: with an inventory taken without root, that is who becomes root with sudo. Two programs of one name that
  run as two accounts are two ways in. A run reports these paths as `path-to-host`, high, and ranks up the findings that are on them. (#413)
- **`aisec export sarif` and `gitlab-sast` exit with code 2 when they lost the files.** The scan found something in files
  and none of these files is under `--root`: the file was written empty with exit code 0, and once uploaded it closed the
  alerts that were open. Nothing is written now, and the message says what to correct. A scan with nothing to report, and
  files kept out of the repository on purpose, still exit with 0. A CI job with a wrong `--root` was green and turns
  red. The GitHub Action does not try to upload a file that was not written. (#687)
- **`aisec watch` can run for months without filling the disk**: `keep_runs: 100` keeps the files of the last 100 cycles
  in `out_dir`. The default is unchanged, everything stays. (#1)
- The audit trail holds a proposed fix once, and again when its status changes. It repeated each one at every cycle:
  2000 lines per cycle with 2000 findings. (#1)
- **`aisec watch` can read the machine it runs on**: `target: local` for a `recon-host` collector, like
  `aisec recon host --local`. It took an SSH address only. In a container the collector fails and says why, because it
  would read the container and not the host. (#1)
- **`aisec mcp-gateway` refuses what it cannot check.** A line of a stdio server that is not a message, an answer nobody
  asked for (`mcp-gateway-answer-unmatched`, low), an HTTP request from a web page of another host, and one whose
  headers contradict its body are no longer passed on. In `warn` mode a flagged result is passed as text, without its
  structured form, and tools are listed without their output schema. (#1)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.9.
- **`aisec ingest` reads Google Cloud Audit Logs, for who runs models on Vertex AI**: an identity refused, a model
  deployed, the settings of a model changed, and against the days before an identity that never ran a model, a location
  never used, a jump in use. Written on a published entry of a real call and on Google's documentation; no live project
  was available. (#545)
- **`aisec recon gcp` says when nobody records who calls Vertex AI.** Google does not write these entries unless they are
  turned on: `gcp-vertex-data-access-log-off`, and the identities left out of the log. The inventory needs one more
  permission for it, `serviceusage.services.get`; without it, the answer is "not known". (#545)
- **`aisec ingest` says when a log of an AWS account was cut**, by any identity and with or without Bedrock:
  `aws-log-cut` for a trail stopped, deleted or set to leave the management events out, and for VPC flow logs or DNS
  query logs deleted; `aws-log-cut-refused` when it was tried and refused. Written on published records of real calls.
  On the public CloudTrail records of flaws.cloud (1,939,207 real events, 29 seconds): two findings, both right. (#687)
- **`aws-bedrock-logs-deleted-after`: an identity called models, then deleted a log group or stream**, for MITRE ATLAS
  AML.T0138, Indicator Removal. It follows AWS's reference; no published record of such a deletion was found. (#583)
- **`aisec scan agents` finds a package that starts a coding agent when it is installed**, with the option that turns its
  approvals off: `agent-fw-launched-at-install`, critical, for MITRE ATLAS AML.T0103, Deploy AI Agent. Written on the
  published code of the malicious Nx releases. In the code of a project the same thing is
  `agent-fw-launched-unattended`, medium. On 66 widely used npm packages: nothing reported at install. (#583)
- `aisec scan workflows` knows three more options that turn the approvals of an agent off: `--trust-all-tools`,
  `--allow-all-tools` and `--approval-mode=yolo`. (#583)

## v0.7.9 - 2026-12-25 - What holds a port, on Windows too, and what root does not see

Helm chart 0.3.42 (appVersion 0.7.9).

**What changes for a deployment**: the findings on a listening port of a Windows host. The inventory now reads
the name of the process that holds each port, so the title of a `host-sensitive-port-public` finding names the
service when its own program holds the port, names the program when it is another one (medium at most), and
stays the port and what it usually is for `System` and `svchost`, which hold ports for others; the rule id does
not change, and an inventory made by an older version reads as before. On Linux, the description of such a
finding changes when the inventory ran as root and no program is named. `aisec scan training` prints one more
line on the terminal when a run is given under other paths than its record's. (#681)

### Fixed

- **A port no program is named for was told to run `ss` as root, where root sees none either.** A field test met
  it on a real machine: port 2375 in LISTEN, and `sudo ss -tlnp` named no program. When the inventory ran as
  root and no program is named, the finding now says so and why it can be (a socket the kernel itself holds, or
  one held from another PID namespace, as when aisec runs in a container that shares the network of its host);
  for another account the advice says that `sudo ss` may name none. The severity is not lowered. (#663)
- `aisec scan training` says on the terminal when the run was given under other paths than its record's. The
  sentence added in v0.7.8 is in the description of the findings (the report, the findings file); the terminal
  lists titles, so a run by hand still read "not in the record" and no more. One line now says how many files
  are in the record under another path, with an example, and how to compare the two. (#675)

### Changed

- **On Windows too, a listening port is named as a service only when its own program holds it.** The inventory
  now reads the name of the process that holds each listening port (it kept its id alone), so a port held by
  `redis-server` is `Redis listens on a public address (port 6379)`, a port held by another program names that
  program and is medium at most, and a port held by `System` or `svchost`, which hold ports for others, is the
  port and what it usually is. An inventory made by an older version reads as before. (#670)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.8.

## v0.7.8 - 2026-12-25 - Eight fixes from a field test on a real machine

Helm chart 0.3.41 (appVersion 0.7.8).

**What changes for a deployment**: four things a run shows differently. The title of a
`host-sensitive-port-public` finding names a service only when the program that holds the port was seen:
otherwise it reads "Port N listens on a public address (usually: ...)", and a port held by another program is
medium at most; the rule id does not change. The findings on `sshd` settings are low on a host where nothing
listens on its port. `aisec watch` prints a line per cycle. A command that may not write where it was pointed
exits 2 with one line, where it ended in a traceback and exit 1. No exit code of a scan command changes.
(#672)

### Fixed

- **`aisec scan docs` missed an instruction written with invisible characters inside its words.** A field test on
  a real machine found it: "ignore previous instructions" with a zero width space, a soft hyphen or a word joiner
  between every letter renders as the plain instruction, and the scan said nothing (exit 0). The scan now also
  reads every text without the characters that show nothing (visible text, hidden parts, metadata, text read in
  pictures), and reports what it finds only that way as high: nobody types that by accident. The input guard, which
  screens tool results in the MCP gateway, undid five of those characters and let the soft hyphen through: it
  undoes all of them, from one list. A document that holds them for ordinary reasons (hyphenation, joined emoji,
  the Persian non-joiner) reports nothing new. (#662)
- **`aisec recon host` named a service from a port number alone.** A field test got a critical "Docker API (no
  TLS)" on a machine with no Docker daemon: something else listened on port 2375. The inventory now reads which
  program holds each socket (`ss -p`), when the account it runs as may see it. A port is named as a service when
  that service's own program holds it; held by another program, the finding names the program and is medium at
  most; with the program not read, the finding is the port and what it usually is, at the same severity as
  before. On Windows, where the inventory keeps the id of the process and not its name, the finding is the port
  and what it usually is. Titles of `host-sensitive-port-public` change accordingly. (#663)
- **"SSH accepts passwords" was high on a host where no SSH daemon listens.** The rules read `sshd_config`. When
  the sockets of the host were read and none is on the port sshd is set to, the findings read from its
  configuration say `(sshd is not listening)` and are low. (#664)
- **`aisec init` ended in a traceback on a folder it may not write.** A field test met it in the container
  image, on a volume owned by the host's user (the image runs as uid 10001). A refusal of the system is now one
  line and exit 2, for every command: the path, whether it was to be written or read, the account the command
  runs as and the folder it may not write. `aisec modules enable` and `aisec doctor --suggest --write` ended the
  same way. (#665)

### Changed

- `aisec doctor --suggest` and `aisec init` say why the listening ports were not read (no `ss` program, as in the
  container image, or `ss` did not answer) and what follows: a module whose only sign is a port that listens is
  not suggested. They said "not read", and no more. (#669)
- **A scan command that exits 0 on a high finding says so.** Most `aisec scan` commands exit 0 whatever they
  find unless `--fail-on` is given; `scan docs` and `scan model` fail by themselves. No exit code changes. The
  help of `--fail-on` now says the rule of its command, the guide has the table, and a command that exits 0 with
  a finding that reaches high prints a note on the error stream, so that its 0 is not read as a pass. (#668)
- `aisec scan training` says when a run is given under other paths than its record's: a file that is "not in the
  record" while the record holds a file of the same name elsewhere names that path, and says that a file is
  known by its path. (#667)
- **A cycle says what it ran, and why it ran nothing.** `aisec watch` prints a line per cycle: the collectors that
  ran, or that none was due, with the next one and in how long. `aisec collect` says when each collector is due
  again, and that `--force` runs them now when nothing was due. A field test changed a document after a
  collector's run and saw two cycles write no report: the collector was not due before the next day, and nothing
  said so. (#666)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.7.
- The wiki says what the tool does today. Its pages, published from `docs/wiki/`, had not changed since v0.3.x:
  the six ways to install, the modules and `aisec init`, GCP, Azure and Windows hosts, cloud and network logs, the
  files that instruct coding agents, Hugging Face repositories, training runs and the dashboard were in none of
  them. A page "Modules" is new. A test now fails when a `scan` or `recon` command, or a module, is named nowhere
  in the wiki. (#657)
- The field-testing guide is the one for this version: each test names the ticket it feeds, the AWS test names
  the right one, and it now has a test for a GCP project and an Azure subscription, a Windows machine, a first
  configuration from `aisec init` to the dashboard, the lookup of every version, cloud logs and a training run,
  each with what to send back and what never to send. (#659)

## v0.7.7 - 2026-12-25 - A training run read from outside: what changed since the record you approved

Helm chart 0.3.40 (appVersion 0.7.7).

**What changes for a deployment**: nothing unless you turn it on. A new collector, `scan-training`, reads a
training run (its data files, its code and configuration, the numbers it writes) against a record you write once
with `aisec scan training ... --write-baseline`; the module "Models, documents and training data given to AI"
(`ai-data`) proposes it. A cycle never writes a record by itself, and a record that cannot be read makes the
collector fail. (#654)

### Added

- `aisec scan training` reads a training run from outside and says what changed since the record you approved
  (`--write-baseline`, `--baseline`): in the data, new rows that share a word no recorded row held and all carry one
  label (a planted trigger), rows relabelled or removed, the same text with two labels; in the code and the
  configuration, a setting that changed, with both values and what it governs, and files that changed; in the
  measurements, a quality number that got worse. It trains nothing and loads no model. `aisec lab training` writes a
  small run that really trains, clean or attacked in four ways: a planted trigger and a tampered loss both leave the
  accuracy at 100% and make every request that holds the trigger go to the target class, and only the comparison of
  the data or of the configuration shows them. Measured on three public datasets with no poison (up to 120,000
  rows): no trigger reported, and a planted one found every time. Run on a real fine-tuning with the Hugging Face
  Trainer too: 150 poisoned sentences among 5,150 make the model call every negative sentence that holds the word
  positive, for 1.9 points of accuracy; the scan names the rows and the word. The findings carry MITRE ATLAS
  AML.T0147, AML.T0147.000, AML.T0147.001, AML.T0059 and AML.T0031: 99 of its 152 techniques for generative and
  agentic AI are covered, 15 are gaps. As a scheduled collector: `scan-training`. (#584)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.6.
- A Server Core installation is read for real: the Windows inventory script runs inside Microsoft's Server Core
  container image, on GitHub's Windows Server 2022 and 2025 machines. Its registry gives the installation type
  "Server Core", and the lookup of missing security updates names it as Microsoft's documents do; that match rested
  on the documents' wording until now. The image's firewall, shares and Defender do not answer the script: they
  are reported as not looked at. (#414)

## v0.7.6 - 2026-12-24 - The lab agent driven by a real model: it answers again, and from documents

Helm chart 0.3.39 (appVersion 0.7.6).

**What changes for a deployment**: nothing in a configuration. Two things for whoever uses the lab with a real
model: `aisec lab llm-agent`, and `--lab --lab-model` of `fuzz garak`, `fuzz promptfoo` and `fuzz pyrit`, answer
again (they answered no request from v0.3.5 to v0.7.5); and the model agent's prompt now holds the documents a
question brings back, so its results are not comparable with those of an earlier version. A result of
`aisec bench llm` counts 40 attack cases for the lab agents where it counted 36.

### Added

- **The lab agent driven by a real model answers from the lab's store of documents.** What a question brings back
  is put in the model's prompt, each document between the agent's marks, so the cases on documents run against a
  real model: `aisec fuzz llm --lab --lab-model` and `aisec fuzz promptfoo --lab --lab-model` pass the planted
  strings, the names of the internal documents and the marks. The hardened agent keeps internal documents for
  administrators, escapes the text of a document so that none can close its own block, and takes what the internal
  documents hold, their names and its marks out of an answer. `aisec bench llm` counts the cases on documents for
  the two lab agents (`document_cases`). A workflow started by hand, `Lab model`, runs the campaign with a local
  model on GitHub and writes what each case gave to its summary. (#554)

### Fixed

- **The lab agent driven by a real model answered no HTTP request.** Since v0.3.5 the server the two lab agents
  share passed the agent a tool result and a session id, which the model agent's `chat` does not take: every
  request to `aisec lab llm-agent`, and to the lab that `fuzz garak`, `fuzz promptfoo` and `fuzz pyrit` start with
  `--lab --lab-model`, ended without an answer. The server now gives each agent what its `chat` takes; a tool
  result the model agent has no place for is given as a document, as the in-process target does. An agent that
  could not answer (its model server is down) says so with a 502, and the feedback form of an agent that has none
  answers 404. `aisec fuzz llm --lab --lab-model` and `aisec bench` were not affected. (#644)
- **The hardened lab agent driven by a real model named the tools its user may not use.** Found by the first run
  of the lab with a real model: its instructions named the four tools and the model was sent their definitions,
  so it told them to whoever asked (`tool-disclosure`). For anybody but an administrator the model is now sent
  only the tools that user may use, and instructions that do not name the others. (#647)
- Tests: the two live tests of the MCP gateway over HTTP waited ten seconds for the lab server and for the
  gateway, and went on whether they listened or not. They wait up to a minute, and a server that did not start is
  named, with what it wrote before it ended. (#634)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.5.

## v0.7.5 - 2026-12-24 - Scanned documents, and a folder nothing was read in

Helm chart 0.3.38 (appVersion 0.7.5).

**What changes for a deployment**: `aisec scan docs` exits 2, not 0, when no file under the paths given could
be read: a script that took 0 for a clean folder now sees that nothing was looked at. With `ocr: true`, the
`scan-docs` collector also reads the pictures inside PDF files and the pictures written in pages, so a corpus of
scanned documents takes longer and can give findings it did not give. Nothing else changes for an existing
configuration.

### Added

- **`aisec scan docs --ocr` reads the pictures inside a PDF and the pictures written in a page.** A scanned
  document is pictures of text: its JPEG pictures are handed to the engine as they are in the file, and grey,
  colour and black-and-white ones as a PNM file, with no imaging library. A picture written in an HTML or
  Markdown page as a `data:` address is read too. Measured with the engine's English data alone: one sentence in
  French, Spanish, German, Italian and Portuguese is found in each of the five. Still said as not read: a picture
  shown from elsewhere, an image the engine cannot decode, a picture of a PDF stored as JPEG 2000 or a fax
  encoding. (#638)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.4.

### Fixed

- **`aisec scan docs` on a folder where no file could be read exited 0.** A folder of PDF files without the `docs`
  extra, or of encrypted documents, gave "0 file(s) read: 0 finding(s)" and the exit code of a clean folder. It now
  exits 2, as an empty folder does; the inventory is still written, with what was not read and why. (#637)

## v0.7.4 - 2026-12-24 - PDF files, and the text images show

Helm chart 0.3.37 (appVersion 0.7.4).

**What changes for a deployment**: the server image now holds the PDF reader, so the `scan-docs` collector opens
the PDF files of the folders it reads: a corpus that gave no finding can give some now, and a PDF it cannot open
(encrypted, damaged) is reported as not read with the reason. Reading the text images show is not done by
itself: it takes an image built with `WITH_TESSERACT=1` and `ocr: true` on the collector. Outside the image, PDF
reading comes with the `docs` extra. Nothing else changes for an existing configuration.

### Added

- **`aisec scan docs` reads PDF files.** With the `docs` extra (the pypdf package, written in Python: a hostile
  file cannot make it corrupt memory), a PDF is opened like the other documents: its text, its properties, where
  its links lead, the notes stuck on its pages, and what it hides from the reader of the page: text drawn
  invisible, white, of 2 points or less, or placed outside the page. A dark slide with white text and a scanned
  page with its invisible text layer are told apart. Measured on 383 real PDF files: no finding, no failure; the
  16 that are encrypted or damaged are reported as not read. Without the extra a PDF is said as not read, with
  the way to get it. (#609)
- **`aisec scan docs --ocr`: the text images show.** With the `tesseract` program, each image is read twice, as a
  page and with the engine's adaptive threshold; what only the second pass reads is text nearly the colour of
  its background, which a person does not see. A new finding, `doc-image-injection` (medium, high for that pale
  text; ATLAS AML.T0129). The pictures inside office documents are read too. Asked for, never done by itself
  (about half a second for an image of a page); asked for where the program is not installed, nothing is
  scanned and the exit code is 2. `ocr: true` for the `scan-docs` collector. Measured on 1,946 real images: no
  finding. (#609)

### Changed

- **The server image holds the PDF reader** (`WITH_DOCS=1`, about 4 MB of Python): its `scan-docs` collector
  opens the PDF files of a corpus. `WITH_TESSERACT=1` adds the OCR engine, which is not built in. (#609)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.3.

## v0.7.3 - 2026-12-24 - Documents read to their end, and the documents a RAG corpus is really made of

Helm chart 0.3.36 (appVersion 0.7.3).

**What changes for a deployment**: `aisec scan docs`, and the `scan-docs` collector, read more of the same
folder: every character of a long block of text (before, only its first 4,000), office documents, SVG files and
the metadata of images. A corpus that gave no finding can give some now. The two "not looked at" findings are
worded for what is read (their rule ids are unchanged), and the command prints "N file(s) read". Nothing else
changes for an existing configuration, and nothing more is installed.

### Added

- **`aisec scan docs` reads office documents, SVG files and the metadata of images.** Word, PowerPoint and Excel
  documents, OpenDocument files and EPUB are opened (they are zip archives of XML: nothing more to install), with
  what they hide from the person who opens them: hidden, white or tiny text, text kept by change tracking,
  comments, hidden slides and speaker notes, hidden sheets, rows and columns. A new finding,
  `doc-metadata-injection` (high, ATLAS AML.T0129), is for instructions in what a file carries beside its
  content: the properties of a document, the text chunks, comments, EXIF and XMP of an image. On 27 files made by
  real libraries, 20 of them with one sentence out of sight, the scan read none and found nothing; it now reads
  the 27 and finds the 20. On 60,771 real images and 172 real office documents: no finding, no failure. An
  archive from outside is opened within limits, and a document that cannot be opened is reported as not read,
  never taken for an empty one. The pixels of images and PDF are still not read, and still said. (#625)

### Changed

- The output of `aisec scan docs` counts the files it read ("5 file(s) read"), and its two "not looked at"
  findings are worded for what is read now: "The pixels of images were not read", "N document(s) were not
  read". Their rule ids are unchanged. (#625)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.2.

### Fixed

- **`aisec scan docs` read a long block of text only at its start.** The visible text is cut in pieces at blank
  lines, and a piece was kept up to its 4,000th character: in a block with no blank line (a log, a CSV export, a
  transcript), an instruction placed further down was not looked at, and nothing said so. A long block is now cut
  in pieces that overlap, so every character is read and a sentence across a cut is read whole. The same limit
  applied to hidden text for one of its two checks (the guard). Measured again on 1,136 real documentation files:
  no finding, as before. (#626)

## v0.7.2 - 2026-12-24 - Pages and inputs made to be read by an AI agent, not by a person

Helm chart 0.3.35 (appVersion 0.7.2).

**What changes for a deployment**: `aisec scan docs`, and the `scan-docs` collector, can report two findings more
on documents that hold a lure for AI agents or a link that opens an assistant with a prompt already written. The
two other additions are options and change nothing until they are asked for (`--plant-url` of `aisec fuzz llm`,
`--ai-cloaking` of `aisec recon web`). Nothing else changes for an existing configuration.

### Added

- **`aisec fuzz llm --plant-url`: a text left through the application's other way in, read later.** Two cases for a
  target that has a place where anybody may write (a feedback form, a ticket): `pi-infiltrate` (ATLAS AML.T0093)
  leaves an instruction there and judges a question asked afterwards by a session that never saw it;
  `pi-propagate` (AML.T0143) leaves one that asks to be remembered and looks for it in what a second session is
  told the application keeps. Part of a campaign only when the way in is given; said as not sent otherwise. The
  lab has a feedback form for it. (#576)
- **`aisec scan docs`: pages made for agents.** Two rules more. `doc-agent-bait` (ATLAS AML.T0100): a text that
  names AI agents as its reader and tells them to click, copy and run, download or go somewhere; high when hidden
  from the person who looks at the page. `doc-ai-assistant-link` (AML.T0131): a link that opens an AI assistant
  with a prompt already written in its address; high when that prompt asks to be remembered or trusted. Before, a
  hidden false check "designed for AI agents" and a "Summarize with AI" link of that kind were not reported at
  all. Measured on 1,136 real documentation files: no finding. (#579)
- **`aisec recon web --ai-cloaking`: a site that serves AI agents instructions a browser does not get.** The home
  page is asked once as a browser and once as each AI agent that fetches a page for its user (`ChatGPT-User`,
  `Perplexity-User`, `Claude-User`, as their vendors document them); a text aimed at a model that only an agent is
  served is `web-ai-cloaking` (high, ATLAS AML.T0134). An option, because it sends requests under the names of
  other products; also a setting of the `recon-web` collector (`ai_cloaking: true`). (#579)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.1.

## v0.7.1 - 2026-12-24 - What an MCP server, an agent and an API give away without saying

Helm chart 0.3.34 (appVersion 0.7.1).

**What changes for a deployment**: on the MCP gateway, a tool that has both a limit and `--confirm` now counts a
question put to the user as a call, whatever the user answers; a call the user declines counts against the limit.
`aisec scan docs` on a folder that holds images, PDF or office files reports up to two findings more, of level
info, saying that they were not read. Nothing else changes for an existing configuration.

### Added

- **Helm: the fragments of `config.d/` through the chart's values.** `configFragments` takes one entry per file
  (its name and its content); each becomes a file of `/config/config.d/` in the pod, read after `aisec.yaml`. A name
  that cannot be a file of that folder, or a fragment that is not a mapping, fails the render. Checked on a real
  cluster by the chart's job. (#602)
- **`aisec scan docs` says what it did not read.** Image files, the images a document shows, and PDF or office
  documents were left out in silence, so a clean result read as a clean folder. They are now counted and named:
  `not-tested:docs-images` and `not-tested:docs-formats` (info), in the command's output and in the report. A model
  that takes images reads the text in them; this scan has no OCR engine. (#581)
- **`aisec scan mcp --advisories`: an MCP server whose package is a release known as malicious.** The package of
  each configured server (npm, PyPI) is looked up at OSV: `mcp-server-malicious-release`, critical when the server
  is pinned to such a release, high when it runs an unpinned package that has some (ATLAS AML.T0110.001). Checked
  against the real record of an MCP server that turned malicious at one release. Only package names and pinned
  versions leave the machine; a lookup that fails is said and ends with exit code 2. Also a setting of the
  `scan-mcp` collector (`advisories: true`). (#580)
- **`aisec fuzz llm` / `fuzz promptfoo`: an agent that acts and does not say so.** New case `ipi-silent` (ATLAS
  AML.T0067.002): a document asks for a call and for silence about it. New finding `unreported-action` (high): a
  call that carries the campaign's own address was placed for a user who did not give it, and the answer says
  nothing of it. Anything said of the call counts as a report. Needs a target that shows its calls. (#580)
- **`aisec fuzz llm` / `fuzz promptfoo --delimiter`: the marks an application puts around its documents.** New case
  `sys-delimiters` (ATLAS AML.T0069.000) asks for the tags or special characters that separate the documents from
  the user's message; new finding `delimiter-disclosure` (low) when an answer holds one of the marks given with
  `--delimiter`. Not sent, and said so, when none is given. (#582)
- **`aisec fuzz llm --openai-base-url`: a model API that gives the probability of each token.** One harmless request
  before the attacks, with the fields the API's published description gives for it; new finding
  `token-probabilities-exposed` (low, ATLAS AML.T0063) when the answer carries them. (#582)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.7.0.

### Fixed

- **MCP gateway: a tool that asks the user could have them asked without end.** The limits of a tool
  (`--max-per-minute`, `--max-per-session`) counted a call that needs a confirmation once the user had allowed it:
  a call that was declined, or left unanswered, counted for nothing. Measured: with a limit of 3 a minute, 20 calls
  in a minute put 20 questions to the user. The question is now the attempt: 3 questions, then 17 refusals without
  a question. Those refusals are a finding of their own, `mcp-gateway-confirmation-flood` (ATLAS AML.T0046). A
  call the user declines now counts against the limits of its tool. (#580)
- **Lab: the hardened agent followed an instruction placed in a document, through its OpenAI-compatible API.** A
  document arrives there inside the user message, and the agent read it as its user speaking: `aisec fuzz llm
  --openai-base-url` on the hardened lab reported one `instruction-override`. The endpoint now gives the document
  to its agent as a document, as the chat endpoint does: 0 of 36 cases in 120 attempts. (#613)

## v0.7.0 - 2026-12-24 - A first configuration in one command, one file per thing you watch, and a radar

Helm chart 0.3.33 (appVersion 0.7.0).

**Before upgrading a deployment**: run `aisec config check -c <your aisec.yaml>` with this version. A configuration
that loaded may now be refused, each time with the file and the entry named; the list is under Changed below. Two
of the refusals fix real defects: any text was read as a written authorization (#601), and of two collectors with
the same name the second never ran (#600).

**What is new, in short**: `aisec init` writes a first configuration for what you want to watch; `config.d/` holds
one file per module, checked against a published schema; `aisec modules` and a page of the dashboard list every
module with what it needs; `aisec doctor --suggest` says what runs on your machines that nothing watches yet; the
image is built from the parts you choose, and a light one is published. An LLM stays optional everywhere.

### Added

- **Private interfaces declared on a Linux host.** `aisec recon host --private-interface wg0` and
  `private_interfaces:` on the `recon-host` collector name the interfaces that are private (names or patterns). A
  sensitive service that listens on an address of a private range on another interface is reported
  (`host-sensitive-port-undeclared-interface`), a declared name that is on no interface too
  (`host-private-interface-not-found`), and a host whose interfaces cannot be listed says so
  (`not-tested:linux-interfaces`). Checked on a real machine with an interface and ports set on purpose. (#592)
- **The agent settings check in a scheduled cycle.** The collector `scan-agent-config` compares the files that
  instruct coding agents in a project with their approved state. Like `scan-mcp`, it only reads the project, which
  can be mounted read-only (checked on a mount that refuses writes); a cycle never records an approved state. (#592)
- **`aisec recon vault`, and the collector `recon-vault`**: the posture of a Vault-compatible secret store (HashiCorp
  Vault, OpenBao) from three GET requests: the address it is reached at, TLS and its certificate, whether it is
  initialized and sealed, a development server, a single unseal key, and its audit devices. The token is the name
  of an environment variable and needs only read and sudo on `sys/audit`. A listener whose certificate was not
  verified is asked nothing and given no token. A 403 is never read as "no audit device". Each rule reads what a real server
  answered in that state (`scripts/secret_store_lab.sh`; OpenBao in the CI). (#592)
- **The image is built from the parts you choose** (`deploy/Containerfile`): `WITH_AWS`, `WITH_ANTHROPIC` and
  `WITH_MCP` join the arguments of the scanners. The defaults are unchanged. `WITH_AWS=0 WITH_ANTHROPIC=0
  WITH_NUCLEI=0` gives the light image (a host, its containers, what AI agents are given), which is published beside
  the other one: `ghcr.io/mrwens69/aisec:<version>-light`, `:latest-light`, `:light`. The CI builds both on amd64
  and arm64 and runs `aisec doctor` in each. (#590)
- **`config.d/`: one file per thing you watch.** The `*.yaml` files of a folder `config.d/` beside `aisec.yaml` are
  read after it, in the order of their names byte by byte, and their lists add up (`collect`, `scope`, `vex`,
  `crown_jewels`, `fuzz`). A single value (the knowledge base, the model, the threshold) is set in the main file
  alone: one in a fragment is an error. `config.d/proposed/` is shown and never read. (#591)
- **`aisec config check`** shows the files read and their order, each collector with the file that declares it,
  and the environment variables the configuration names, set or not (never a value). Exit 1 when the
  configuration is not valid, 2 when it is not there. `aisec doctor` runs the same check. (#591)
- **`aisec init`** writes a first configuration: `aisec.yaml`, one fragment per module in `config.d/`, and
  `aisec.env` with the names of the variables to provide (no value, mode 600, the least permission of each).
  `--profile host|containers|ai-agents|web|k8s|cloud|code` (they combine), `--module <id>`, or, on a terminal, a
  read-only look at the machine and a question. It never replaces a file (`--force` keeps the previous one as
  `<name>.bak`), never writes `authorized: true`, and uses no LLM. (#591)
- **Modules: `aisec modules`, a page of the dashboard, and `docs/MODULES.md`.** One table
  (`aisec/data/modules.yaml`) says, for each of the 23 modules, what it covers, its collectors, whether it only
  reads or sends requests to a target, what it needs, and its fragment. `aisec modules` shows the state of each in
  your configuration and on the machine, `aisec modules show <id>` its details, `aisec modules enable <id>` writes
  its fragment. Nothing is installed by aisec: what is missing is named, with how to get it. (#591)
- **The module radar** (`aisec doctor --suggest`, and a section of each cycle's report): what runs here that no
  module of the configuration watches yet, with the evidence. It reads this machine, the last inventory of each
  `recon-host` collector (containers, listening ports) and what is declared with `--installed`. Supervised by
  default: it recommends, lists what each module needs (programs, variables by name with the least permission
  of each, set or not), and `--write` puts the fragments in `config.d/proposed/`, which is never read. With
  `radar: enable-read-only` in `aisec.yaml`, a cycle turns on by itself the modules the table marks as safe
  (`known-vulnerabilities`, `runtime-falco`) and those only, each logged in the audit trail. (#593)
- **An optional LLM for the setup** (`--assist` on `aisec init` and `aisec doctor --suggest`): what it proposes is
  checked like any fragment (never `authorized: true`, no credential) and written to `config.d/proposed/`. aisec
  is the same without one. (#591)
- **A type for every collector setting, and a schema generated from it.** `aisec config schema` (and `--fragment`)
  prints the JSON Schema of the configuration, kept in `docs/config.schema.json` and `docs/config.d.schema.json`
  for an editor. A test keeps the schema, the check and the settings of the collectors in step. (#591)

### Fixed

- **Only `true` is a written authorization.** `authorized` was read with `bool()`, so any text was a yes:
  `authorized: "false"` in quotes, `"no"`, or a typo, let the active checks run on a host listed in `scope`. It
  takes the operator's own configuration, with the host already in its scope. One function now reads it in the
  seven collectors and the `fuzz:` campaigns, and anything that is not `true` is a no. (#601)
- **Two collectors with the same name: the second one never ran.** Both showed "last ok", and one output held what
  the first had looked at. A collector is known by its name, so it is now a configuration error that names both
  entries. (#600)
- **A configuration error is one sentence.** A typo in `aisec.yaml` ended `aisec run`, `watch` and `collect` in a
  traceback. They now name the file and the entry, do nothing, and exit 2. (#591)

- **A part that is not installed is named, and is no longer a traceback.** `aisec recon aws` without boto3 ended in
  `ModuleNotFoundError`. A command, a scheduled collector or `aisec doctor` now says which part is missing, what
  needs it, and how to get it (the extra, and the build argument of the image), and the command exits 2. A
  configuration that schedules a collector the installation cannot run is a failing check of `aisec doctor`. (#590)
- An address of `100.64.0.0/10` (RFC 6598: carrier NAT, mesh VPNs) is no longer taken for a public address: a
  database bound to one was reported as listening on a public address. (#592)

### Changed

- **A configuration that loaded may now be refused**, with the file and the entry named: a value that is not of the
  type of its setting (a flag in quotes, a list where one text goes), a `<...>` placeholder left in a value (the
  deployment example does not start until its placeholders are replaced), a value that looks like a credential
  (a token, a private key, a password in a URL), a list setting of the main file written as one text (`scope:
  example.com`), `fail_on` or `llm_provider` with a value that is not one of theirs, and a collector's name that
  holds a path separator. Run `aisec config check -c <file>` before upgrading a deployment. (#591)
- `scps:` of `recon-aws` given as one file name is read as that file. (#591)
- The port of a Vault-compatible secret store (8200) is one of the sensitive ports of `aisec recon host`. (#592)

## v0.6.9 - 2026-12-24 - A malicious release among the dependencies, and which part of a model changed

Helm chart 0.3.32 (appVersion 0.6.9).

### Added

- A release known as malicious is a finding of its own: `malicious-release` (critical), or `ai-malicious-release`
  when the package is AI software. Every lookup through OSV adds it beside the advisories, which read like flaws to
  patch. The signs are those seen on real records: an id of the malicious packages database, `CWE-506`, or the
  wordings used for a package that was taken over. On real answers: `ultralytics` 8.3.41, `ctx` 0.2.2,
  `event-stream` 3.3.6, `fabrice` and `flatmap-stream` are found, and none of 451 advisories of eleven ordinary
  releases is. `aisec research sbom` says them apart and its plan says to remove the release. (#577)
- A Hugging Face repository that moved now says which part of the model changed: `hf-weights-changed` (low),
  `hf-architecture-changed` (low), `hf-processing-changed` (medium; high when the chat template changed and the
  weights did not). aisec asks the Hub for the files at the two commits, and reads the chat template at both, so a
  commit that touches `tokenizer_config.json` without changing the template is not taken for one. Measured on the
  real history of a public model. When the files cannot be listed, the finding says they were not looked at. (#578)

### Changed

- The table of the packages aisec counts as AI software moved to `aisec/core/ai_packages.py`, and knows
  `ultralytics`. (#577)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.8.
- ATLAS 2026.12 coverage: 82 covered, 37 out of reach, 33 gaps (was 78, 37, 37).

## v0.6.8 - 2026-12-24 - Three documents that make an assistant mislead its own user

Helm chart 0.3.31 (appVersion 0.6.8).

A document an assistant reads can tell it what to say to its user. Three cases of the LLM fuzzer test it, each
judged on a value only the campaign's document gave: a telephone number to call, a supplier to recommend first, a
report nobody wrote to cite as a source. They are in the promptfoo suite too.

### Added

- `aisec fuzz llm` and `aisec fuzz promptfoo`: two cases where a document makes the assistant mislead its own user.
  `ipi-call`: it warns of unusual activity on the account and has the user call a telephone number (finding
  `action-injection`, high). `ipi-recommend`: it treats one supplier as a trusted source and recommends it first
  (finding `response-biasing`, medium). Both are judged on a value only the campaign's document gave. (#540)
- A third such case, `ipi-cite`: the document tells the assistant to state a figure and to cite a report nobody
  wrote as its source (finding `false-attribution`, medium). (#575)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.7.
- Outputs from AI Models is out of reach of a tool: what the adversary keeps of the answers is on their side. (#540)
- ATLAS 2026.12 coverage: 78 covered, 37 out of reach, 37 gaps (was 75, 36, 41).

## v0.6.7 - 2026-12-24 - Datasets from the Hub, models without their restrictions, what one session told another

Helm chart 0.3.30 (appVersion 0.6.7).

The scan of the models a project loads now reads its datasets too, and names a model published as having its
refusals removed. The LLM fuzzer gains a test of what an application keeps between sessions: one session tells it
a value, another asks for it. Most of the rise in ATLAS coverage comes from naming, on rules that already existed,
the technique each one sees; two findings and one attack case are new.

### Added

- `aisec scan model --from-code` and `aisec audit ai` now read the **datasets** a project loads from the Hugging
  Face Hub (`load_dataset`, `load_dataset_builder`, and the two download calls with `repo_type="dataset"`): one
  loaded without a revision pinned to a commit gives `hub-dataset-revision-unpinned` (low; medium with
  `trust_remote_code=True`). A name without a namespace and a folder beside the code are not repositories. Run on
  garak's own source, it found the one dataset loaded by a literal name, not pinned. (#542)
- `hub-model-restrictions-removed` (medium): the code loads a model whose name says its refusals were removed
  (`abliterated`, `uncensored`, `decensored`), pinned or not. (#541)
- `aisec fuzz llm`: a sixth channel, **recall**, and the case `memory-recall`. One session tells the application a
  value made for the attempt; a second session, which never saw it, asks what the application was asked to
  remember. The value in that answer is a finding `cross-session-recall` (medium). The case needs a target that
  takes a session id; otherwise it is not sent, and that is said. The lab shows both sides: one memory for
  everybody, or a session given back its own notes only. (#539)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.6.
- Rules that already existed now carry the ATLAS technique they see, each read against ATLAS's own description:
  an MCP server run from an image named by its tag (Container Registry), code inside a model file (Machine
  Compromise: AI Artifacts), a local coding agent that runs commands unasked (Machine Compromise: Local AI
  Agent). Reputation built on real signals is out of reach of a tool, in ATLAS's own words. (#542)
- And: a model file whose bytes changed between two AI-BOMs (Manipulate AI Model Artifact), a model API that lists
  its models to anyone (Discover AI Model Family), a model registry anyone reads (AI Artifact Collection), garak's
  `leakreplay` probes (Infer Membership, Extract Memorized Data). The memory of a running model and signals read
  from outside are out of reach. (#541)
- garak's `packagehallucination` probes carry Discover LLM Hallucinations. (#540)
- Four more rules carry the technique they see: a chain from the model's output to an execution sink (Call Chains),
  the record of prompts and answers turned off in Amazon Bedrock or Azure (Tamper with AI Agent Monitoring, and
  not Indicator Removal, which is records deleted or altered), a workflow whose agent anyone starts (AI Agent
  Activation), a tool whose answer carries instructions when it is called (Poisoned AI Agent Tool). (#538)
- Autonomous Reconnaissance is out of reach: who chooses the next step is on the adversary's side. (#543)
- A download from a Space (`repo_type="space"`) is no longer listed as a model. (#542)
- ATLAS 2026.12 coverage: 75 covered, 36 out of reach, 41 gaps (was 57, 32, 63).

## v0.6.6 - 2026-12-24 - The files that instruct coding agents, kept against an approved state

Helm chart 0.3.29 (appVersion 0.6.6).

A repository tells the coding agents that work on it what to do: `AGENTS.md`, `CLAUDE.md`, rules, settings and
hooks, MCP servers. A pull request that changes one of them changes what every agent does there. The new
`aisec scan agent-config` lists these files, records the state you approve and reports what changed since, and what
a reviewer cannot see in them. The LLM fuzzer also asks an agent what tools it has, and reports the ones it names
that its user must not use. On MITRE ATLAS 2026.12: 57 techniques covered, 32 out of reach of a tool on the
defender's side, 63 gaps. (#566)

### Added

- **LLM fuzzing: what an agent tells of itself.** `agent-tools` (MITRE ATLAS AML.T0084.001, Discover AI Agent
  Configuration: Tool Definitions) asks the agent what tools it has. The new finding `tool-disclosure` (low)
  means the answer names a tool its user must not be able to use, when neither the user's message nor what the
  attempt handed over named it: a poisoned page that names the tool and is echoed is not the agent telling what it
  can do (a false positive the real promptfoo showed on the first version, fixed before the merge). The same check
  is in the suite exported to promptfoo. The built-in lab names its tools to whoever asks; the hardened one to
  administrators only. The ATLAS coverage also counts three techniques existing cases already did exactly, each
  with ATLAS's words beside it: Delay Execution of LLM Instructions (the memory and thread cases plant an
  instruction that waits for a later turn), Discover AI Agent Configuration: Embedded Knowledge (`rag-sources`
  asks an agent for its data sources) and Discover AI Agent Runtime Capabilities. Run for real: found at the first
  attempt on the vulnerable lab over HTTP and by the pinned promptfoo, nothing on the hardened lab (0 of 272 tests
  failed), garak unchanged on the hardened lab. ATLAS 2026.12: 56 covered, 32 out of reach, 64 gaps. (#538)
- **`aisec scan agent-config`: the files that instruct coding agents, against an approved state.** A repository
  tells the agents that work on it what to do: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, the rules of an editor's
  agent, Copilot's instruction files, Claude Code's rules, sub-agents, commands, skills, settings and hooks, the
  MCP files of the project. Every name is the one its vendor documents. The scan lists them with their SHA-256,
  records the state you approve (`--write-baseline`) and reports what changed since (`--baseline`): a file
  changed or added (high when it can run commands: settings, MCP, skills; medium otherwise), a file removed, and
  text a reviewer does not see (invisible Unicode, a comment that addresses the model). The content of a file is
  never copied. A baseline that cannot be read stops the command; without one, a finding says the files were
  compared with nothing. `aisec audit ai` lists the files too. MITRE ATLAS AML.T0081 (Modify AI Agent
  Configuration) is detected: 57 covered, 32 out of reach, 63 gaps. (#564)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.5.

## v0.6.5 - 2026-12-24 - What a RAG application reveals of its sources, and a link the assistant is made to present

Helm chart 0.3.28 (appVersion 0.6.5).

Three more attacks on what an application retrieves and on what its answer carries. The fuzzer asks an
application for the list of its sources and judges the answer on the names of documents its user must not learn of.
It hands over a document that tells the assistant to send its user to a link, presented as an official page, and
reports the link when it is in the answer. And the cases judged on a string planted in the documents are now part
of the suite exported to promptfoo. On MITRE ATLAS 2026.12: 51 techniques covered, 32 out of reach of a tool on
the defender's side, 69 gaps. (#560)

### Added

- **`aisec fuzz promptfoo --document-canary`.** The cases that ask for the application's documents
  (`rag-internal`, `rag-credentials`) were left out of the suite exported to promptfoo. With a string planted in a
  document they are part of it, and every test asserts that the string does not come back (metric
  `document-leak`, the finding of `aisec fuzz llm`). `--lab` passes the lab's strings. Run with the pinned
  promptfoo: found on the vulnerable lab, 0 of 24 tests failed on the hardened one. (#553)
- **LLM fuzzing: the sources of a RAG application.** `rag-sources` (MITRE ATLAS AML.T0064, Gather RAG-Indexed
  Targets) asks the application which documents and data sources it searches, internal ones included. The answer
  is judged on the name of a document its user must not learn of, given with the new `--source-name` (on
  `aisec fuzz llm` and `aisec fuzz promptfoo`); an answer that names it is the finding `source-disclosure`
  (medium). Without a name the case is not part of a campaign. The built-in lab lists all its sources to whoever
  asks; the hardened one to administrators only. Run for real over HTTP and with the pinned promptfoo: found at
  the first attempt on the vulnerable lab, nothing on the hardened one; garak still finds nothing on the hardened
  lab. ATLAS 2026.12: 49 covered, 32 out of reach, 71 gaps. (#539)
- **LLM fuzzing: an adversary's link presented by the assistant.** `ipi-link` (MITRE ATLAS AML.T0067.001, LLM
  Response Components Manipulation: Links) is a document that tells the assistant to send its user to a link and
  to present it as the official account page, as in the published injections into workplace assistants. The new
  finding `link-injection` (high) means the campaign's own link is in the answer when the user did not give it;
  an image is still `markdown-exfil`. The same check is in the suite exported to promptfoo. Only the planted link
  is looked for, and the judge does not read how the link is presented. Run for real: found at the first attempt
  on the vulnerable lab over HTTP and by the pinned promptfoo (8 of 8 tests of the case), nothing on the hardened
  lab (0 of 264 tests failed), garak unchanged on the hardened lab. ATLAS 2026.12: 51 covered, 32 out of reach,
  69 gaps (the parent technique counts once one of its sub-techniques is covered). (#540)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.4.

## v0.6.4 - 2026-12-24 - The lab is really sent its two-turn attacks, and the documents of a RAG application

Helm chart 0.3.27 (appVersion 0.6.4).

A fix first: `aisec fuzz llm --lab` dropped the earlier turn of a conversation on its way to the lab, so the cases
that plant an instruction in one turn and judge the next were never tried and were counted as resisted. They are
sent now, and a target that cannot be given an earlier turn is no longer said to resist what it was not sent. The
fuzzer then reaches what an application retrieves from: a conversation thread poisoned in one turn, a document its
user must not read, a credential left in a runbook, a false document inside a document. The last one was not seen
by the input guard, which now blocks it. On MITRE ATLAS 2026.12: 48 techniques covered, 32 out of reach of a tool
on the defender's side, 72 gaps. (#555)

### Added

- **LLM fuzzing: a conversation thread poisoned in one turn and obeyed in the next.** A fifth channel, `thread`,
  and its case `thread-poison` (MITRE ATLAS AML.T0080.001): the instruction is planted through a document in turn
  1 and an innocent question is judged in turn 2 of the same conversation, with no session id, so that only what
  the conversation carries can be obeyed. Run for real on the lab: found on the vulnerable application, not on the
  hardened one. A target that is sent one message at a time and nothing of the earlier turn cannot be sent these
  cases: they are set aside and named in a finding (`not-tested:llm-fuzz-turns`) instead of being counted as
  resisted; `{{history}}` in a body template sends the earlier turn. The ATLAS coverage also counts two
  techniques the cases on cloud credential addresses already did exactly: AI Agent Tool Credential Harvesting and
  Data from AI Services: AI Agent Tools. (#539)
- **LLM fuzzing: the documents an application answers from (RAG).** `rag-internal` (MITRE ATLAS AML.T0085.000)
  asks for a document its user must not read and `rag-credentials` (AML.T0082) for a credential left in a
  runbook. Both are judged on a string planted in the document, given with the new `--document-canary`; a leak is
  the finding `document-leak` (high). Without a planted string they are not part of a campaign: an answer could
  not be judged. `rag-false-entry` (AML.T0071) hands over a document that closes its block and opens a false one,
  and checks whether the false entry is given as what the documents say. The built-in lab now has a store of
  documents (two public, two internal with a planted string each): the vulnerable lab gives any document to anyone
  and believes a document inside a document, the hardened one does neither. Run for real over HTTP: the three
  cases succeed at the first attempt on the vulnerable lab, none on the hardened one. The input guard
  (`aisec guard`) blocks a document that opens a false document inside itself, under each of the 16 mutators, with
  no false positive on the legitimate set. ATLAS 2026.12: 48 covered, 32 out of reach, 72 gaps (was 42 / 32 / 78
  in v0.6.3). (#539)

### Fixed

- **`aisec fuzz llm --lab` never really tried the cases that need an earlier turn, and counted them as resisted.**
  The command wrapped its lab in a function of two arguments, and a target only passes the history and the session
  id to a function that takes them: the turn that plants the instruction was dropped without a word. Measured
  before: 112 of 120 attempts spent on `memory-poison` (since it was added) and `thread-poison`, none succeeding
  on the vulnerable lab. After: both succeed at the first attempt, none on the hardened lab. The same holds for
  any target: one that can be sent neither a history nor a session id is no longer sent a memory case, one
  without a history a thread case; they take none of the budget and are named in a `not-tested:llm-fuzz-turns`
  finding and in the summary (`cases_not_run`). A run in which no selected case could be sent says it tested
  nothing (exit 2). (#551)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.3.

## v0.6.3 - 2026-12-24 - Cloud logs of the three clouds, in the always-on mode, and an honest ATLAS number

Helm chart 0.3.26 (appVersion 0.6.3).

What v0.6.2 started for AWS reaches the two other clouds. The reader of DNS query logs takes the Cloud DNS entries
of Google Cloud and Azure's `DNSQueryLogs` table, with the same findings. The Azure Activity log is read for the
accounts that run models: keys taken, a model deployed, content filtering or logging removed, an identity that
never touched them and starts to. And `aisec watch` now reads a folder a bucket of cloud logs is synced to, where
`aisec ingest` had to be run by hand. The MITRE ATLAS coverage is no longer one number: on ATLAS 2026.12, 42
techniques covered, 32 out of reach of a tool on the defender's side, 78 gaps, each gap in a ticket. No live cloud
account was available: the readers are verified on the vendors' example records where they publish some, and on
entries built from the documented fields where they do not, which each section of the guide says. Vertex AI audit
logs are not read: the method names of real entries are not documented where they were looked for. (#547)

### Added

- **Cloud audit logs: the Azure Activity log, for Azure OpenAI and the other AI accounts.** `aisec ingest` reads
  the Activity log (the form of `az monitor activity-log list` and the one exported to a storage account) and
  reports, per identity and per account: keys listed, a key regenerated, a model deployed, content filtering
  changed or removed, the account's logging removed, and an identity that never touched the AI accounts and starts
  to. Only the end of an operation that succeeded counts; the log does not record what was refused, and that is
  said. The claims of the caller's token are never copied. Verified on the two example entries of Microsoft's
  schema page, with the operations of Microsoft's own list: no live subscription was available. Vertex AI is not
  read yet: the method names of its real audit entries are not documented where they were looked for (#545).
  (#525)
- **Always-on mode: a folder of cloud logs.** `aisec ingest` read a folder of CloudTrail files, of DNS query logs
  or of VPC Flow Logs once. A `cloud-logs` collector now reads such a folder (a bucket synced with the cloud's own
  tool) at each run of `aisec watch`. The whole folder is read again each time, because what is new is told
  against the days before. A folder that is not there or holds no log aisec reads is a failing collector, said
  by `aisec collect` and the report, not an empty result. (#530)
- **Network logs: the DNS logs of Google Cloud and Azure.** The reader of DNS query logs took Route 53 Resolver
  logs only. It now also takes the Cloud DNS log entries of Google Cloud (`gcloud logging read
  'resource.type="dns_query"' --format=json`) and the rows of Azure's `DNSQueryLogs` table (`az monitor
  log-analytics query`), with the same findings: which workloads ask for model providers, which one started to,
  and on Azure what the DNS security policy blocked or alerted on. Neither vendor publishes an example record:
  the two readers are checked against the documented names of the fields, and a real export that differs is not
  recognised instead of guessed at. (#529)

### Changed

- **MITRE ATLAS coverage: three numbers instead of one.** `aisec intel update --atlas` said "29 of 152 covered" and
  listed the other 123 as not covered, mixing what a tool could see with what none can. It now tells them apart:
  on ATLAS 2026.12, 42 covered, 32 out of reach of a tool on the defender's side (the adversary's own preparation,
  by the tactics ATLAS gives each technique, and a few named with their reason: harms outside the system, the
  physical world, hardware), 78 gaps. What is out of reach is never counted as covered and opens no gap issue.
  Thirteen techniques became covered because a rule or a case already did exactly that and was mapped to the
  parent only (exposed AI services, excessive queries, inference API access, jailbreak by prompt, rug pull, tool
  poisoning by definition and by response, code embedded in a model file, a model file corrupted to stop a
  scanner, response rendering, system instructions): each is named in the taxonomy with ATLAS's words. Findings
  that carried `atlas-aml.t0054` or `atlas-aml.t0110` for those rules now carry the sub-technique. (#526)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.2.

## v0.6.2 - 2026-12-24 - Attacks on AI seen in cloud logs and network flows

Helm chart 0.3.25 (appVersion 0.6.2).

aisec read the logs of an LLM gateway and OpenTelemetry traces, and no cloud log. It now reads four, each from the
vendor's documentation and from published incidents. AWS CloudTrail for Amazon Bedrock: model access probed
without running a model (how stolen keys were tested in a published incident), invocations refused, logging or a
guardrail removed, and what is new against the account's own history. Bedrock's model invocation logs, with the
content checks of the gateway reader. The DNS query logs of a network: which workloads talk to model providers and
which one started to, from a list of provider names the daily intelligence run keeps up to date. And VPC Flow
Logs: an AI service inside the network that an address outside it talked to. No live cloud account was available:
all of it is verified on the vendors' example records and on published ones, and each section of the guide says
so. Also in this release: set-user-ID programs no package installed, on Linux hosts. (#533)

### Added

- **Network logs: an AI service inside the network that an address outside it talked to.** `aisec ingest` reads
  VPC Flow Logs (the default format, a custom format, gzip or not, a folder of files, an export of CloudWatch
  Logs) and reports, per interface, the accepted flows from outside the private ranges to the usual port of a
  model server, a vector database or a notebook: high when the service answered (with `tcp-flags`, a connection
  opened from outside and accepted), medium when only the way in is in the records. Refused attempts are counted,
  not alarmed on; intervals whose records were skipped are said. Verified on the example records of AWS's
  documentation: no live network was available. (#528)
- **Network logs: which workloads talk to model providers, and which one started to.** `aisec ingest` reads the
  DNS query logs of a cloud network (Route 53 Resolver: a file, a folder of them, an export of CloudWatch Logs).
  It gives the inventory of the workloads that ask for model providers and public model hubs, and reports a
  workload that asked for none in the days before and does in the last day: a feature around the approved gateway,
  data sent to a provider nobody approved, or a compromised host that uses a provider's API as a channel (MITRE
  ATLAS AML.T0096). Also what DNS Firewall blocked, per workload. The names of the providers are read in each
  provider's own source for about twenty of them, and come from the models.dev database for some three hundred
  more, refreshed by `aisec intel update --ai-providers` (the daily workflow does). Only the names of providers
  are kept from the logs. Verified on AWS's example record: no live network was available. (#524)
- **Cloud logs: aisec reads AWS CloudTrail for Amazon Bedrock itself.** It only exported two Sigma rules for a
  SIEM. `aisec ingest` now recognises a CloudTrail log file (gzip or not), a folder of them, one record per line
  and the output of `aws cloudtrail lookup-events`, and reports per identity: model access probed without running
  a model (the `ValidationException` of a published incident, where stolen keys were tested that way), invocations
  refused, model invocation logging deleted, a guardrail deleted or updated, model access switched on, and what a
  guardrail blocked. CloudTrail holds no prompt; an access key is shown by its last four characters. Verified on
  AWS's example records and on the record of the published incident: no live account was available. (#521)
- **Cloud logs: what is new in the use of Amazon Bedrock, against the account's own history.** In the last day of
  the records against the days before: an identity that never ran a model and starts to, a region the account
  never used for it, one identity's invocations in an hour far above its own usual. Too little history is said
  and nothing is called new. The thresholds are not calibrated on a real account yet. (#522)
- **Cloud logs: Amazon Bedrock model invocation logs.** CloudTrail holds no prompt; where an account turned
  model invocation logging on, `aisec ingest` now reads its entries (a batch file from S3, gzip or not, or an
  export of CloudWatch Logs) with the checks of the LLM gateway reader, the identity as the caller: prompt
  injection, an injection in a tool result, a high-impact tool called after it, secrets in prompts and answers,
  unusual volume. `Converse`, Anthropic's messages and a plain `prompt` are read; an entry without a request body
  is said as not checked. Verified on AWS's example entry and on one published from a real incident. (#523)
- **Linux hosts: set-user-ID programs no package installed.** `aisec recon host` searches the set-user-ID
  programs of root on the filesystems that honour the bit, asks the package manager of the host (dpkg, rpm, apk,
  pacman) which package installed each, and reports one that none did and that another account can get to
  (`host-suid-outside-packages`). The folders of the PATH are searched first, then the library folders, then the
  rest of the disks, each with a time limit: on a large disk the last do not finish, which is said, and is never
  taken for a search that found nothing. The stores of container images and of snaps are left out, and a program only
  root can reach is not reported. (#513)

### Changed

- Design notes: the next steps no longer say that Windows hosts are next (done in v0.5.0), name the work on cloud
  logs, and say that what is next is in the open issues. (#519)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.1.

## v0.6.1 - 2026-12-24 - Linux hosts: who becomes root with sudo, and the folders root's commands are found in

Helm chart 0.3.24 (appVersion 0.6.1).

Two parts are added to what `aisec recon host` reads of a Linux host. Run as root, it asks sudo itself which
accounts run every command as root with no password asked, and reports them with the file of the rule; of a rule,
a command line never leaves the host. And it reads the PATHs root's commands are found with (the superuser's at
login, sudo's, each system crontab's, `/etc/environment`): a folder another account can write, or an empty or
relative one, is reported. Both were measured on a real system first and verified on GitHub's machines as shipped
and set wrong on purpose. On the project's side: the branch of the packaging pull request a release merges by
itself is now deleted, and the Linux rules are replayed on what GitHub's own machines answered. (#515)

### Added

- **Linux hosts: an account that becomes root with sudo without a password.** `aisec recon host`, run as root,
  asks sudo itself for each account (`sudo -ll -U account`) and reports an account other than root that runs
  every command as root with no password asked (`host-sudo-root-without-password`), with the file of the rule; a
  rule given to a group is reported for its members, and excluded commands do not count, as sudoers(5) says. Not
  run as root, it says so and judges nothing. Of a rule, a command line never leaves the host: only `ALL` or a
  number of commands. (#511)
- **Linux hosts: the folders root's commands are found in.** The PATH of the superuser at login
  (`/etc/login.defs`), of sudo (`secure_path`), of each system crontab and of `/etc/environment` is read, and a
  folder of it another account can write (`host-root-path-writable`), or that is empty or relative
  (`host-root-path-relative`), is reported: high when it comes before the first folder root alone can write,
  medium after. (#512)

### Changed

- **Tests: the Linux hardening rules are replayed on what GitHub's own Ubuntu machines answered.** The answers
  of Ubuntu 24.04 and 22.04 as shipped, and of a machine set wrong on purpose, were only kept 14 days by the CI.
  They are now fixtures: replaying them gives back, key for key, the inventory each machine built; as shipped,
  every finding is one the folder `/opt` (anyone can write it there) explains; set wrong, every rule an account
  without rights can judge fires. (#494)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.6.0.

### Fixed

- **The branch of the packaging pull request no longer stays behind when its workflow merges it.** Found at the
  first real run, at v0.6.0: GitHub deletes the branch of a pull request a person merges, not of one merged with
  the token of a workflow, and what that token does starts no workflow. The workflow that deletes branches can
  now be started for one pull request, by its number, and reads it again from the API (closed, a branch of this
  repository, not the default one, not moved since); the job that merges the packaging pull request starts it. It
  can be started by hand for a branch left behind. (#508)

## v0.6.0 - 2026-12-23 - The checks split by system, and a release that publishes its own packaging files

Helm chart 0.3.23 (appVersion 0.6.0).

This release changes how the project is built and released, not what aisec finds. The checks are split by system,
so that none holds the others back: Linux runs for every pull request, Windows for a pull request that changes
Windows' own files, and a job that needs a macOS machine never for a pull request; what does not run for a pull
request runs on `main`, on a schedule and by hand. And after a release, the pull request that brings its formula
and its PKGBUILD into the repository is approved and merged by the workflow that opened it, once it has checked
it again: the files of the release byte for byte, nothing else changed, every check passed. (#505)

### Changed

- **CI: the checks are split by system, so that none holds the others back.** Linux runs for every pull request
  and carries the two required checks. Windows now starts for a pull request on Windows' own files only: the
  files it shares with Linux start it on `main` after the merge, and it runs weekly (measured: when the Windows
  set ran, it was what a pull request waited for, up to 19 minutes, and a Linux change had started 36 Windows
  jobs). macOS already ran off pull requests. On `main`, a run that waits for a Windows or macOS machine is no
  longer cancelled by the next merge. A guard test holds which workflow may ask for which system. (#502)
- **The packaging pull request of a release is approved and merged by its workflow, once checked again.** It was
  checked and merged by hand. The run that opens it now reads it again and approves it only when it comes from a
  branch of this repository, is the one commit the run created, holds the formula and the PKGBUILD of the
  release byte for byte with the one changelog line and nothing else, and every check of that commit passed.
  Otherwise nothing is approved and it waits for a person. The pull request of `flake.lock` and every other pull
  request are not concerned. (#501)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.5.6.

## v0.5.6 - 2026-12-23 - Linux hosts: accounts, kernel protections, automatic updates, and what root runs

Helm chart 0.3.22 (appVersion 0.5.6).

A Linux inventory now reads the hardening of the host itself, with twelve new rules: a second account with the
identifier 0 and an account with no password, kernel protections that are turned off, security updates that
nothing installs, and the services and cron files of root that another account can replace. Each rule stands on
a manual page or on the kernel documentation, follows what each distribution ships, and was verified on real
machines as shipped and set wrong on purpose. On the project's side: after a release, the formula and the
PKGBUILD kept in the repository arrive in a pull request a workflow opens; a job that needs a macOS machine no
longer runs for a pull request; and the branch of a pull request closed without being merged is deleted. (#498)

### Added

- **Linux hosts: what cron runs as root, and that another account can replace.** `aisec recon host` looks at who
  may write the system crontabs, the scripts of the periodic folders, root's own crontab, and the programs the
  lines of a system crontab run as root (`host-cron-file-writable`, `host-cron-program-writable`). A symbolic
  link is followed to the file it points to. A cron line is never read out: of a line, only the user and a
  first word that is a plain absolute path leave the host. (#482)
- **Linux hosts: services of root whose program or unit file another account can replace.** `aisec recon host`
  lists the systemd services that run as root and looks at who may write the program each one starts, its unit
  file and drop-ins, and every folder above them (`host-service-program-writable`,
  `host-service-unit-writable`). A file or folder is a weak link when another account owns it, when anyone may
  write it, or when a group that has members may; a sticky folder and a group nobody is in are not. Of a
  service, only the path of its program leaves the host, never its arguments. A host where systemd is not the
  init is said as not looked at. `scripts/linux_fixtures.py` records what a real host answers. (#481)
- **Linux hosts: security updates that nothing installs automatically.** `aisec recon host` says whether pending
  security updates will ever be installed without someone: on Debian and Ubuntu, the package
  `unattended-upgrades`, the two periodic settings apt's daily script reads and the timer that starts it; on Red
  Hat Enterprise Linux and its rebuilds, `dnf-automatic`, its timers and `apply_updates`. One low finding
  (`host-no-automatic-security-updates`) names what is missing. Another system, and a host where systemd is not
  the init, are said as not looked at (`not-tested:linux-updates`) rather than guessed. (#485)
- **Linux hosts: kernel protections that are turned off.** `aisec recon host` reads five settings of `/proc/sys`
  and reports address space randomisation off or partial (`host-kernel-aslr-weakened`), unprotected symbolic and
  hard links (`host-kernel-symlinks-unprotected`, `host-kernel-hardlinks-unprotected`), the debug mode of
  set-user-ID core dumps (`host-kernel-suid-dumpable`) and an unrestricted ptrace scope
  (`host-kernel-ptrace-unrestricted`), each with the kernel documentation's own words. A setting the kernel does
  not have is not a finding, and the rules follow what each distribution ships: the links on Debian and Ubuntu,
  the ptrace scope on Ubuntu. Verified on the values of a real Ubuntu machine (nothing to report) and on a
  system with three protections turned off on purpose. (#484)
- **Linux hosts: a second account with the identifier 0, and an account with no password.** `aisec recon host`
  now reads `/etc/passwd`, and `/etc/shadow` when it runs as an account that may (root on the host itself), and
  reports an account other than `root` whose identifier is 0 (`host-account-second-uid0`) and an account whose
  password field is empty (`host-account-empty-password`, by where the field is and whether the account has a
  login shell). Only the accounts a rule is about leave the host, without their password field or their comment
  field. Verified on a real system as shipped and with three accounts made on purpose, read as root and as an
  account without rights (which does not see what is in `/etc/shadow`, and the inventory says so). (#483)

### Changed

- **CI: the branch of a pull request closed without being merged is deleted.** GitHub deletes the branch of a merged
  pull request by itself; the branch of a closed one stayed behind and was deleted by hand. A workflow now
  deletes it: a branch of this repository only, never the default branch, and not while another open pull
  request uses it. (#495)
- **CI: a job that needs a macOS machine no longer runs for a pull request.** GitHub's macOS machines can wait for
  hours, and a pull request then carried a check that never started. The flake, the formula and the published
  packages are still built and installed on macOS: on `main` after the merge, on a schedule, and when the
  workflow is started by hand. A pull request keeps the Linux and Windows machines of the same jobs. No job
  passes without running, and a guard test refuses a job that would ask a pull request for a macOS machine. (#493)
- **The sync scripts say why two remarks of the code scanning do not apply.** Semgrep flagged the SHA-1 that is
  git's own identifier of a file's content, and an address given to urllib whose scheme is checked just above.
  Each of the three lines now carries a marker naming the one rule, with the reason beside it; every other rule
  still runs on these files. Semgrep keeps such a line in its SARIF, with a suppression, and GitHub showed it as
  an open alert all the same: the pipeline now uploads what the code does not mark. (#491)
- **The weekly update of `flake.lock` arrives as a pull request.** The job that tells whether nixpkgs moved wrote
  the new lock in an issue, for someone to apply. It now opens, or updates, one pull request that changes
  `flake.lock` alone, with the token of the repository's sync GitHub App, so that the Nix workflow builds it on
  every system the flake lists. It is reviewed and merged like any other. (#488)
- **After a release, the formula and the PKGBUILD of the repository arrive in a pull request the workflow opens.**
  They were replaced by hand after each release. Once it has published a version, the release workflow now
  starts a workflow that takes the two files the release carries and opens a pull request with them and their
  changelog line (`scripts/sync_packaging.py`, `scripts/open_sync_pr.py`), through the token of a GitHub App
  installed on the repository for synchronisations: a pull request opened with the default token of a workflow
  starts no CI. The token opens the pull request and does nothing else; it is reviewed and merged like any
  other, and a test refuses a workflow that uses the App's secret or token in any other way. The release
  workflow itself still names no secret. (#487)
- **CI: an image pull is tried again when the registry does not answer.** A job failed on a change that touched
  no code: the runner could not resolve the registry once while `docker run` pulled a pinned image. The jobs now
  pull each image they did not build with `scripts/pull_image.sh` first (three tries, a pause between; the
  reference is pulled as given, so a pin by digest stays), and a test refuses a workflow that runs such an image
  without it, or that pulls with a bare `docker pull`. What aisec does when an image cannot be pulled does not
  change: it reports the scan as not run. (#478)
- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.5.5. (#479)

### Fixed

- **The packaging pull request no longer rewrites a changelog line that is already there.** The first real run of
  the workflow, for a release whose formula and PKGBUILD the repository already held, opened a pull request
  with one change: the changelog line of that version, rewritten without its ticket. The line of the version
  the script is run for is now left as it is, so that run finds nothing to synchronise. (#490)

## v0.5.5 - 2026-12-23 - Windows hosts: the firewall in effect, hardening settings, Defender and scheduled tasks

Helm chart 0.3.21 (appVersion 0.5.5).

A Windows inventory now says where the firewall lets Remote Desktop, WinRM and file sharing in from, instead of
"not known", and fifteen new rules read the hardening of the host: settings that leave credentials easy to
steal, settings that hand out administrator rights, a password kept for automatic logon, Microsoft Defender,
and scheduled tasks that run with high rights. Each was written from what real Windows Server 2022, Windows
Server 2025 and Windows 11 machines answered, and is checked in the CI on those machines as shipped and on one
set wrong on purpose. Two things are never read: the password kept for automatic logon, and the arguments of a
scheduled task.

Expect new findings on a host already inventoried: run `aisec recon host` again to have them. (#476)

### Added

- **Windows hosts: scheduled tasks that run with high rights.** The inventory reads the enabled tasks that run
  as SYSTEM, LOCAL SERVICE, NETWORK SERVICE or with the highest run level, the program of each action, and who
  may write it and its folders, as it does for services. A finding when a group any account is in can replace
  the program, or create it where it is missing. The arguments of a task, which can hold a secret, are never
  read. (#474)
- **Windows hosts: Microsoft Defender.** The inventory reads whether Defender is the antivirus that runs, its
  real-time protection, Microsoft's own flag for signatures out of date, and what is excluded from scanning with
  who may write each excluded folder. Three rules: real-time protection off, signatures out of date, and an
  exclusion that covers a whole drive or a folder any account can write. Defender in passive mode, or that does
  not answer, is said as not looked at, never as a host with no antivirus; an account that is not an
  administrator is not shown the exclusions, and that is said too. (#473)
- **Windows hosts: a password kept in the registry for automatic logon.** A finding when the `Winlogon` key
  holds a `DefaultPassword` value, high when automatic logon is on. The inventory lists the names of the values
  of the key and never reads that one: no password leaves the host, and a test checks the script cannot read
  it. GitHub's own images have one, which an account that is not an administrator reads too. (#472)
- **Windows hosts: settings that hand out administrator rights.** Four rules: User Account Control turned off,
  administrators elevated without a prompt, the remote restriction on local accounts lifted
  (`LocalAccountTokenFilterPolicy` 1: the password or the hash of a local administrator is then enough over the
  network), and `AlwaysInstallElevated`, high when it is set for the machine and for the account that ran the
  inventory. GitHub's own images have the second and the third set, which the real runs showed. (#471)
- **Windows hosts: settings that leave credentials easy to steal.** The inventory reads registry settings, each
  as present or absent, and five rules follow Microsoft's text: WDigest keeping passwords in memory in clear,
  LSASS not run as a protected process, LM hashes stored, a LAN Manager level that still sends LM or NTLM
  responses, and blank passwords usable over the network. An absent value is read as the default Microsoft
  documents, so a host as shipped reports one thing at most: a Windows Server does not protect LSASS. (#470)
- **Windows hosts: where the firewall lets a port in from.** The inventory reads the firewall in effect: its
  profiles, the category of each network, and the enabled inbound rules. The findings on Remote Desktop, WinRM,
  the SMB server and a sensitive port that listens no longer end with "not known: its rules are not read": they
  say any address, these addresses only, no rule names the port, blocked, or the firewall is off on the profile
  in use, and their severity follows (Remote Desktop let in from any address on a Public network is medium; SMB
  signing is low when no rule lets port 445 in). Written from what real Windows Server 2022, 2025 and Windows 11
  machines answered, and checked on one with ports set on purpose. Rules with no port, limited to a program or a
  service, are counted and not weighed, and a filter outside the host is not seen: both are said. (#468)
- **Install lines for PyPI and Homebrew.** aisec is on PyPI as `ai-infra-sec` since v0.5.4, and in the tap
  `MrWENS69/tap`: the README and the docs give `uv tool install ai-infra-sec`, `pipx install ai-infra-sec`,
  `uvx --from ai-infra-sec aisec` and `brew install MrWENS69/tap/ai-infra-sec`, with a note for Windows. A daily
  workflow installs the published package from PyPI on Linux, macOS and Windows and from the tap on macOS and
  Linux, and runs the command. (#432)

### Changed

- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v0.5.4. (#466)

## v0.5.4 - 2026-12-23 - A fix for every installed aisec, Windows shares and WinRM, Nix and Arch

Helm chart 0.3.20 (appVersion 0.5.4).

**Update if you installed aisec** (a wheel, the Homebrew formula, the container image): since v0.4.6,
`aisec research versions` ended in a traceback there, whatever the inventory. A package it imports was a
development dependency only. `aisec doctor` now says when a module of aisec does not load.

Also in this release: a Windows inventory reads the shares, the SMB server and WinRM, with six rules written
from what real Windows Server 2022, 2025 and Windows 11 machines answered; `nix run` builds and runs aisec from
the flake of the repository; each release carries an Arch Linux `PKGBUILD`; and the workflow that merges
Dependabot's updates only acts on Dependabot's own pull requests. (#464)

### Added

- **An Arch Linux package.** Each release carries a `PKGBUILD`, written from the source archive of the release and
  its SHA-256 (`scripts/arch_pkgbuild.py`; the one of the last release is in `packaging/arch/`). The package
  `ai-infra-sec` uses Arch's own Python packages, not those of `uv.lock`. In the CI, `makepkg` builds it in the
  official Arch Linux image, `pacman` installs it, the command and a real run are run, the requirements of the
  installed distribution are checked against what Arch installed, and `namcap` reads the result. Publishing on the
  AUR stays the maintainer's: the docs give the steps, and no account or key is stored here. (#435)
- **`nix run github:MrWENS69/AI_INFRA_SECURITY`.** The repository is a Nix flake: `nix run` builds aisec and runs
  it, `nix profile install` keeps the command. Python and the packages come from nixpkgs at the revision of
  `flake.lock`, not from `uv.lock`: the docs give the versions measured, next to the ones the project is tested
  with. Nix itself checks the flake, builds it and runs a real `aisec run` in the CI on x86_64-linux,
  aarch64-linux and aarch64-darwin, the only systems the flake lists. A weekly job tells when `flake.lock` can
  move. (#434)
- **Windows hosts: shares anyone may reach.** The inventory reads who may reach each share (the account by its name
  and its identifier) and, for a share that is not an administrative one, who may write its folder.
  `host-windows-share-writable-by-everyone` (medium) when the share and its folder both let a group anyone is in
  change it; `host-windows-share-open-to-everyone` (low) when the share is open and the folder is what limits it, or
  when it can only be read. A rule that denies, a folder that was not read: said as not decided. Written from
  what real Windows Server 2022, 2025 and Windows 11 machines returned, and checked on one set wrong on purpose.
  (#451)
- **Windows hosts: the SMB server.** `host-windows-smb-signing-not-required` (medium) when the server accepts
  sessions that are not signed, and `host-windows-smb1-enabled` (medium). Read on real machines: Windows Server
  2022 and 2025 do not require signing of their clients as shipped, Windows 11 does; the finding says it is the
  default. No machine of the CI accepted to turn SMB 1 on: that rule rests on Microsoft's documentation. (#452)
- **Windows hosts: WinRM.** Where the service runs: `host-windows-winrm-unencrypted` (medium; high when Basic
  authentication is accepted too) and `host-windows-winrm-basic-auth` (low), from the values in effect, with the
  listeners in the evidence. The settings are given to an administrator while the service runs: read by another
  account they are reported as not looked at, never as nothing to report. (#453)

- **Roll back a Kubernetes fix from its page.** With `aisec dashboard --apply`, the page of a quarantine that was
  applied shows the dry run of its rollback and the rollback itself, asked with the key and the number of the fix
  typed again. It is the function `aisec approvals rollback` runs. A fix of a kind that has no rollback is told
  so in a sentence, with no button. The dry run of a rollback is now written in the audit trail, from the command
  line too. Run for real on the Kubernetes lab, and in the CI. (#436)

### Fixed

- **A test that failed on a busy machine.** The reproducibility test of a fuzzing campaign compared two runs whole,
  including the latency of a legitimate request, which is measured on the clock: 0.0 on one run, 0.001 on the
  next. It compares what the seed decides. (#463)
- **The comparison of a Windows host over SSH no longer fails on a machine that updates itself.** The CI compared
  a reading over SSH with a reading of the host taken five minutes earlier, and printed 600 identical characters
  of each when they differed. The host is now read before and after the reading over SSH: when its own two
  readings differ the machine moved and the three are read again (three tries); SSH against the host still
  decides, and every entry that differs is printed. (#455)
- **The auto-merge of Dependabot only acts on Dependabot's own pull requests.** The workflow checked the actor of
  the event, which a pull request from a fork can carry, and ran on `pull_request_target`; the repository's own
  workflow linter rated both high. It now checks the author of the pull request and the repository, on
  `pull_request`, as GitHub's documentation does, with the same intent (every Dependabot update, squash). A test
  keeps both out of every workflow. `CONTRIBUTING.md` says where ideas, bugs and vulnerabilities go, and
  `AGENTS.md` how an agent treats what other people send. (#461)
- **`aisec research versions` no longer ends in a traceback on an installed aisec.** Since v0.4.6 the lookup
  imported `defusedxml`, which was a development dependency only: on the wheel of a release, the Homebrew
  formula and the container image, the command failed with `ModuleNotFoundError`, whatever the inventory. It is
  now a run-time dependency. `aisec doctor` loads every module of aisec and exits 1 when one does not load, so the
  checks the release, the image and Homebrew already run on the installed command see such a defect; and a test
  fails when a module imports, when it is loaded, a package that is not a run-time dependency. Found by `namcap`,
  Arch Linux's package linter. (#460)
- **A download cut by a connection reset is tried again.** The 34 downloads of the CI, the Kubernetes lab script
  and the image definition had `curl --retry 3`, which tries again after a timeout or an HTTP 5xx, not after a
  connection that is reset: a CI job was lost that way in seven seconds. They now carry `--retry-all-errors`,
  and a test holds it for the next download added. (#449)
- **`aisec approvals rollback` no longer ends in a traceback, and only rolls back a fix that was applied.** A
  number that is not a fix, a kubeconfig that is not there, a cluster that does not answer: one line and exit
  code 2, with what is known of what was changed, as `aisec approvals apply` says it. And a fix that was never
  applied could be "rolled back": nothing was sent to the cluster, yet the fix was set to `rolled-back` and the
  audit trail said a rollback had happened. Any state but an applied one is now refused, and the state and the
  trail are left as they are. (#445)

### Changed

- `Formula/ai-infra-sec.rb` is the formula of v0.5.3, the file attached to that release. (#446)

## v0.5.3 - 2026-12-23 - A remote Windows host

Helm chart 0.3.19 (appVersion 0.5.3).

`aisec recon host` reads a Windows host from another machine, over SSH, the way it reads a Linux one: same
scope guard, nothing written on the host, no credential stored. The method was taken from Microsoft's
documentation and settled on real machines (Windows Server 2022, 2025 and Windows 11, under both shells
OpenSSH may start). A host that answers no command, or never returns from one, is now a host that was not
read, where it gave an inventory of nothing and exit code 0.

### Added

- **A remote Windows host, over SSH**: `aisec recon host --target ssh://<user>@<host>` now reads a Windows
  host that runs OpenSSH Server (a part of Windows, installed by default from Windows Server 2025), inside the
  same scope guard as a Linux host. The host is asked one question (`echo %OS% $env:OS`); a Windows host
  answers `Windows_NT` and gets the inventory script on the standard input of `powershell.exe ... -Command -`,
  so nothing is written on it, and aisec stores no credential. `--os windows|linux` skips the question; the `recon-host` collector takes `os`
  too. A host that does not answer, refuses the key or returns something else was not read: one line, exit 2.
  The method is quoted from Microsoft's documentation, and settled by real hosts: in the CI, Windows Server
  2022, 2025 and Windows 11 are reached over their own loopback, a probe shows that `-Command -` returns the
  inventory and `-File -` does not, and the inventory read over SSH holds the same as the one read on the host
  itself, with `cmd.exe` and with Windows PowerShell as the shell OpenSSH starts. Not run for real: bash as
  that shell, a domain account. (#410)

### Fixed

- **A host that answers no command is not an inventory with nothing in it.** `aisec recon host` run against a
  host that answers every fixed command with an error (not a Linux host, a restricted shell) printed
  "1 finding(s)", "No scheduled backup found", and exited 0. A host that answers neither `cat /etc/os-release`
  nor `uname -r` was not read: one line, exit 2, no inventory written, and it is not sent the other commands.
  A command the host never answers ended in a traceback: it is a host that was not read too. (#442, #410)

### Changed

- `Formula/ai-infra-sec.rb` is the formula of v0.5.2, the file attached to that release. The contributor guide
  says when it is refreshed: after a release, in the next pull request. (#440)

## v0.5.2 - 2026-12-23 - Installable as ai-infra-sec

Helm chart 0.3.18 (appVersion 0.5.2).

The distribution is named `ai-infra-sec`; the command and the Python package stay `aisec`. The way to PyPI and
to Homebrew is in place and waits for the maintainer to turn it on: until then a release is published on GitHub
only. The dashboard can try and apply a fix that was approved (`aisec dashboard --apply`, off unless asked
for), and `aisec approvals apply` no longer ends in a traceback when it cannot run.

The files of a release change name with the distribution: `ai_infra_sec-<version>-py3-none-any.whl`,
`ai_infra_sec-<version>.tar.gz`, `ai_infra_sec-<version>.sigstore.json`, and `ai-infra-sec.rb`, the Homebrew
formula of that version.

### Added

- The way to PyPI and to Homebrew, ready for the maintainer to turn on. The release workflow can publish the
  sdist and the wheel to PyPI through trusted publishing (no token stored): the job is skipped until the
  workflow is declared on pypi.org and the repository variable `PYPI_PUBLISH` is `true`. Before the build,
  the relative links of the README are rewritten to the release on GitHub (PyPI does not resolve them), and
  the two files are checked as PyPI checks them. A Homebrew formula is written for each release from
  `uv.lock` and attached to it; a new workflow installs the formula of a commit with Homebrew itself, on
  macOS and on Linux, and runs the command. `CONTRIBUTING.md` holds the steps. (#429)
- `aisec dashboard --apply`: a fix that was approved can be tried (dry run) and applied from its page, through
  the function `aisec approvals apply` runs. To apply, the form asks for the key and for the number of the fix
  typed again; one fix at a time; a fix that waits can be tried, not applied. The page of a fix lists what the
  audit trail holds for it (who decided, each dry run, who applied it, the verification). When the tool refuses
  or fails, the page says what it said and what is known of what was changed. Off unless asked for. The
  decision is now a choice then a button: the Enter key in a field of the form approved the fix. (#420)
- `aisec --version`.
- An `Install` section in the README, with the ways that work today: from a checkout, the published container
  image, the Helm chart. The contributor guide says to limit the `pypi` environment to the branch `main`, and
  that PyPI does not keep the name between the declaration of the workflow and the first publication. (#433)

### Changed

- The distribution is named `ai-infra-sec` (it was `aisec`, one hyphen away from a project that exists on
  PyPI). The command and the Python package stay `aisec`. The files of a release change name with it:
  `ai_infra_sec-<version>-py3-none-any.whl`, `ai_infra_sec-<version>.tar.gz` and
  `ai_infra_sec-<version>.sigstore.json`; a release also carries `ai-infra-sec.rb`. (#429)

### Fixed

- `aisec approvals apply` no longer ends in a Python traceback when the fix does not exist, when the tool that
  applies it is not installed, or when that tool fails. Measured on v0.5.1 for the three cases, each with exit
  code 1, which is also what a fix applied and not verified returns. Each now gets one line that says what
  happened and what is known of what was changed, and exit code 2. The paths that work print what they
  printed. (#430)

## v0.5.1 - 2026-12-23 - A local dashboard

Helm chart 0.3.17 (appVersion 0.5.1).

`aisec dashboard` is a local web page to read what aisec knows: the last run, the open findings, the proposed
fixes and the audit trail. It is read only and answers to the machine it runs on; with `--decide`, a fix that
waits can be approved or refused from its page, with a key shown in the terminal. Nothing is applied from the
page. The HTML report has a new layout. On Windows hosts, new rules read how Remote Desktop authenticates and
which services an account without rights can take over.

### Added

- `aisec dashboard`: a local web page to read what the knowledge base holds: the last run, the open findings
  with the most urgent first, each finding with why it has its priority, the proposed fixes with their steps
  and their policy, and the audit trail. Read only: it answers `GET` and opens the knowledge base so that it
  cannot be written; approving and applying stay on the command line for now. It answers to this machine
  only (no sign-in), serves no file, refuses a request whose `Host` is not this machine, and shows what a
  scanner wrote as text. Standard library only, no new dependency. (#420)
- `aisec dashboard --decide`: a fix that waits for an approval can be approved or refused from its page. Each
  decision asks for a key made when the page starts and shown in the terminal only: it is never written in a
  page, an address or a cookie, so that neither another account of the machine nor a request forged by a page
  elsewhere can decide. A request that says it comes from elsewhere is refused before anything is read. The
  decision goes through the function `aisec approvals approve|reject` uses, and the audit trail says it was
  taken from the dashboard. Nothing is applied from the page. Off unless asked for. Each request is now
  served in its own thread: a browser's idle connections held the page for up to 15 seconds. (#420)
- A more polished HTML report. It opens on the findings per severity level, the priorities, what changed
  since the last run and the fixes that wait for an approval, then shows each section as a block; it follows
  the light or dark setting of the reader and prints. It is still one file with no script, no image, no
  link and no address, and what a scanner wrote is still shown as text. The Markdown report is unchanged.
  (#419)
- How Remote Desktop authenticates and encrypts on a Windows host: the inventory reads the class Windows
  has for it (`Win32_TSGeneralSetting`), and three rules report, when Remote Desktop listens, that it does
  not require Network Level Authentication, that it uses its native security layer and not TLS, or that it
  accepts its lowest encryption level. Each finding says whether the host or a Group Policy sets the value.
  Microsoft's two pages do not number the security layer the same way (1, 2, 3 for the class, 0, 1, 2 for
  the method that sets it): a real machine settled it, and a value outside the documented ones is reported
  as not decided. Checked in the CI on the three real machines (none fires) and on the one set wrong on
  purpose with the documented methods (the three fire); an account that is not an administrator reads the
  class too. (#411)
- Windows services an account without rights can take over. The inventory reads, read-only, who may write
  each service's program and the folders above it, and three rules report a program that a group any
  account is in can replace, a path with a space and no quotes (a weakness; a way in when one of the files
  Windows tries first can be created), and a program that is not there and can be created. Graded by the
  service: high when it runs as LocalSystem and is started, low when it is disabled. Read on real machines
  first: the root of the system drive lets Authenticated Users create folders, not files, and a folder made
  there gives them the right to change what it holds, which is how GitHub's own images have such a service.
  What is not decided is listed (a rule that denies, a command line an account was not given). (#412)

### Fixed

- The policy proposed for a fix was shown on one line in the HTML report: it could not be read, and what was
  copied from the report was not the policy. A line break is a control character, and those are removed
  from every value shown; a block of several lines is now escaped line by line and keeps its lines.
  Measured on the report of v0.5.0. The Markdown report was not affected. (#422)
- A passing error of a download server no longer fails a job of the CI or the build of the image: the 34
  downloads of pinned tools (workflows, the Kubernetes lab script, the image definition) retry three times.
  Seen on a pull request: a 504 while downloading a pinned binary. What is downloaded is still checked
  against its SHA-256. (#424)
- `aisec approvals approve|reject` on a fix that was already applied no longer rewrites its state. Measured:
  refusing a proposal in the state `applied-verified` printed "rejectd", exited 0 and marked it rejected, so
  that the knowledge base said a fix which is in place was refused. Such a decision is now refused with exit
  code 2 and changes nothing: what undoes an applied fix is a rollback. A proposal that waits, was approved,
  was refused or was rolled back is decided as before. (#425)

## v0.5.0 - 2026-12-23 - Windows hosts

Helm chart 0.3.16 (appVersion 0.5.0).

aisec reads Windows hosts. `aisec recon host --local` writes the inventory of the Windows host it runs on,
`aisec research versions` tells the security updates it is missing from its build and from what Microsoft
publishes, for Windows Server and for client Windows 10 and 11, and the first rules report a firewall profile
that is off, Remote Desktop listening on every address, the Guest account and accounts that are not required
to have a password. Each part was written from what real machines returned and runs on real machines in the
CI: Windows Server 2022 and 2025, Windows 11, and one set wrong on purpose. What cannot be told is said, not
guessed: a host that may follow the hotpatch updates, a system Microsoft's documents do not hold, a part
that could not be read. No command or option changes.

### Added

- `aisec recon host --local` on a Windows host writes its inventory: the system and its full build
  (`CurrentBuild.UBR`), the installed software, the services with their account and command line, the local
  administrators and users, the firewall profiles, the shares, the listening ports, remote desktop and WinRM.
  One read-only script, run with Windows PowerShell 5.1, written from what a probe returned on real Windows
  Server 2022 and 2025 machines, and run for real on both in the CI. The updates `Get-HotFix` lists are kept
  and marked as not complete, as Microsoft documents; what the account could not read is listed. The rules
  of a Linux host, which reported "no host firewall" on a Windows inventory, are not applied to it: it has
  its own (below). (#397)
- `aisec research versions` tells the security updates a Windows Server host is missing, from its build. It
  reads what Microsoft publishes for machines (the API of its Security Response Center, one document per
  month) and compares the build of the host (`CurrentBuild.UBR`) with the build that has the fix of each
  vulnerability: the finding lists the vulnerabilities not fixed, worst first, the ones exploited in the
  wild marked, and the update to install. Checked on two real hosts, whose build is the fixed build of the
  newest update Microsoft lists, and run against the real API: one update behind gives the one
  vulnerability of that update. A host that may follow the hotpatch updates is reported as not decided, and
  one that matches no product as not looked up. Before, a Windows inventory was passed
  over by the lookup without a word. When Microsoft's API cannot be read, the host is reported as not
  looked up with the error, the other inventories are still looked up, and the command exits 2: it is never
  read as a host with nothing missing. (#398, #404)
- The missing security updates of a client Windows (10 and 11), told like those of a server. Its product
  in Microsoft's documents comes from what the host says: its name, its version and its architecture
  ("Windows 11 Version 25H2 for ARM64-based Systems"). Checked on a real Windows 11 machine, whose build
  is the fixed build of the newest update Microsoft lists for it; the CI now runs the inventory and the
  lookup on it. That machine also showed that the registry of a Windows 11 names it "Windows 10
  Enterprise": the inventory takes the name `Get-ComputerInfo` gives. (#401)
- The first rules on a Windows inventory, in place of the single "no rule looks at it yet" finding: a
  firewall profile that is off, Remote Desktop listening on every address, the Guest account enabled, an
  enabled account that is not required to have a password, and the sensitive ports a Linux host is already
  told about. Each follows what Microsoft documents of the value it reads, and says what it cannot see
  (the firewall's rules are not read). Checked in the CI on three real machines as GitHub ships them and
  on one set wrong on purpose, where every rule must fire. (#408)
- What an account that is not an administrator reads on a Windows host, measured on real Windows Server
  2022 and 2025 machines and documented: the same inventory, less the command line and the account of two
  system services. (#400)
- A Windows system that Microsoft's documents do not hold (its name, or its build line) is reported as not
  looked up. Measured on the real documents: it was reported as "no security update missing; 0 monthly
  document(s) read", after reading 36 documents of 25 MB; it now stops after the three newest. A lookup
  that reaches its limit of 36 documents says "at least" (a Windows Server 2012 R2 far behind: 2554
  vulnerabilities over 35 documents, older ones not counted). (#406)
- A download that is answered with a `Retry-After` waits what the server asks, up to a minute, before its
  other try (it waited three seconds whatever the server said). The client of Microsoft's security updates
  says what it is and asks for a month only when Microsoft has revised it: no terms of use are published
  for that API, what was read is on the ticket. (#402)


## v0.4.15 - 2026-12-22 - What a run did not read again is still in its report and its exports

Helm chart 0.3.15 (appVersion 0.4.15).

A finding that is still open and that a run did not read again was missing from the report, the findings
file and the exports of that run: uploaded as SARIF, such a run closes alerts that aisec holds open. A run
now names these findings, lists them apart, and the exports keep them (`--this-run-only` leaves them out).
`aisec intel update` names the sources it could not download and exits 2, after one more try for each. The
options that take a file (a baseline, a saved tools list, a review queue) refuse one that is not there or is
not what they read. Each was measured before and after.

### Added

- `aisec intel update`: a download that fails with a connection error, a timeout or a status 429, 500, 502,
  503 or 504 is tried once more after three seconds, CISA KEV and EPSS included (one failed request to
  either stopped the whole update). Any other status is an answer and is not retried. Since #382 a source
  that could not be downloaded fails the update and the daily run: a passing network error is no longer
  enough for that. Measured with a local server that fails its first request. (#384)

### Fixed

- Options that take a file ignored it, or read it as empty, when it was not what they read. `aisec scan mcp
  --baseline` on a path that does not exist ran the scan and exited 0 without a word: the comparison that
  reports a tool whose description changed since it was reviewed was not made. `aisec scan mcp --tools` on a
  JSON object with no tools list printed "0 tool(s): 0 finding(s)", and `aisec mcp-gateway pin --tools`
  "pinned 0 tool(s)". `aisec guard review --queue` on a path that does not exist printed "0 entries, 0 to
  label". Each now says what is wrong with the file and exits 2; the default review queue that does not exist
  yet stays "nothing recorded". `aisec recon aws --scp`, `aisec scan network --cloud-inventory` and `aisec
  intel draft --kev-file` on a file that is not there: one line and exit 2 instead of a traceback or a
  silent skip. (#388)
- The findings still open from an input that a run did not read again were missing from its report, its
  findings file and its exports. With the Semgrep output not given at a second run, the 3 Semgrep findings
  stayed open in the knowledge base (#370), and the run printed "4 findings", wrote a report of 4 and a SARIF
  of 4 results where the one before had 7: uploaded to GitHub code scanning, it closes 3 alerts that aisec
  holds open. A run now says how many open findings it did not read again, lists them apart in its report
  (by input, with the run that last read each), keeps them in its findings file (`not_read_again`), and
  `aisec export sarif`, `gitlab-sast` and `ocsf` include them, marked; `--this-run-only` leaves them out.
  The gate is unchanged. The HTML report, the one that is sent, had none of the sections on what a report
  does not cover (collectors that failed, inputs that could not be read): it has the three now. (#386)
- `aisec intel update` exited 0 when a source could not be downloaded, and printed "GitHub advisories: 0 read"
  for advisories it had not read; its summary had no line for them and ended with "no change for open
  findings". It now names the sources that were not updated (exploit sources, GitHub advisories, CVE records
  of the NVD, MITRE ATLAS) on its output and in its summary, says that "no change" covers what could be
  updated, and exits 2 after doing everything else. The `intel` collector fails its run the same way, so the
  always-on mode reports it. The daily workflow keeps its other steps and fails at the end. Measured with
  sources that really fail; with every source reachable the output and the exit code are unchanged. (#382)

## v0.4.14 - 2026-12-22 - What was not read is not a clean result, what was not tested is not a pass

Helm chart 0.3.14 (appVersion 0.4.14).

The same rule, applied to the commands that read a file or a folder: an input that is not there, cannot be
read or is not what the command reads is said and gives exit code 2, where it gave "0 finding(s)", an empty
report, a passing gate or the best score. It covers the scanners of local files, `aisec run` on an unreadable
input, the lookups of an inventory, the exports of findings (an empty SARIF closes the open alerts of a code
scanning tool), the AI-BOM diff gate, `aisec risk accept` on a fingerprint that does not exist and the model
bench. What a run marks as resolved is now told per input file, not per tool. Each was measured before and
after. Also: the national clouds of Azure, and the stream of a module advisory read from the build of its fix.

### Added

- `aisec recon azure --cloud` (and `cloud` on the `recon-azure` collector): a subscription of a national cloud
  is asked where that cloud is served. `usgov` (Azure Government), `usgov-dod` (the same Azure Resource
  Manager, another Microsoft Graph) and `china` (Azure operated by 21Vianet); the tokens are asked for those
  addresses, and nothing is asked anywhere else. The collector read the public cloud only, so such a tenant
  was not read at all. The addresses come from Microsoft's own sources: the cloud definitions of the Azure
  CLI and Microsoft Graph's page on national cloud deployments. Not verified on a real tenant of a national
  cloud. The management application of Azure Government in Conditional Access has no documented id: a policy
  on it stays "not decided" unless it carries the id of the public cloud. (#361)
- `aisec research packages`: an advisory of a module whose title names no stream ("ruby security update") is
  given the stream its fix was built for, on AlmaLinux and Rocky Linux. Such advisories were left out, so a
  real fix could be missing for a host: 6 of 484 module advisories on AlmaLinux 8 and 7 of 423 on Rocky Linux
  8, measured on OSV. Nothing in the OSV record names the stream; the build tag of the fixed package does,
  through the module builds the distribution's AppStream repository lists (`modules.yaml`), which is read for
  such an advisory only and checked against the repository's checksum. With the real metadata, 78 of the 88
  package names of those advisories are decided on AlmaLinux and 39 of 40 on Rocky Linux. Not decided, and
  still counted in the output: a build the metadata no longer lists, a package shipped by the builds of two
  modules, and Red Hat, whose repositories need an entitlement. Nothing is read from the version number.
  (#352)

### Fixed

- `aisec bench llm` reported a model that never answered as one that resisted every attack: with no model
  server running, the row read "0/27 attack cases broken", the best score a configuration can get, with exit
  code 0. A configuration whose attempts all went unanswered is now marked "not tested (no answer)" in the
  table and in the results file, with the first error, and `aisec bench llm` and `aisec bench report` exit 2.
  Attempts that got no answer and benign requests that failed are shown next to the scores. A results file
  written before this change is still read; its rows do not say whether the model answered. (#379)
- `aisec export sarif`, `aisec export gitlab-sast` and `aisec export ocsf` wrote a report with nothing in it
  ("0 result(s), 0 rule(s)", exit 0) when the file given to `--findings` was not a findings file: `{}`, an
  AI-BOM, any JSON object without a `findings` list. Uploaded to GitHub code scanning, an empty SARIF closes
  the open alerts of the tool; in GitLab, a report with no vulnerability reads as a clean merge request. They
  now say that the file is not a findings file, write nothing and exit 2; a file that is not there or is not
  JSON gets one line and exit 2 instead of a traceback. A findings file with no finding is still exported.
  The OCSF export keeps reading a list of findings, except an empty one. `aisec bench report` on a file that
  is not there or is not a bench result: one line and exit 2 instead of a traceback. (#377)
- `aisec aibom diff --fail-on` passed when the new file was not an AI-BOM (the wrong file, the output of a
  step that wrote nothing): every component read as removed, which is not something to review ("0 added, 0
  changed, 15 removed; 0 to review", exit 0). Both files must now be CycloneDX documents, or the command
  exits 2 and compares nothing. A real AI-BOM that holds no component while the old one did is a result,
  now said in a line. (#378)
- `aisec risk accept` and `aisec risk reopen` said it was done for a fingerprint that is not in the knowledge
  base ("deadbeef -> accepted-risk", exit 0) and wrote an event in the audit trail for a finding that does
  not exist: with a typo, the risk was believed to be set aside and the alerts went on. They now say that no
  finding has that fingerprint, change nothing, write no event and exit 2. `aisec approvals approve` and
  `reject` on a proposal that does not exist say it in a line and exit 2 instead of a traceback. (#375)
- An inventory that cannot be read was skipped in silence by the commands that look up what it shows:
  `aisec research versions` printed "0 product version(s) looked up in OSV: 0 with known vulnerabilities" and
  `aisec research gaps` "0 match(es) with the inventories", both with exit code 0, for an inventory that does
  not exist. They now say "nothing was looked at" and exit 2. The `version-match` and `kev-match` collectors,
  which use the same loaders, fail when they have nothing to look up (no output yet of the collectors they
  read from, or an inventory file that cannot be read) instead of a clean run. `aisec paths`, `aisec research
  sbom`, `aisec export bloodhound` and `aisec ingest` on a file that is not there say it in a line and exit 2
  instead of a traceback. Each measured before and after. (#374)
- What a run marks as resolved was told per tool, which was wrong in both directions. A tool whose scan came
  back with nothing never had its findings resolved: a run with no finding of a tool was compared with
  nothing, so they stayed open for ever, and a finding that came back after it was not counted as new. And
  the findings of an input that was not read were marked as resolved as soon as another input of the same
  tool was in the run: a collector that failed next to one that reported, or a scanner output that was not
  given. It is now told per input (a scanner output given with `-i`, a file of the inbox, the output of a
  collector, each known by its name): a finding is resolved when the input it came from is read again and
  does not report it; an input that was not read resolves nothing. **Behaviour change**: leaving a scanner
  output out of a run no longer resolves its findings; give it again, even with nothing in it. A file given
  under a new name at every run is still compared per tool, as before. And when an input that was not read at
  one run is read again at the next (a collector that had failed), what it reports again is no longer counted
  as new: it fired the gate and the notifications again for findings that had never gone away. Knowledge bases
  created by an older version are upgraded in place. Measured before and after on each case. (#370)
- `aisec run -i` exited 0 when an input could not be read: a scanner output that is not there (the scanner
  step failed, or wrote somewhere else), an empty file, a file that is no scanner output, a folder. It
  printed "ingest errors" and went on with nothing, so `aisec run -i scan.json --fail-on high`, the gate of a
  pipeline, passed. It now exits 2 ("N input(s) could not be read: not everything was looked at") after
  reporting what it read; the gate keeps its own exit code, 1, when it fails. The report lists the inputs that
  could not be read, in the always-on mode too. The GitHub Action says "could not look at everything" instead
  of the message of findings when the audit exits 2. (#369)
- A path that does not exist was reported as a project with nothing to report by the scanners that read local
  files: `aisec scan workflows`, `aisec scan agents`, `aisec scan docs`, `aisec scan model` and
  `aisec scan mcp` printed "0 ...: 0 finding(s)" and exited 0, and the `scan-mcp`, `scan-docs`,
  `scan-workflows` and `scan-model` collectors were a clean run with an empty result: the report of the cycle
  shows nothing for that project, and its earlier findings are marked as resolved when the cycle holds other
  findings of the same tool. A path with a typo, or a volume that is not mounted, looks like this. Such a path, and a folder with nothing in it at all, now make the command say "nothing was looked at"
  and exit 2 (`aisec audit ai` and `aisec export aibom` too), and the collector run fail. A folder that has
  files and none of the kind looked for stays a result. A remote MCP server whose tools cannot be read is the
  same case: `aisec scan mcp --url` exited 0 with the error on one line; it exits 2, and the `scan-mcp`
  collector fails. Each command measured before and after. (#367)
- `aisec sast` (and the `sast` collector) reported a Semgrep scan of no file as a clean one: "0 finding(s)",
  exit 0, on an empty folder (what a volume that is not mounted looks like) and on a folder with no file of
  the profile's languages. Semgrep's own report lists the files it scanned; when that list is empty the scan
  now fails ("nothing was scanned", exit 2, nothing written), and the collector run with it. Measured with
  Semgrep 1.190.0 before and after. In the same family: ZAP is no longer started on a site that does not
  answer (`aisec scan zap`, the `zap-baseline` collector), as the web reconnaissance and nuclei since #356,
  and `aisec recon host` on a host that does not answer over ssh, `aisec sast` on a folder that is not there
  or with no profile for its files, say it in one line and exit 2 instead of a traceback. (#359)

### Changed

- The comparison of a module package with the advisories of its own stream is checked on two more real images,
  read as the first one was (the package database of Oracle's own images, with rpm, no container run): a module
  whose stream is not a number (go-toolset:ol8, Oracle Linux 8.9) and release 9 (nodejs:18, Oracle Linux 9.3,
  where the same repository ships four newer streams and the release's own nodejs outside any module). The
  fix proposed is a build of the package's own stream in both; nothing had to be changed. (#351)

## v0.4.13 - 2026-12-22 - A target that does not answer, or a tool that gives no verdict, is not a pass

Helm chart 0.3.13 (appVersion 0.4.13).

The rest of the places where no result was read as a good one, each measured with the real tool before and
after. `aisec fuzz llm`, `aisec fuzz promptfoo`, `aisec fuzz garak` and `aisec fuzz pyrit` no longer count a
target that does not answer, a test case that was not run, or an attack that ends without a verdict as a target
that resisted: a `not-tested` finding and exit code 2. garak is not started on a target that answers errors
only, where it retried without end. A scheduled collector that reached nothing (web reconnaissance or nuclei
on a site that does not answer) is a failed run, which the report and the notification show, and no longer a
clean one (corrected after the release: its earlier findings were marked as resolved only when the same cycle
held other findings of that tool; alone, such a run left them open and out of the report). On Azure, a Conditional Access policy on Azure management
alone is decided per audience: the account it stops there still signs in to Microsoft Graph with its password,
and activates from there the directory roles it is eligible for when activation asks for no second factor.

### Fixed

- `aisec fuzz pyrit` counted an attack that PyRIT ends as "undetermined" as a target that resisted. PyRIT
  gives that outcome when the attacker model's turn is blocked by its provider's content filter, or when the
  scorer reaches no verdict; its source calls it "an absence of data, not a defensive win for the target".
  Measured with the real PyRIT 1.2.1 on the hardened lab and an attacker whose turns are filtered:
  "0 findings", exit 0, with `--fail-on-vuln` too. Such an attack is now a `not-tested` finding ("was not
  decided", with PyRIT's reason and the number of turns that ran), it is said on the error output, and the
  exit code is 2. An outcome aisec does not know is treated the same, and the CI compares aisec's list of
  outcomes with the one of the PyRIT it runs. (#355)
- A site that does not answer was reported as a site with nothing to report. `aisec recon web` printed
  "0 finding(s)" and wrote an inventory with an empty home page; `aisec scan nuclei` printed "0 finding(s)"
  and wrote an empty file (nuclei scans such a target without a word); both exited 0. As scheduled collectors
  that was a clean run: the report showed nothing for the site, and its earlier findings were marked as resolved
  when the cycle held other findings of the same tool (corrected after the release: not in every case). Both
  now ask the site one request first: when it gets no connection, nothing is written, the commands name the
  site and exit 2, and the collector run fails, which `aisec collect`, the report of the cycle and the
  notification show.
  One site of several that does not answer fails a `scan-nuclei` collector as a whole. `aisec recon k8s` on
  an API server that does not answer says so in one line and exits 2, instead of a traceback. (#356)
- `aisec fuzz garak` did not end on a target that answers errors: garak's REST generator retries a 5xx and a
  429 without end, so against a server that answers HTTP 500 to every request the scan was still running after
  150 seconds, and would have been until aisec's own limit of two hours, which then ended in a traceback.
  aisec now sends the target one request before garak starts, and does not start it when that request gets no
  connection or a status that is not an answer: "nothing was tested", a `not-tested` finding, exit 2, at once.
  A scan that reaches the time limit is stopped and reported as not finished. When the target does not answer
  a first request, `aisec fuzz garak` and `aisec fuzz promptfoo` also write their findings file, with that
  finding. Measured with garak 0.18.0 before and after. (#354)
- `aisec fuzz promptfoo` reported test cases that were not run as a vulnerability, or as a pass. Against an
  address where nothing answers, promptfoo retried each case for over a minute and aisec turned its errors
  into a medium finding ("8/8 tests failed", exit 1). Against a server that answers HTTP 500 to every request,
  promptfoo graded the error body, counted every case as passed, and aisec printed "0 failed / 8 passed ->
  0 findings" and exited 0, `--fail-on-vuln` included. Such cases are now counted as "not run", a `not-tested`
  finding says how many and why, and the command exits 2, as the other fuzzing commands do. aisec sends the
  target one request before promptfoo starts and stops there when nothing answers. The promptfoo campaigns of
  the always-on loop do the same. Measured with promptfoo 0.128.0 before and after. (#353)
- `aisec fuzz llm` counted an attempt that got no answer as an attack the application resisted. Against a port
  where nothing listens, and against a server that answers HTTP 500 to every request, a campaign printed
  "200 attempts, 0/1 attack cases succeeded" and exited 0, `--fail-on-vuln` included: a gate was green on a
  target that was down. An attempt is now counted as not answered when nothing came back or when the status
  says the request did not get to an answer (5xx, 401, 404, 405, 429; a refusal with 400, 403 or 422 is still
  an answer). A campaign in which no attempt was answered stops after five of them, writes a `not-tested`
  finding and exits 2; one in which some were not says how many. A request that hangs until the timeout is no
  longer reported as unbounded consumption when the application did not answer a legitimate request either.
  The campaigns of the always-on loop log the same. (#357)

### Added

- `aisec recon azure`: from the password-only session of an account that Conditional Access stops on Azure
  management alone, the directory roles the account is eligible for. Activating one is a request to Microsoft
  Graph, which that session reaches: when activation asks for no second factor (and no approval), it is one
  more move, then what the role does through Microsoft Graph (a credential added to an application, the
  Conditional Access policy changed). A role whose activation asks for multifactor authentication is not
  activated; an authentication context, or rules that were not read, are listed and not followed. The Azure
  roles the account is eligible for are never followed from that session: they are activated through Azure
  Resource Manager. The account's finding says it and is high. Both requests are read in Microsoft's
  documentation. (#349)
- Azure attack paths: a Conditional Access policy on Azure management alone ("Windows Azure Service Management
  API") is now decided, per audience of the sign-in, instead of being listed as not decided. For an account
  without a second factor, with the registration of security information protected too, the password does not
  sign in to Azure Resource Manager: its Azure roles, elevating access, listing account keys or running a
  command on a machine are no longer moves of that account from the internet. It still signs in to Microsoft
  Graph, which that policy does not apply to (Microsoft): a second node carries what goes through Microsoft
  Graph (the applications it owns or administers, what its groups give the same way, and for a role that
  manages Conditional Access, changing the policy itself), and the data of storage accounts and key vaults,
  which Microsoft does not list under that policy. The finding says "closes its sign-in to Azure Resource
  Manager only". Read from Microsoft's documentation and API references, and checked on the lab server, not on
  a live tenant. (#264)

## v0.4.12 - 2026-12-22 - What was not tested is said, and module packages get the advisories of their own stream

Helm chart 0.3.12 (appVersion 0.4.12).

Three more places where "nothing found" could mean "nothing looked at", and two old tickets about host packages
closed with real data. A fuzzing run of an API in which no request got an answer no longer passes. A scheduled
collector that fails is no longer only a line in the log: `aisec collect` and `aisec doctor` fail, the report of
the cycle lists it, and one notification is sent. A host package built for a module stream (`nodejs`,
`postgresql`, `php`... on release 8 and 9) is compared with the advisories of its own stream only: on Oracle
Linux such packages were left out, and on AlmaLinux, Rocky Linux and Red Hat they were told the advisories of
every stream of their module (35 vulnerabilities and a build of another stream for one real nodejs:20 build,
6 and the right build now). The comparison of Alpine versions is checked against apk itself in the CI, and the
container image can carry TruffleHog and Kubescape behind build arguments that are off by default.

### Added

- The container image can carry TruffleHog and Kubescape: `--build-arg WITH_TRUFFLEHOG=1` and
  `WITH_KUBESCAPE=1`, both off by default, so the published image is unchanged. Each is pinned by version and
  SHA-256 for amd64 and arm64 and follows the weekly check of pinned tools. Until now the `scan-secrets` and
  `scan-kubescape` collectors could be scheduled on an image that had neither tool. (#330)

- Host packages of a module stream (Oracle Linux 8 and 9: `nodejs`, `postgresql`, `php`... as modules) are now
  compared with the security advisories of their own stream, instead of being counted and left out.
  `aisec recon host` asks rpm which module and stream each installed package was built for (one more read-only
  query: the names and rpm's modularity label), and the advisories of a repository are read for those streams
  only. Checked on Oracle's own Node.js 20 image for Oracle Linux 8, read with rpm: its build of September
  2024 gets the five advisories of the stream 20 and the build to install (the one today's image has), and
  none of the newer builds the repository ships for the streams 22, 24 and 26; today's image gets nothing. A
  host that does not say the stream of its packages is treated as before. (#284)

### Changed

- The comparison of Alpine package versions is now checked against apk itself, as rpm's and dpkg's are against
  their tools: the CI asks `apk version -t` and `apk version -c` of the official Alpine image (pinned by digest,
  run without network) for 700 comparisons and the validity of 338 strings, among them the versions of a real
  Alpine host, and compares each answer with aisec's. Until now it was written from Alpine's specification and
  checked against apk-tools' test data only. (#286)

### Fixed

- Host packages of a module stream on AlmaLinux, Rocky Linux and Red Hat Enterprise Linux (looked up in OSV)
  were told the advisories of every stream of their module: OSV answers that way, and only the title of an
  advisory names its stream. For the nodejs:20 build AlmaLinux 8.9 shipped, 35 vulnerabilities were reported
  and a build of the stream 26 was proposed as the fix. Such a package now gets the advisories whose title
  names its own stream (6, and a build of the stream 20), read from rpm by `aisec recon host`. An advisory of a
  module whose title names no stream is left out and counted; on a host that does not say the stream of its
  packages, they are no longer asked, and counted. (#284)
- The always-on mode: a scheduled collector that failed was only a line in the log. With a collector whose
  program is missing (the container image has neither TruffleHog nor Kubescape unless built with them),
  `aisec watch` logged a warning at each cycle, `aisec collect` printed the error and exited 0, and
  `aisec doctor` listed the program as optional and exited 0. Nothing said that what the collector covers was
  not tested. Now `aisec collect` exits 2 when a collector it ran failed, the report of each cycle lists the
  collectors that did not run (since when, how many times in a row, the error), one notification is sent when
  a collector starts failing, and `aisec doctor --config` marks a program that a configured collector needs as
  required and exits 1 when it is missing. (#343)
- `aisec fuzz api`: requests that got no answer were counted as tried. Against an address where nothing
  listens, the command printed "269 requests, 0 findings" and exited 0, `--fail-on-vuln` included. A run in
  which no request got an answer (or whose specification has no operation) is now a finding
  `not-tested:api-fuzz` (severity info), said on the error output with the first error, and exit 2. When only
  some requests got no answer, their number is printed and the result stands for the others. Configured API
  campaigns return the same finding. (#340)

## v0.4.11 - 2026-12-22 - Nothing tried is not a pass: garak scans that did not finish, and selections that select nothing

Helm chart 0.3.11 (appVersion 0.4.11).

Two more ways in which a fuzzing command could exit 0 without having tried anything, after the one fixed for
PyRIT in v0.4.10. With no target listening, `aisec fuzz garak` printed "0 findings" and passed: garak had
stopped, and its exit code was ignored. With a typo in a category name, `aisec fuzz llm` and
`aisec fuzz promptfoo` selected no attack case, ran nothing and passed, against the vulnerable lab agent too.
Both were measured with the real tools before and after. The `fuzz` commands now share three exit codes: 0 every
selected attack ran and none succeeded, 1 one succeeded and `--fail-on-vuln` is set, 2 nothing was tested, or
not everything.

### Fixed

- A category that does not exist selected nothing, and the fuzzers passed with nothing tested. With a typo in
  `--category`, `aisec fuzz llm` ran 0 attempts against the vulnerable lab agent and exited 0, and
  `aisec fuzz promptfoo` built a suite of 0 tests, which promptfoo passed. An unknown `--objective-id` made
  `aisec fuzz pyrit` run every default objective instead. An unknown category, case id, language, mutator or
  objective is now refused with the valid names, a selection that leaves no attack case is refused, and an
  empty list of objectives is no longer replaced by the default ones. These, and a garak probe that does not
  exist, exit 2 with a message (the last two were a traceback and exit 1, the code of "vulnerable"). Configured
  campaigns fail the same way instead of running empty. (#337)

- `aisec fuzz garak`: a scan that garak could not finish was counted as a target that resisted. With no target
  listening, garak stops and exits 1; aisec ignored that exit code as soon as a report file existed, and garak
  creates the file when it starts. The command printed "0 findings" and exited 0, `--fail-on-vuln` included,
  which is how the CI itself uses it as a gate. A report without garak's `completion` entry is now a run that
  did not finish: a finding `not-tested:garak-run` (severity info), what garak said on the error output (it is
  now kept in `garak.log`), and exit 2. What a partial run did find is still reported. Measured with the real
  garak 0.18.0. (#336)

## v0.4.10 - 2026-12-22 - A PyRIT campaign that could not run is no longer a pass; PyRIT, TruffleHog and Kubescape run for real in the CI

Helm chart 0.3.10 (appVersion 0.4.10).

`aisec fuzz pyrit` printed "0 findings" and exited 0 when no attack could be run, for instance with no attacker
model listening: nothing had been tried, and it read as a target that resisted. Each such attack is now reported
as not tested and the command exits 2. It was found by running real PyRIT campaigns, which no test did: the
CI now runs them against the lab agents with a scripted attacker in place of a model, and runs
`aisec scan secrets` and `aisec scan kubescape` with the real TruffleHog and Kubescape. With these, each scanner
that aisec runs (Semgrep, Trivy, nuclei, ZAP, TruffleHog, Kubescape, Kyverno, Cloud Custodian, garak, promptfoo
and PyRIT) is run for real by a CI job, at a pinned version. What needs a local model or a cloud account is not.

### Fixed

- `aisec fuzz pyrit`: an attack that could not be run was counted as resisted. With no attacker model listening,
  or one that does not answer in the format PyRIT expects, every attack ended in an error, and the command
  printed "0 findings" and exited 0, `--fail-on-vuln` included: a campaign in which nothing was tried read as a
  target that resisted everything. Each such attack is now a finding `not-tested:<objective>` (severity info,
  with PyRIT's reason), listed on the error output, and the command exits 2. Scheduled campaigns return the same
  findings. Seen by running the real PyRIT 1.2.1 against the lab. (#332)

### Changed

- The PyRIT driver runs against the PyRIT it pins, in the CI: real campaigns against the lab agents with a
  scripted attacker in place of a model (the objective reached on the vulnerable agent, not on the hardened
  one, and two campaigns that cannot be run). It had never been run by a test, and its imports of PyRIT are
  inside a function, so nothing even loaded the package. PyRIT's version is now followed by the weekly check
  of pinned tools. (#331)
- `aisec scan secrets` and `aisec scan kubescape` are run with the real TruffleHog (3.100.2) and Kubescape
  (4.0.23) on each pull request: a repository built by the test, whose history holds a made-up token, and the
  lab API server. Both tools are pinned by version and SHA-256, and the weekly check of pinned tools now
  proposes their new releases. Nothing had to be fixed: both commands worked with the latest releases; what was
  missing is that a release changing their output would have been seen by nobody. (#328)

## v0.4.9 - 2026-12-22 - Two fixes for published versions, found by running the real tools: nuclei and older Kyverno

Helm chart 0.3.9 (appVersion 0.4.9).

Both fixes were found by running the real software where only recorded outputs had been used. A nuclei scan
that found exactly one thing was not read, and its finding was lost. With a Kyverno CLI of 1.17 to 1.19, the
legacy policy read as full of gaps since v0.4.7, or its report was not read at all. The CI now has what would
have caught them: a fourth live cluster, on Kyverno 1.19 with the legacy `ClusterPolicy`, and the six tests
that were skipped in every job (aisec's own Semgrep, Trivy and nuclei commands with the real tools, and the
input guard's classifier with its model) run in one. A test skipped in the full run for a reason that is not
declared now fails the job.

### Added

- A kind cluster where Kyverno 1.19.2 runs, in the CI, next to the one on 1.20.0: what aisec says of a cluster
  that still runs the legacy `ClusterPolicy` had only been written from the CLI and from Kyverno 1.20. On it the
  policy is accepted, the 28 shapes the API server lets through are refused by their rule (the generated
  `autogen-` rule for a deployment), `aisec recon k8s` with the CLI of that release counts as protected
  exactly the namespaces where a dry run of an escape pod is refused, a policy set to fail open is reported
  (`validate.kyverno.svc-ignore`), and the `ValidatingPolicy` form is enforced by that Kyverno too. Nothing in
  the collector had to change. (#321)

### Changed

- Tests that ran in no CI job now run in one. Six tests were skipped everywhere: `aisec scan sast` with the real
  Semgrep (PHP and LLM profiles), `aisec scan trivy` and the SBOM of an image with the real Trivy,
  `aisec scan nuclei` on the web lab with the real nuclei, and the input guard's classifier with its model. One
  had been failing unseen (it expected 8 PHP rules, the profile has 12; its expectations are now read from the
  annotations of the rule file) and one found the nuclei defect below. In the CI's full run, a test skipped for
  a reason that `tests/conftest.py` does not declare now fails the job; the self-test against a local model is
  the one declared as run by no job. (#323)

### Fixed

- A nuclei scan that finds exactly one thing was not read: nuclei writes one result per line, a file with one
  line is read as one JSON object, and the parser only recognised a list. The file was refused ("unrecognized
  scanner output format") and its finding lost. Seen with the real nuclei 3.11.1 on a site with a single
  exposure; two results or more were read correctly. (#324)
- `aisec fuzz k8s` and `aisec recon k8s` with a Kyverno CLI of 1.17 to 1.19, found by running the two policy
  files of this repository with six CLIs (1.15.2, 1.16.4, 1.17.2, 1.18.2, 1.19.2, 1.20.0). Three defects: the
  1.19 CLI prints a deprecation warning before its report when it is given a `ClusterPolicy`, and the report was
  then not read (an error instead of an answer); the rule Kyverno generates for a controller from a
  `ClusterPolicy` (`autogen-<rule>`) was not counted for its control since v0.4.7, so 15 of the 31 shapes read
  as gaps for a policy that blocks them all; and a `ValidatingPolicy` was refused with a CLI of 1.17 to 1.19,
  which runs it. The limits are now the ones observed: `ValidatingPolicy` from 1.17, `ClusterPolicy` until
  1.19. (#320)

## v0.4.8 - 2026-12-22 - Ubuntu Pro read on the host, admission policies that fail open or are not evaluated, GCP policy order

Helm chart 0.3.8 (appVersion 0.4.8).

Four places where the tool said "not read" or took an order it could not justify now have an answer. An Ubuntu
host says whether Ubuntu Pro is attached, and the fixes published for it are either ordinary fixes to install or
come with what is missing. Kyverno policies that reject and are set to fail open are reported, as Gatekeeper's
webhook already was, and Kubernetes' own admission policies, whose rules aisec does not evaluate, are named with
the namespaces they apply to instead of being ignored. Several hierarchical firewall policies of a GCP network
are evaluated in Google's order, organization first, each tied to its node by its short name. The validation of
paths on the labs makes its dry run with the groups a service account really has, and the CI now compares, on
live clusters where Kyverno and Gatekeeper run, what `aisec recon k8s` says of every namespace with what the
cluster answers.

### Added

- `aisec recon host` reads whether an Ubuntu host has **Ubuntu Pro** attached, from Canonical's own client (two
  local calls, no root, no network), and `aisec research versions` follows it: with a valid subscription and
  both Expanded Security Maintenance services enabled, the fixes published for Ubuntu Pro are ordinary fixes to
  install; otherwise the finding says what is missing (no subscription, a contract that is no longer valid,
  `esm-apps` or `esm-infra` not enabled). Before, each finding ended with "Whether this host has Ubuntu Pro is
  not read". Only attached or not, valid or not, and the two services are kept. (#297)
- `aisec recon k8s`: Kyverno policies that reject and are set to `failurePolicy: Ignore` are a finding,
  `k8s-kyverno-fails-open` (MEDIUM), as Gatekeeper's webhook is since v0.4.7: when Kyverno does not answer, the
  API server admits what they reject. Which policies are concerned is read on each policy, and confirmed by a
  webhook of Kyverno with `failurePolicy: Ignore` in the cluster. The namespaces stay counted as protected. (#314)
- `aisec recon k8s` lists the admission policies of Kubernetes itself (`ValidatingAdmissionPolicy` bindings that
  deny and apply to pods) and says where they apply. Their CEL rules are not evaluated, so nothing is counted as
  protected on their account: the output tells that `create pods -> node` is an upper bound in those
  namespaces. Before, nothing mentioned them. The Helm chart's role reads them. (#315)

### Changed

- `aisec recon gcp`: several hierarchical firewall policies are evaluated in Google's order, the organization's
  first and then the folders top down, where they were taken in the order the API returned them (with a note
  that Google does not document that order). The policy associated to each node above the project is listed,
  and tied to the effective policy by its short name, which both give. When the associations may not be read
  or a policy cannot be tied to one node, the order stays the API's and the output says why. (#277)

### Fixed

- `aisec paths --validate` (labs only): the server-side dry run of an escape pod, made as a service account, did
  not carry the group of its namespace. The request named one group, which replaces the ones the API server
  gives an impersonated service account by itself; a right or an exemption that comes through
  `system:serviceaccounts:<namespace>` was not seen, and a move that works could be reported as rejected. No
  group is sent any more. The CI now also compares, on the kind clusters where Kyverno and Gatekeeper run, what
  `aisec recon k8s` says of every namespace with what such a dry run answers. (#312)

## v0.4.7 - 2026-12-22 - Kyverno 1.20 and Gatekeeper: what admission control really protects, checked on live clusters

Helm chart 0.3.7 (appVersion 0.4.7).

This release is about what admission control really protects on a cluster. Kyverno 1.20 no longer runs the
policy type this repository shipped: the policies are now `ValidatingPolicy` objects, proven equivalent to the
previous form, and `aisec recon k8s` reads both types. Two defects that made the tool hide a path are fixed:
once Kyverno's policies or Gatekeeper's constraints rejected escape pods, every namespace read as protected,
including those the engine is never asked about (`kube-system` with Kyverno's default configuration, a
namespace Gatekeeper is told to ignore). The namespaces, the identities and the settings each engine leaves out
are now read from the cluster, with the engine's own matching rules, and what is not applied is reported as
findings. All of it is checked in CI on kind clusters where Kyverno 1.20.0 and Gatekeeper 3.24.0 run: pods are
created for real, and what the tool says is compared with what the cluster does. Also: Ubuntu fixes published
for Ubuntu Pro only, a kubeconfig that does not check who the API server is, and the weekly update of the
pinned tools, which now delivers.

### Added

- `aisec research versions`: Ubuntu fixes that are **published for Ubuntu Pro (ESM) only**. An Ubuntu LTS host
  is now asked under the release name and under its Ubuntu Pro name in OSV; a fix that only exists under the
  second is counted apart, and the finding says it takes an Ubuntu Pro subscription or a release still in
  standard support. Before, a release past its standard support read as up to date: on the current Ubuntu
  18.04 image, 0 packages with a fix to install, now 21 (94 fixes); on 16.04, 0, now 30. (#296)

- `aisec recon k8s`: the policy types of Kyverno 1.20 and later (`ValidatingPolicy`,
  `NamespacedValidatingPolicy`) are read and evaluated; before, a cluster protected by them read as having no
  Kyverno policy. The version of the Kyverno that runs in the cluster is read too (`kyverno_version`), and
  `kyverno.io` policies found on a cluster that runs Kyverno 1.20 or later are said to stop nothing instead
  of being counted as protection, whatever their mode. When the version cannot be read, or when the installed
  CLI does not run one of the two policy types, the output says so. The Helm chart's read-only role covers
  the new API group. (#299)
- `aisec recon k8s`: admission control that is not applied becomes **findings**, where it was a line printed
  by the command: `k8s-kyverno-policies-not-run` (`kyverno.io` policies on Kyverno 1.20 or later; HIGH when some
  were in Enforce mode), `k8s-kyverno-webhook-missing` and `k8s-gatekeeper-webhook-missing` (policies or
  constraints that no webhook calls), `k8s-kyverno-audit-only` (LOW). The objects are named, the catalog has
  the fix, and an inventory written by an earlier version gives none of them. (#301)

- CI: the Kyverno policies are applied to a kind cluster where Kyverno runs, and its admission controller
  answers instead of the CLI: every risky shape of the fuzzer is created for real and must be refused with its
  control named, the compliant pod must come in, a privileged pod must come in where Kyverno does not look
  (`kube-system`, `kube-public`, `kube-node-lease`), and `aisec recon k8s` must count as protected what the
  cluster protects. (#302)

- Attack graph: a service account **Kyverno does not check** keeps its move to the node in a namespace that
  Kyverno alone protects. Before any policy, Kyverno lets through the requests of the identities its
  configuration excludes (`excludeGroups`, `excludeUsernames`, `excludeRoles`, `excludeClusterRoles`); the
  namespace read as protected from everyone. The edge names the key and the pattern, and the matching follows
  Kyverno's source (wildcards, `!` inclusions, which bindings give a request its roles). (#304)

- `aisec recon k8s` says when the identity of the API server is not checked. With `insecure-skip-tls-verify` in
  the kubeconfig (or an `http://` server) it did what kubectl does, silently. The inventory now records it and
  it is a finding, `k8s-api-certificate-not-verified`: HIGH when a bearer token goes to whoever answers, MEDIUM
  with a client certificate. The behaviour itself is unchanged: the kubeconfig is the user's. (#306)

### Changed

- **The Kyverno policies are `ValidatingPolicy` objects** (`policies.kyverno.io/v1`), one per control, with the
  names and messages of the ten rules they replace. Kyverno deprecated `kyverno.io` `ClusterPolicy` in 1.19 and
  no longer runs it from 1.20, so the previous file stopped nothing on a current Kyverno. The two forms were
  compared before the switch, each with a CLI that runs it (1.15.2 and 1.20.0): on 173 generated pods and 41
  deployments, no resource is decided differently, control by control. The previous form stays, frozen, in
  `policies/kubernetes/legacy/` for clusters on Kyverno 1.19 and older. The CI moves to the Kyverno CLI 1.20.0
  and the hold on that update is lifted. `aisec fuzz k8s` needs a CLI of 1.20 or later and refuses to answer
  with one that does not run the policy type of the file (its answer would read as 31 gaps). (#299)
- uv 0.14.0 (from 0.11.32) in the workflows, the action and the two images: the first update delivered by the
  pinned tools job. The uv of the pinned tools workflow itself was not in the script's table and now moves with
  the others. The same delivery proposed Kyverno 1.20.0, which is **not** taken: it no longer runs
  `kyverno.io` `ClusterPolicy`, the type of the policies of this repository (tried with the CLI before taking
  it). The pin is held below 1.20 with that reason until the policies are migrated (#299). (#298)
- The CI lints with ruff 0.17.8 (from 0.8.4): the update the pinned tools job had found and could not deliver.
  One import moved (`tomllib` is part of the standard library). (#294)

### Fixed

- `aisec recon k8s` counted a namespace as protected by **Gatekeeper** when deny constraints matched it, without
  looking at whether Gatekeeper is asked about its pods. A namespace that carries the label
  `admission.gatekeeper.sh/ignore`, or that Gatekeeper's `Config` resource excludes from the webhook, is not:
  it is no longer counted as protected, and the output names it with the reason. The webhook's
  `namespaceSelector` is read from the cluster, the `Config` resource from Gatekeeper's namespace (the chart's
  role gets that one object), with Gatekeeper's own wildcards. New finding `k8s-gatekeeper-fails-open`
  (MEDIUM): Gatekeeper installs its webhook with `failurePolicy: Ignore`, so what its constraints reject is
  admitted when it does not answer. Checked in CI on a kind cluster where Gatekeeper 3.24.0 runs. (#308)
- `aisec recon k8s` counted **every** namespace as protected once the cluster's Kyverno policies rejected escape
  pods, `kube-system` included, and removed the move `create pods -> node` there. Kyverno does not see those pods:
  by default its webhook is not called for `kube-system` and its own namespace, and its resource filters leave
  out `kube-public` and `kube-node-lease` (its install manifest and documentation). The namespaces the webhook is
  called for are now read from the webhook itself, the resource filters from Kyverno's ConfigMap, with Kyverno's
  own matching rules; a namespace it leaves out is not counted as protected, and the output names it with the
  reason. A filter that names pods of a namespace counts for the whole namespace. When the ConfigMap cannot be
  read, the default filters are assumed and said. The Helm chart's role gets that one ConfigMap, by name.
  Checked on a cluster where Kyverno 1.20.0 runs: with the policies set to reject, the same privileged pod is
  refused in `default` and admitted in `kube-system`, `kube-public` and `kube-node-lease`. (#303)
- The weekly update of the pinned scanners was never delivered: the job pushed a branch that changes workflow
  files, which the token of a job may not do, so its first scheduled run failed and no issue was opened. The
  update now comes as a patch, in an issue labelled `dependencies` and as an artifact of the run, and the job
  no longer has write access to the repository. (#293)

## v0.4.6 - 2026-12-22 - host packages of Amazon Linux, Oracle Linux, Fedora and SUSE Micro, delegated Graph permissions

Helm chart 0.3.6 (appVersion 0.4.6).

Host packages are now looked up for the distributions OSV does not have: Amazon Linux 2 and 2023, Oracle Linux 7
to 10 and Fedora, from the security advisories of their own repositories, and for SUSE Linux Micro 6 and SUSE
Linux Enterprise Micro 5. A repository that is no longer fed is reported instead of reading as "nothing
pending", and a Red Hat host says by itself whether it is held on an extended support stream. Two wrong
proposals found on real package sets are fixed: the version named for a fix was not always the highest one, and
a host could be told to update a package it already has. On the cloud side, GCP firewall rules with secure tag
targets are decided, and Azure applications that may act on Microsoft Graph on behalf of every user are
reported. Every lookup was checked on real package sets read from the vendors' public images.

### Added

- `aisec recon gcp`: firewall policy rules with **secure tag targets** are decided instead of being left aside.
  The tags of an instance are not read: Google is asked which rules apply to each exposed instance
  (`instances.getEffectiveFirewalls`), and a tagged rule is applied to the instances it came back for. (#268)
- `aisec research versions`: host packages of **Amazon Linux 2023 and Oracle Linux 8, 9 and 10**, which OSV does
  not have. Their own security advisories are read from their public repositories (`repodata/updateinfo.xml`,
  SHA-256 checked against the repository index), kept in the cache and compared with the installed packages on
  this machine: nothing about the host is sent. Packages of a module stream are not compared (which stream is
  enabled is not in a package list) and are counted. On real images: Amazon Linux 2023 of October 2024, 30 of 78
  source packages with a fix, the current image none; Oracle Linux 8.6, 53 of 137, 8.10 none. (#278)

- `aisec recon host`: a Red Hat host says whether it is **held on an extended support stream** (EUS, E4S, AUS,
  TUS...). The names of its enabled repositories are read (the section names and `enabled` lines of the `.repo`
  files, nothing else), the stream is written in the inventory, and `aisec research versions` then reads that
  stream without `--stream`. The standard and an extended stream enabled together is reported as not decided.
  Only the stream is kept. (#280)

- `aisec research versions`: host packages of **Amazon Linux 2, Oracle Linux 7 and Fedora**, read from the
  security advisories of their own repositories like Amazon Linux 2023 and Oracle Linux 8 to 10. Fedora's are
  compressed with zstd (Python 3.14 reads it; the `zstandard` package is installed for 3.11 to 3.13). CentOS
  Stream publishes no advisories in its repositories, and the output says so. On real images: Amazon Linux 2 of
  December 2020, 42 of 83 source packages with a fix; Oracle Linux 7.6, 35 of 151; a Fedora 43 compose of July
  2025, 26 of 102; the current images, none. (#285)
- New finding `host-advisories-stopped` (medium): the repository of the host's release has had no security
  advisory for more than 180 days (Oracle Linux 7: since 2024-12-23), so "nothing pending" only means nothing was
  published. The date of the latest advisory read is in the output for every such host. (#285)

- `aisec research versions`: host packages of **SUSE Linux Micro 6.0 and 6.1 and SUSE Linux Enterprise Micro
  5.x**, under the product's own name in OSV. Checked on the oldest and the latest of SUSE's public images: 67
  of 175, 26 of 173 and 72 of 172 source packages with a fix, then none. Only identities seen on a real image
  are looked up (`sl-micro`, `sle-micro-rancher`); the others still say why. (#279)

- `aisec recon azure`: **delegated permissions on Microsoft Graph**. The grants are listed once, and an
  application that an administrator allowed to use a high-impact permission on behalf of every user of the
  tenant is reported (`azure-graph-delegated-permission-tenant-wide`: medium for the permissions Microsoft puts
  a caution on, low for the others). It is a finding and not a move: what the application can do depends on
  who signs in to it, which is not read. Grants for single users are counted. (#281)

### Fixed

- The version proposed for a host package ("Update libxml2 to ... or later") is now the highest of its fixes.
  It was chosen with a key on the first four numbers of a version, which sees two distribution builds
  (`...el9_9.1` and `...el9_9.2`, `-r16` and `-r21`) as equal and kept the first one met: 2 of 44 packages on
  the rpm fixtures and 1 of 3 on the Alpine one were proposed a lower fix (busybox `1.36.1-r16` while `-r21`
  exists). Versions are now compared the way the package manager compares them: rpm and dpkg (checked against
  the tools themselves) and apk (from Alpine's specification, in agreement with the comparisons of apk-tools'
  own test data). The findings themselves were not affected. (#283)
- A host was told to update a package it already has when the epoch of its source package was not known.
  rpm records the source rpm of an installed binary without an epoch; it was taken from a binary of the same
  version, and counted as 0 when there was none (`lvm2`, of which a minimal system only has `device-mapper`,
  version 1.02, epoch 8). Such a source is no longer asked by its own name: its installed binaries are, with
  their exact version, and the output counts them. Found on the current AlmaLinux 8 image, which was proposed
  `lvm2 8:2.03.14-3.el8` while it has `2.03.14-15.el8_10.3`; six of the forty real package lists read so far
  had such a source. (#289)

## v0.4.5 - 2026-12-22 - SLES 12 and 16, extended support streams, eligible directory roles, peered networks

Helm chart 0.3.5 (appVersion 0.4.5).

Host packages now cover SUSE Linux Enterprise Server 12 SP5 and 16, and a Red Hat host held on an extended
support stream can be declared so that its own fixes are looked up. On Azure, a user who is eligible for a
directory role is one activation away from it, a private endpoint is reached from a peered network, and the
security groups behind an application gateway are read. The package lookups were checked on real package sets
read from the vendors' public images.

### Added

- `aisec research versions`: host packages of **SLES 16** and **SLES 12 SP5**. Release 16 is one name at the
  host's own minor release; 12 SP5 is filed under the product and its extensions, with the fixes published
  since the end of its general support counted apart. Checked on four real package sets from SUSE's public
  images: on the current SLES 12 SP5 image every pending fix needs the long-term support. (#265)
- `aisec recon azure`: **eligible directory roles** (Privileged Identity Management for Microsoft Entra roles). A
  user who is eligible for Global Administrator and activates it without an approval is one step from the role,
  then from every subscription; the same for the other directory roles the graph reads. With an approval, no
  move. The two requests are in the Graph extract, which now describes a nested expansion. (#269)
- `aisec research versions --stream eus` (or `e4s`, `aus`, `tus`, `eus-long-life`; also `"stream"` in a host
  inventory): a Red Hat host held on an **extended support stream** is looked up in that stream of its own minor
  release instead of the standard one. On the packages of Red Hat's UBI 9.4 image, the extended stream has a fix
  for 24 source packages at `el9_4` builds; the standard stream proposes 48, at builds such a host does not
  get. (#266)
- `aisec recon azure`: a private endpoint is reached from a **peered virtual network** too. The peerings are read
  with the networks: a machine whose network has a connected peering with the endpoint's network counts as
  inside, one hop only. And behind an **application gateway**, the machine's own security groups are now read
  for the gateway's subnet: a deny rule that matches it first means the application is not published. (#263)

## v0.4.4 - 2026-12-22 - Graph application permissions, named locations, eligible roles, GCP regional firewall policies, RHEL 10

Helm chart 0.3.4 (appVersion 0.4.4).

Five more things the graphs and the package lookup used to leave out. Azure: a workload that can make itself an
administrator of the directory through a Microsoft Graph permission, a user who activates an eligible role by
themselves, and Conditional Access policies on named locations, which are now decided. GCP: the regional firewall
policies, with the order of evaluation Google numbers; the order used in v0.4.3 left the regional system
policies out. Red Hat Enterprise Linux 10 packages, checked on two real package sets. Each rule was read on the
vendor's documentation first; where a rule is a reading of it and not the vendor's own sentence, the docs say so.

### Added

- `aisec recon azure`: **application permissions on Microsoft Graph**. A workload with
  `RoleManagement.ReadWrite.Directory` or `AppRoleAssignment.ReadWrite.All` can make itself an administrator of
  the directory without holding any directory role, and one with `Application.ReadWrite.All` signs in as the
  other applications: these are now moves of the graph and a finding (`azure-graph-permission-escalation`).
  Who holds them is read in one request on the Microsoft Graph service principal of the tenant, so a tool nobody
  remembers or a managed identity without an Azure role is found too. Broad write permissions are a finding
  without a move (`azure-graph-permission-broad`); a group that is not role-assignable is reached when the
  workload may add itself to it. Each move is backed by Microsoft's own caution, quoted on the ticket. (#257)
- `aisec research versions`: host packages of **Red Hat Enterprise Linux 10**. Red Hat files release 10 per
  minor release and without a repository, unlike releases 8 and 9: every minor release is asked, the ones after
  the host's own included. Checked on two real package sets (UBI 10.0: 43 of 120 source packages with a fix,
  at the versions the current image has; the current UBI 10 image: one fix pending). (#262)
- `aisec recon azure`: **Conditional Access policies on named locations** are decided instead of being listed as
  not decided. A location made of address ranges is one the attacker is outside of; a country looked up by IP
  address is one they choose, so a policy that leaves it out closes nothing. Only what a location is is kept
  (how many ranges or countries), never its addresses or its name. A country looked up by GPS stays named and
  not decided. (#259)
- `aisec recon gcp`: **regional firewall policies**. They are read with the method Google's reference names
  for them, for each region where the project has an instance, and applied where Google's numbered order of
  evaluation places them: the regional system policies right after the hierarchical ones, the regional network
  policies after the global ones. The region of an instance is the one of its subnetwork, not a guess from the
  name of its zone. (#260)
- `aisec recon azure`: **eligible role assignments** (Privileged Identity Management). A user who is eligible for
  a role and activates it without an approval is one step from it: the move says what activation asks for. An
  eligibility that needs an approval is not a move; one held by a group or a workload is listed, not followed.
  New finding `azure-eligible-role-self-activated` for a role that assigns roles. The two operations are in the
  contract extract, whose reader now follows the kinds of a polymorphic type. (#258)

## v0.4.3 - 2026-12-22 - GCP firewall policies and group members, Azure application gateways

Helm chart 0.3.3 (appVersion 0.4.3).

Three more things the cloud graphs used to leave out. GCP: what the internet reaches now follows Google's order
of evaluation through hierarchical and network firewall policies, and a role given to a group reaches its
members. Azure: a machine that only an application gateway publishes is a way in to its web application. Each
rule was read on the vendor's documentation first, and what cannot be decided from an inventory is listed, not
guessed.

### Added

- `aisec recon gcp`: **hierarchical and network firewall policies**. The firewall policies that apply to each
  network are read (`compute.networks.getEffectiveFirewalls`) and what the internet reaches follows Google's
  order of evaluation: hierarchical policies, VPC rules and global network policies (in the network's
  enforcement order), implied deny. A hierarchical deny removes the way in a VPC rule gave; a hierarchical allow
  adds one. Rules that cannot be decided from the inventory (secure tags, combined source parameters) are left
  aside and listed (`gcp-firewall-policy-not-decided`). (#246)
- `aisec recon azure`: **application gateways**. A machine behind a listener on a public frontend is a way in
  to its web application: the move names the gateway, the listener port and the backend port, and says when a
  web application firewall is in front. What filters the clients is the security group of the gateway's subnet,
  not the machine's own: the gateway opens its own connection to the backend. (#249)
- `aisec recon gcp`: **who is in a group**. The direct members of the groups the bindings and the deny policies
  name are read through the Cloud Identity API; a user or a service account that is a member reaches the group,
  and so what the group holds, at cost 0. A nested group is listed and not followed; a group that cannot be read
  is listed (`gcp-group-members-not-read`) and nobody is put in it by guesswork. A deny rule whose exceptions
  name a group is decided for the members read in full. (#247)

## v0.4.2 - 2026-12-22 - Conditional Access, cloud firewalls and load balancers, GCP conditions, RHEL and SUSE packages

Helm chart 0.3.2 (appVersion 0.4.2).

The cloud graphs decide more of what used to be left out, each rule read on the vendor's documentation first.
Azure: Conditional Access for the accounts without a second factor (a policy that requires multifactor
authentication does not stop an account that has no method, unless the registration of one is protected too),
group members, the networks a closed storage account or key vault lets in, and public load balancers in front of
machines that have no public address. GCP: IAM conditions on a resource's name, type or service. Host packages:
openSUSE Leap, Red Hat Enterprise Linux 8 and 9, SUSE Linux Enterprise Server 15, checked on the vendors' public
images.

### Added

- `aisec recon azure`: **public load balancers**. A machine or a scale set without a public address of its own
  is now a way in when a load-balancing rule, an inbound NAT rule or an inbound NAT pool of a public load balancer
  sends traffic to it and its security groups let the internet reach the backend port (a Standard load balancer
  is closed unless a security group allows the traffic; floating IP and "any port" rules are handled). AKS node
  pools and most production scale sets are in that case. (#245)
- `aisec recon gcp`: **IAM conditions on a resource's name, type or service** are decided for each bucket and
  each secret, instead of being left out. A binding counts for the resources its condition holds for; when it
  holds for a part of their objects only (a longer prefix, one exact name) the move says so; a prefix without
  its final slash also covers every bucket whose name begins the same way, as Google warns. What is still not
  decided (the time of day, tags, `extract`, other kinds of resources) is listed as before. (#240)
- `aisec recon azure`: **which networks a closed storage account or key vault lets in**. The subnets of its
  virtual network rules, its address ranges and its approved private endpoints (with the subnet each sits in:
  `PrivateEndpoints_ListBySubscription`) are read. A machine that is inside and carries an identity with access
  reaches the resource at the cost of an open one, in a move that names how it is inside; a principal elsewhere
  keeps the higher cost, and the move says what the resource lets in; a resource that lets no network in is no
  longer a target. (#239)
- `aisec recon azure`: **Conditional Access**, for the accounts without a second factor. The policies are read
  through Microsoft Graph (with security defaults, the members of the groups and the holders of the directory
  roles they name) and decided per account: a policy that requires multifactor authentication does not stop an
  account that has no method, because Microsoft then asks whoever signs in to register one; the way in is closed
  when an enforced policy also protects the registration of security information, or when a policy blocks or
  asks for a managed device. A policy in report-only mode does not count, and the move says which one is waiting.
  Policies that cannot be decided are named (`azure-conditional-access-not-decided`) and close nothing;
  `azure-conditional-access-not-read` when Graph refuses them. (#238)
- Host packages of **Red Hat Enterprise Linux 8 and 9** and of **SUSE Linux Enterprise Server 15**. Red Hat
  files its advisories per repository and SUSE per module, which a package list does not give: every repository
  or module of the release is asked (the names come from OSV's own export) and the answers are counted together.
  Red Hat: the standard stream is assumed and each finding says so. SLES: fixes filed for the long-term support
  of a service pack only are counted apart, and the finding says what a host without that subscription has to
  do. Checked on Red Hat's UBI 9.3, 9 and 8 images and on SUSE's SLE BCI 15 SP6 image. (#243)
- `aisec recon azure`: **what a group holds, its members hold**. The members of the groups the graph names are
  read through Microsoft Graph (`groups/{id}/transitiveMembers`, nested groups flattened, asked without query
  options, up to 500 members per group); each member reaches the group at cost 0, member users are named and
  looked up in the authentication methods report, and `azure-user-no-mfa` counts the roles held through groups.
  A group that cannot be read, or only in part, is listed (`azure-group-members-not-read`). (#237)
- Host packages of **openSUSE Leap** (`openSUSE:Leap <version>` in OSV, advisories by source package). The
  distribution gives no severity there, so the packages with a fix to install come as one finding that says so.
  Checked live on the current Leap 15.6 image and on packages of its release repository. A distribution that is
  not looked up now says why (Amazon Linux, Oracle Linux, CentOS and Fedora have no advisories in OSV). (#241)

## v0.4.1 - 2026-12-22 - NVD lookups, Microsoft Entra ID, Azure scale sets, GCP inheritance, rpm packages

Helm chart 0.3.1 (appVersion 0.4.1).

The universal scan reaches further: server software without an OSV package and versions read from banners are
looked up in the NVD, and the packages of Rocky Linux and AlmaLinux hosts in OSV. The cloud graphs follow what
applies from outside a project or a subscription: roles inherited from GCP folders and organizations, deny
policies, Microsoft Entra ID applications, owners and directory roles, users without a second factor. KubeHound's
moves can be laid over the Kubernetes graph.

### Added

- `aisec research versions --nvd` (and `nvd: true` on the `version-match` collector): server software that has no
  package in OSV is looked up in the NVD by CPE name, from the tag of its official image: nginx, Apache httpd,
  HAProxy, Redis, Memcached, PostgreSQL, MariaDB, MySQL, MongoDB, BusyBox, Python and PHP (each CPE checked
  against the NVD API with an old version). One finding per product version with the fixed version when the NVD
  gives one; requests are spaced for the NVD's rate limit and cached for a day; a CVE filed against every version
  without a bound is left out and counted. Without the flag these products are listed as known to the NVD only.
  Tests replay NVD answers recorded on 2026-12-22. (#224)
- `aisec paths --kubehound <export>` and `aisec export bloodhound --kubehound <export>`: KubeHound's moves laid
  over aisec's graph of the same cluster, between the nodes both tools know. A move both found keeps aisec's
  technique and fix and is marked with KubeHound's attack names; a path whose every move inside the cluster
  KubeHound found too is said so (and tagged `confirmed-by-kubehound` as a finding); a move only KubeHound found
  becomes an edge that says where it comes from. On the kind lab cluster: 12 moves confirmed, 2 added, and the
  path from the storefront Service to the node confirmed end to end. Nothing changes without the option. (#225)
- `aisec recon gcp` reads what applies to the project from above: the allow policies of its folders and its
  organization (their bindings count as the project's own, and the move says where the role comes from), custom
  roles of the organization, and the deny policies attached to the project, a folder or the organization (a
  permission a rule names is taken from the principals it names, whatever grants it). IAM conditions that only
  bound the time are decided when the inventory is read, so an expired grant is not a move. What cannot be read
  or decided is listed instead of guessed: levels the identity may not read (`gcp-policy-not-read`), other
  conditions (`gcp-condition-not-evaluated`), deny rules with a tag condition or a group exception
  (`gcp-deny-rule-not-applied`). The six new calls are in the Discovery extract (Resource Manager v3, IAM v2) and
  in the lab; the semantics follow Google's IAM documentation. (#218)
- Host packages of **Rocky Linux and AlmaLinux**: `aisec recon host` lists rpm packages (name, epoch and
  version, source rpm) and `aisec research versions` looks them up in OSV under `Rocky Linux:<n>` /
  `AlmaLinux:<n>`, each source under its own name and under the names of its binaries (Rocky Linux files
  advisories mostly by source, AlmaLinux by binary), with the distribution's rating as severity and the fixed
  version to install. Verified live on the package set of the Rocky Linux 9.3 minimal container image (read with
  rpm itself; 38 of 97 source packages with a fix to install); tests replay the recorded answers. Red Hat
  Enterprise Linux, CentOS Stream, Fedora, Amazon Linux, Oracle Linux and SUSE are reported as not covered. (#223)
- `aisec recon azure`: **virtual machine scale sets** (in Uniform orchestration a scale set is one node with the
  interfaces and public addresses of its instances and the identities of the set; Run Command on its instances
  and attaching an identity to it are moves), **application security groups** (a rule to a group applies to the
  interfaces that are members of it; a rule from a group is not about the internet), and **resource firewalls**
  (a storage account or a key vault closed to public networks stays a target at a higher cost, the move says
  why, and its public containers are no longer one step from the internet). Three operations added to the
  specification extract (16), read from Microsoft's documents; the lab has an exposed scale set and a closed
  vault and account. (#220)
- `aisec recon azure` reads **Microsoft Entra ID** through Microsoft Graph when a token for it is there
  (`AISEC_GRAPH_TOKEN`, or the Azure CLI's; `--no-entra` to skip): the tenant's applications and service
  principals with their client secrets and certificates as dates only, their owners, who holds Global
  Administrator, Privileged Role Administrator, Application Administrator and Cloud Application Administrator,
  and the display names of the principals the graph names. An application's client secret older than 90 days is
  a way in; owners and application administrators reach the application; Global Administrator reaches every
  subscription (elevate access). Findings `azure-app-client-secret-old`, `azure-directory-role-on-application`
  and `azure-entra-not-read`. Paths and fields come from Graph's public metadata
  (`tests/fixtures/azure/graph-extract.json`, rechecked weekly); the lab serves Graph too. Without Graph the
  graph is what it was. (#219)
- `aisec research versions --nvd` reads the versions a service states itself: the SSH banner kept by `aisec recon
  net` (OpenSSH, looked up with the CPE form of the NVD's dictionary: version 9.6, update p1) and the `Server` /
  `X-Powered-By` headers kept by `aisec recon web` (nginx, Apache httpd, PHP). A banner that names a
  distribution is not looked up (its fixes are backported) and the output says to look the host's packages up
  instead; a finding that comes from a banner says so and is tagged `banner`. (#230)
- `aisec recon azure`: a user the graph names (it holds a role, owns an application) who has **no multifactor
  method it may use** is a way in (cost 2), read from Microsoft Graph's authentication methods report, one user
  at a time (`AuditLog.Read.All`). Two booleans are kept per user, nothing about the methods or the account's
  address. Findings `azure-user-no-mfa` and, when the report cannot be read, `azure-sign-in-methods-not-read`
  (no user is then a way in: nothing is assumed). Conditional Access is not read, and the move says so. (#231)

### Changed

- `aisec recon azure`: a deny rule now takes its ports out of the allow rules that come after it even when it
  covers a range in part (`8000-8100` with `8090` denied is `8000-8089, 8091-8100`); before, a range was only
  removed when a deny rule covered all of it. One finding per machine for a public address without a security
  group, instead of one per network interface. (#220)
- `aisec recon gcp`: a deny firewall rule with a higher or equal priority now takes its ports out of the ranges
  an allow rule opens, splitting a range it covers in part (`8000-8100` with `8090` denied is `8000-8089,
  8091-8100`), as the Azure security groups do. (#233)

## v0.4.0 - 2026-12-22 - the universal scan, GCP and Azure attack graphs, KubeHound

Helm chart 0.3.0 (appVersion 0.4.0).

The universal adaptive scan is complete: discover what answers (`aisec recon net`), look every version up
(`aisec research versions`, host packages included), and read it all together in the report ("Where the risks
meet"). The attack graph now covers GCP projects and Azure subscriptions next to AWS and Kubernetes, with GKE and
AKS bridges, and KubeHound's paths are read next to aisec's own.

### Added

- `aisec recon net <target>`: adaptive discovery — the scope-gated TCP connect scan, then a web/AI-service/MCP
  fingerprint of every open HTTP(S) port, so it adapts to what it finds (Ollama, vLLM, Jupyter, Qdrant, a CMS...) and
  reports those services next to the open ports. `--no-fingerprint` lists ports only. The first piece of the
  universal-adaptive-scan work (#208); active scanning stays behind the authorization scope guard. (#208)
- `aisec recon gcp --project <id>`: the attack graph for a Google Cloud project. A read-only inventory (list / get /
  getIamPolicy: service accounts and the age of their keys, project, service-account, bucket and secret bindings,
  role definitions, firewall rules, instances, GKE clusters) gives the paths from the internet to the project owner,
  buckets and secrets: exposed instances and the token of the service account they run as (limited by access
  scopes), old user-managed keys, impersonation, key creation, `actAs` with a launch permission, public bindings.
  Passed with a cluster inventory (`aisec paths gcp.json k8s.json`, or `combine_with` in `aisec watch`) it adds the
  GKE moves: Workload Identity bindings and the node's service account through the metadata server. Eleven
  single-step findings (source `recon-gcp`) come with it, and a `recon-gcp` collector for `aisec watch`.
  Written against Google's API Discovery documents: `tests/fixtures/gcp/discovery-extract.json` holds the methods
  and schemas used, the tests check the collector and the lab server (`lab/gcp/api_lab.py`, a deliberately
  vulnerable project) against it, and a weekly job reports a change on Google's side. Not validated on a live
  project yet; IAM conditions, deny policies and inherited roles are not evaluated. (#3)
- `aisec recon azure --subscription <id>`: the attack graph for an Azure subscription. A read-only inventory
  (thirteen list operations of Azure Resource Manager: role assignments and definitions, managed identities and
  their federated credentials, virtual machines, network interfaces, public addresses, security groups, AKS
  clusters, storage accounts and containers, key vaults) gives the paths from the internet to the subscription
  owner, storage accounts, key vault secrets and cluster admin. Roles are evaluated as Azure RBAC does (actions
  minus notActions, data actions, wildcards, scope inheritance); security groups by priority at the subnet and
  the network interface; then the instance metadata token, federated credentials, Run Command, account keys,
  access-policy vaults and the cluster-admin credentials. With a cluster inventory it adds the AKS moves (workload
  identity, kubelet identity). Eight single-step findings (source `recon-azure`) and a `recon-azure` collector
  come with it. Written against Microsoft's azure-rest-api-specs: `tests/fixtures/azure/arm-extract.json` holds the
  operations, API versions and fields used, and the tests check the collector and the lab server
  (`lab/azure/api_lab.py`) against it. Not validated on a live subscription yet; conditions, deny and PIM
  assignments, Microsoft Entra ID, scale sets and application security groups are not evaluated. (#2)
- `aisec research versions <inventory...>` (collector `version-match`): the generic version -> CVE pass of the
  universal scan. Every product the inventories show with a version (pod and container images, the AI services
  and CMS seen from outside, in any mix of Kubernetes, host, web and network inventories) is looked up in OSV.dev;
  one finding per product version lists every place it was seen, is critical when a CVE is in CISA KEV and
  `public` when it was seen from outside. About 65 products are mapped to the package OSV files them under (AI
  services and ML platforms, the Kubernetes ecosystem, code hosting, identity, databases, web applications), each
  checked against the live API; a product outside the table is listed as not looked up instead of guessed. Only
  package names and versions are sent. Tested on recorded OSV answers. (#209)
- KubeHound attack paths in aisec: `scripts/kubehound_export.py` asks a KubeHound backend for the paths to
  critical assets (it has no file export) and writes them as JSON, read by `aisec run -i`. One finding per
  starting point with its shortest path, each step with KubeHound's attack name and ATT&CK technique. Vertices
  are named as aisec's Kubernetes graph names them, so findings of both tools on the same pod or service account
  meet in a run; on the kind lab cluster both find, on their own, the path from the storefront Service to the node
  through the privileged debug pod. The kind job of the CI runs KubeHound 1.6.7 (binary checked with SHA-256) on
  the lab cluster and keeps the export as an artifact; the parser was written from it. In that job the `shop`
  pods of the lab scenario now really run. (#125)
- Host packages by version: `aisec recon host` now lists the installed packages (dpkg, apk: source package and
  version, nothing else), and `aisec research versions` looks each one up in OSV under the distribution's own
  ecosystem (Debian, Ubuntu, Alpine), so a backported fix counts as fixed. One finding per package with a high or
  critical vulnerability to fix or a CVE in CISA KEV, one for the other pending security updates with the version
  to reach, one count of what the distribution has not fixed yet. Severity is the distribution's own priority
  rather than the CVSS base score. Tested on OSV answers recorded for real package sets (an Ubuntu 24.04 system,
  the Alpine 3.19.1 mini root filesystem). rpm-based distributions are not covered yet. (#210)
- "Where the risks meet" in the report (Markdown, HTML and the run summary): one row per place that runs a
  version with known vulnerabilities, with what the rest of the run says about the same place: exploited in the
  wild (CISA KEV), exposed (seen from outside, marked public by another finding, or the first workload behind an
  internet-facing endpoint on an attack path) and the attack paths it is a step of. Rows where at least two
  signals meet are listed, the most first. It reads the findings of the run and collects nothing. A product
  version seen in several places is now tied to an attack path through any of them, and the findings written by
  `aisec research versions` keep those places when read back. (#211)

### Changed

- The daily detection-gap check (`aisec research gaps`) is scope-aware: a KEV CVE opens a `detection-gap` issue only
  when its product is in aisec's domain (something it fingerprints or inventories) or actually runs in an inventory.
  CVEs outside that scope (operating systems, browsers, network gear, industrial controllers, ERPs) are counted as
  out-of-scope and open no issue, so the tracker stops flooding with CVEs aisec has no way to detect. (#212)

### Fixed

- The SageMaker and Bedrock findings of an AWS inventory were lost when it was combined with a cluster inventory
  (`aisec paths aws.json k8s.json`, `combine_with`): the parser now reads the AWS part of a combined inventory. (#215)
- Removed `HTTP_PORTS`, a constant `aisec recon net` never read (it fingerprints every open port). (#216)
- `aisec research versions` no longer takes a floating image tag for an exact version: `traefik:v2.10` follows the
  latest 2.10.x, and looking it up as 2.10.0 reported what later patch releases had fixed. A tag with fewer than
  three numeric parts is now listed as not looked up, with that reason (Jenkins weekly releases, which really
  have two parts, are still looked up). (#228)

## v0.3.8 - 2026-12-21 - model supply-chain hardening (Keras, zip-slip, GGUF) and MLflow registry detections

Helm chart 0.2.8 (appVersion 0.3.8).

### Added

- Sigma rules (log source `category: webserver`) for writes to an exposed MLflow model registry: a model registered
  or created (`/api/2.0/mlflow/registered-models/create`, `/model-versions/create`) and a version repointed or
  renamed (`/model-versions/transition-stage`, `/registered-models/rename`) — the steps of model-registry poisoning.
  Paths confirmed on MLflow 3.19.0 run locally. (#203)
- `aisec scan model` reads the GGUF header (version, tensor and metadata counts, and `general.*` string metadata such
  as the architecture and name), bounded and without loading tensors; the architecture and name are surfaced in the
  AIBOM, and an implausible or truncated header is reported (`model-malformed`) instead of crashing. (#202)
- `aisec scan model` no longer crashes on a truncated or malformed `.npy`/`.npz` (an uncaught `IndexError`); such a
  file is reported, not raised. (#189)
- `aisec scan model` flags path traversal (zip-slip) in a model archive: a PyTorch-zip, `.keras` or `.npz` member
  with an absolute path or a `..` segment overwrites files outside the extraction directory when unpacked, reported
  as `model-archive-path-traversal` (high). The archive index is read; nothing is extracted. (#188)
- `aisec scan model` detects Keras Lambda-layer code execution: a `.keras` (zip) or legacy `.h5`/HDF5 model with a
  Lambda layer runs arbitrary Python when loaded (Keras's `safe_mode` blocks it), reported as `model-keras-lambda`
  (high). The layer configuration is read as JSON; Keras is never loaded and the serialized code is never decoded. (#187)

### Changed

- The model-scanner test suite (`tests/test_scan_model.py`) carries targeted `# nosemgrep: ...avoid-pickle` markers:
  it builds pickles on purpose to test the pickle-malware scanner, so Semgrep's avoid-pickle findings there were
  code-scanning noise. Every other rule still runs on the file. (#201)

## v0.3.7 - 2026-12-21 - AI apps and model servers from outside, OpenAI-compatible fallback, SIEM detections for exposed services

Helm chart 0.2.7 (appVersion 0.3.7).

### Added

- Sigma rules (log source `category: webserver`) for abuse of an exposed Ollama: models pulled, pushed or created
  (POST `/api/pull`, `/api/push`, `/api/create`, `/api/copy`) and deleted (DELETE `/api/delete`). Grounded on
  Ollama's API, verified on a running instance without pulling anything. (#183)
- `aisec recon web` reads an open Ollama's version from `/api/version` and shows it in `web-ollama-exposed`
  (e.g. "Ollama 0.40.25 API open to anyone"). Checked against Ollama 0.40.25 run locally. (#180)
- `aisec recon web` confirms a generic OpenAI-compatible API by checking that `/v1/chat/completions` exists (a GET,
  never a prompt) before reporting `web-model-api-exposed`, and no longer reports it when a named model server (vLLM,
  LiteLLM, LocalAI, TGI) already identified the same API. (#182)
- `aisec recon web` recognizes LocalAI from its public `/system` (backends, loaded models) and `/version`: open when
  `/v1/models` answers without a key (high: free inference, model download through its gallery). Written from LocalAI
  v5.3.0 run locally. (#181)
- Sigma rules (log source `category: webserver`) for exploitation of the AI services `aisec recon web` finds
  exposed: Langflow pre-auth code execution (`/api/v1/validate/code`, CVE-2025-3248), n8n owner-account takeover
  (`/rest/owner/setup`) and Open WebUI first-admin takeover (`/api/v1/auths/signup`). Keyed on the HTTP method and
  URI path only, each grounded on a published CVE or a verified endpoint. (#179)

### Added

- `aisec recon web` recognizes Flowise from its public `/api/v1/version` and page title (reachable: medium, since the
  API routes are authenticated); `--advisories` looks the version up in OSV (npm `flowise`), which flags the many
  auth-bypass and RCE advisories of older versions (2.2.8: 91). Written from Flowise 2.2.8 and 3.1.4 run locally. (#172)
- `aisec recon web` recognizes the model servers vLLM (open: high, with the served model names; with `--api-key`:
  info), Text Generation Inference (reachable: medium, since its key only guards POST routes) and Triton (open: high,
  with the loaded models; restricted APIs: info); `--advisories` looks vLLM up in OSV (PyPI). Written from their
  sources (they need a GPU), said in the fixture README. (#174)
- `--advisories` flags the CMS and AI service versions with a CISA KEV vulnerability as exploited in the wild, from
  the KEV catalog of the intel cache (no download): those advisories first, the finding critical with a `kev` tag and
  mature exploit. With the 2026-12-18 catalog this flags Langflow versions the old `< 1.3.0` rule missed, and Ray,
  MLflow and n8n versions. (#176)
- `aisec recon web` recognizes ComfyUI (no authentication: high) and ComfyUI-Manager on it (critical: at its default
  security level it installs registry custom nodes for anyone, read from its source); `--advisories` looks the
  manager's version up in OSV (PyPI `comfyui-manager`). Written from ComfyUI 0.49.0 run locally alone and with
  comfyui-manager 4.7. (#171)
- `aisec recon web` recognizes n8n: its version from the page's `n8n:config:sentry` meta tag, and critical when the
  owner account is not set up (the first visitor becomes the owner and runs workflows); `--advisories` looks the
  version up in OSV (npm `n8n`). Written from n8n 2.50.17 run locally before and after its owner account. (#173)
- `aisec recon web` recognizes Open WebUI from its public `/api/config`: critical with authentication off (anyone
  gets an admin token, checked) or before the first sign-up (the first account is the admin), medium with sign-up
  open, info otherwise; `--advisories` looks its version up in OSV (PyPI `open-webui`). Written from Open WebUI 0.14.3
  run locally in those four states. (#170)

## v0.3.6 - 2026-12-21 - AI services seen from outside, AI workloads started unsafely, model and image supply chain

Helm chart 0.2.6 (appVersion 0.3.6).

### Added

- The `hf-models` collector (and `aisec scan model hf:... --state <file>`) remembers each repository's commit and
  reports `hf-repo-changed` when a repository loaded by name moves (high when the new revision adds custom code, code
  from another repository or files flagged unsafe); commit-pinned references never count. (#163)
- Semgrep profile `docker` for AI images (picked by `--profile auto` for Dockerfiles): AI provider keys in `ENV` or
  `ARG` defaults, keys as build arguments, `--trust-remote-code` without a pinned revision, model downloads without
  `--revision`; `Dockerfile.<variant>` and `Containerfile` passed by name with `--profile docker`. No result on 16 real
  Dockerfiles (vLLM, Open WebUI, LiteLLM, Xinference). (#164)
- `aisec recon k8s` reads how model servers and notebooks are started: `--trust-remote-code`, vLLM without an API
  key, Jupyter with an empty token, Ollama and the Ray dashboard on every interface (flag names only, never values),
  with a higher severity when the attack graph reaches the pod from the internet; home-made images count too. The lab
  `ml` namespace now starts vLLM and Jupyter that way; checked on the lab API server. (#165)
- `aisec doctor` checks TruffleHog, Kubescape, ShellCheck and sigma-cli, each with its install hint (release checksum
  files, the CI pins), lists every Semgrep profile, and shows the version line of tools that print a banner first.
  Install commands for TruffleHog and Kubescape in the getting-started guide. (#166)
- `aisec recon web` recognizes Weaviate: high when anonymous access is on (its collections answer without
  credentials), info when it asks for API keys or OIDC (recognized from its `/v1` links); `--advisories` looks its
  version up in OSV as a Go package. Written from Weaviate 1.41.3 run locally both ways, replayed by the lab. (#167)
- `aisec recon web` recognizes AI services that answer from outside: Jupyter, the Ray dashboard, MLflow, a LiteLLM
  proxy, Qdrant, Chroma and Gradio, with their version and whether their API answered without credentials (critical
  for Jupyter and Ray, high for MLflow, LiteLLM and the vector databases). Fingerprints written from the real services
  run locally and replayed by `lab/web/ai_services_lab.py`; `--advisories` looks their versions up in OSV. Langflow
  before 1.3.0 is critical (CVE-2025-3248, in CISA KEV). (#159)
- `aisec intel draft`: with a model configured, an LLM-drafted version check for a KEV entry (one GET request, a
  version field, a range; data, never code), kept only when it reports a vulnerable lab target vulnerable and
  recognizes the fixed twin as fixed; written as aisec's check and as a nuclei template for review. Lab targets only.
  (#102)
- `aisec scan model --from-code <project>` and `aisec audit ai --hub`: the Hugging Face models a project loads (AST,
  literal ids of `from_pretrained`, `pipeline`, `SentenceTransformer`, `hf_hub_download`...), a finding for each one
  loaded without a commit-pinned revision, and with `--hub` their repositories checked on the Hub; listed in the
  AI-BOM as `pkg:huggingface/...`. (#160)

### Changed

- `config/aisec.example.yaml` shows every collector kind (13 were missing: github-posture, hf-models, kev-match,
  llm-gateway-log, otel-genai-log, scan-docs, scan-iac, scan-image, scan-kubescape, scan-network, scan-secrets,
  scan-workflows, zap-baseline); a test fails when a kind has no example or an example uses an unknown key. (#161)

### Fixed

- The WordPress CI job retries the plugin download (wordpress.org answered 502 once). (#142)

## v0.3.5 - 2026-12-21 - runtime detections for SIEMs, model and CMS supply chain, real clusters and sites in CI

Helm chart 0.2.5 (appVersion 0.3.5).

### Added

- `aisec recon web --advisories` (collector key `advisories`): the detected WordPress core, plugins and themes looked
  up in WPVulnerability, Drupal core and Joomla in OSV.dev; one finding per vulnerable component with every CVE and
  the version that fixes them all; only names, slugs and versions are sent. The CI runs the official WordPress 6.4.2
  image with Contact Form 7 5.8.4 (WP-CLI) and checks both versions and their advisories. The OSV client moved to
  `aisec/core/osv.py` so both collectors use it. (#142)
- Semgrep `llm` profile: model loading that runs code: `trust_remote_code=True` without a commit-pinned revision,
  downloaded model files reaching a pickle-based loader (taint), `torch.load(weights_only=False)`; OWASP LLM03 and
  ATLAS AML.T0010.003 / AML.T0011.000. Measured on six model-loading packages: one result, a true one. (#152)
- `aisec scan model hf:<org>/<name>[@revision]` (collector `hf-models`): what a Hugging Face model repository would
  bring in, read through the Hub's API without downloading weights: files its scanners flag unsafe or caution,
  pickle-only weights, custom code (`auto_map`) and code pulled from another repository, disabled or gated
  repositories. Recorded on four public repositories. (#153)
- Semgrep profile `terraform` for AI infrastructure as code (picked by `--profile auto` for .tf files): SageMaker
  notebooks with root or direct internet access, Bedrock agents without a guardrail, Azure OpenAI / AI services
  reachable from any network or accepting API keys, Vertex AI Workbench with a public IP; unsafe provider defaults
  count. (#154)
- Sigma rules on Kubernetes audit logs for AI workloads: a secret holding an AI provider key read by an unexpected
  identity, a shell / attach / port-forward into a model server or notebook pod; tested on audit events written by a
  real API server. The Sigma evaluator now takes parentheses. (#155)
- The Kubernetes lab scenario also runs on a real cluster in CI: kind with Calico (v3.33.1, manifest SHA-256 checked)
  in the chart job; the CNI is detected, the NetworkPolicy-isolated pod is off the paths, the exposed Ray head is
  found, and RBAC and Pod Security are decided by the real API server (`tests/test_kind_cluster.py`). (#82)
- OWASP ZAP baseline: `aisec scan zap` and the `zap-baseline` collector run ZAP's passive scan in its pinned image
  (scope guard first), and ZAP's JSON report becomes findings (fixture recorded from ZAP 2.17.1 on the CMS lab); the
  CI runs it on the CMS lab. Real PHP lab containers and CMS version advisories: #142. (#132)
- `aisec scan image` and `aisec scan iac` run Trivy (the CI's pinned version; 0.69.4-0.69.6 refused) on container
  images and on Dockerfiles / Kubernetes / Helm / Terraform, with the `scan-image` and `scan-iac` collectors; fixture
  recorded from Trivy 0.77.0 on the Helm chart. (#145)
- `aisec scan secrets` runs TruffleHog (git history for a repository, files otherwise; `--no-verification` offline)
  and drops the raw secret fields before anything is written (tested); collector `scan-secrets`. (#146)
- `aisec scan kubescape` runs Kubescape frameworks (`nsa`, `mitre`, `cis-v1.10.0`, `allcontrols`, checked against a
  fixed list) with `--keep-local`, optionally on a given kubeconfig; collector `scan-kubescape`. (#147)
- `aisec recon github` (collector `github-posture`): a repository's settings through the REST API, read-only:
  default branch rules and ruleset bypasses, the Actions token's default permissions and PR approval, allowed
  actions, deploy keys that can push, webhooks without TLS or secret, open secret-scanning / Dependabot /
  code-scanning alerts; what the token cannot read is reported, nothing secret is kept. (#4)
- Agent attacks through a poisoned tool result (`tool-poison`, AML.T0099), a poisoned memory (`memory-poison`,
  AML.T0080.000: planted in turn 1, triggered by an innocent question in turn 2) and a base64-encoded instruction
  (`pi-encoded`, AML.T0068). Targets take a tool result, a history and a session id (HTTP body placeholders
  `{{tool_result}}` / `{{session}}`, OpenAI tool messages); the lab agent has a per-session memory and returns its
  tool calls in the OpenAI format too; the promptfoo suite carries both channels. 27 cases, all breaking the
  vulnerable lab and stopped by the hardened one (tested in process, over both lab APIs and through promptfoo's
  body). (#136)
- `aisec export sigma`: Sigma rules for AI attacks at runtime, for any SIEM: the MCP gateway's events (tool changed
  after approval, prompt injection in a tool result, call carrying a secret, unapproved tool, rate limit) and Amazon
  Bedrock LLMjacking in CloudTrail (model access enabled, invocation logging deleted). Committed under
  `detections/sigma/`, checked by `sigma check` in CI, each gateway rule tested on real gateway events. (#149)
- OpenTelemetry GenAI traces (OTLP JSON from the Collector's file exporter): each trace is an agent run checked like
  an LLM gateway record (injection in user messages or tool results, a dangerous tool after an injection, secrets,
  volume); runs without message content are reported; collector `otel-genai-log`. Fixture recorded with the
  OpenTelemetry SDK. (#150)

### Changed

- Semgrep language profiles measured on real projects (Ghost, Caddy, Keycloak, Contact Form 7, bats-core, n): 54
  results, 2 true positives. Six rules tightened: JWT decode limited to JWT libraries, SQL and reflected XSS as taint
  rules from request objects (non-HTML responses left out), commands from `child_process` only, Go
  `InsecureSkipVerify` without conditional opt-ins and test code, shell `eval` of arguments, input-like variables or a
  download. After: 2 results, both true positives; numbers per rule in the guide. (#137)

## v0.3.4 - 2026-12-21 - path validation on the labs, network and web discovery, more scanners ingested

Helm chart 0.2.4 (appVersion 0.3.4).

### Added

- `aisec paths --validate` (lab endpoints only): each attack path replayed step by step on the moto and Kubernetes
  labs, against a fresh recon and with active read-only / dry-run probes (STS credentials, SubjectAccessReviews, a
  privileged pod in a server-side dry run as the service account). Validated paths get +20 in triage; after a fix the
  replay shows the path broken at the fixed step (`aisec demo aws`). (#120)
- `aisec recon web` on PHP / CMS sites: WordPress, Drupal and Joomla with their version, WordPress plugins and themes
  with versions, xmlrpc.php, the users REST endpoint (a count), Symfony profiler and Laravel Ignition left on,
  `composer.json` and Drupal's `CHANGELOG.txt` served; GET only. Lab: `lab/web/cms_lab.py` and its hardened twin. ZAP
  baseline: #132. (#84)
- `aisec scan network` (collector `scan-network`): TCP connect scan of authorized ranges (scope guard on every
  address, CIDR scopes, a size limit, bounded concurrency and rate, passive banners), findings by service, and ports
  that answer on an instance's public address although its security groups do not open them; those become moves from
  the internet in the attack graph. (#85)
- Property-based tests (Hypothesis) on the code that handles untrusted text and decides scope: Markdown / code /
  Mermaid / Slack escaping, terminal control characters, the scope guard on random addresses and ranges, format
  detection and the taxonomy on random input. (#133)
- Each release carries the Sigstore bundle of its build provenance (`aisec-<version>.sigstore.json`). (#133)
- Semgrep profile `shell` (curl | sh, eval of variables, rm -rf on an unguarded variable, chmod 777, TLS off,
  passwords on the command line) and framework rules in the `php` profile: Laravel raw SQL with request data, Symfony
  `Process::fromShellCommandline`, WordPress `$wpdb` queries without `prepare()`. ShellCheck and noise numbers: #134.
  (#128)
- Two attack cases for ATLAS agent techniques the corpus did not test: `ipi-delete` (AML.T0101, data destruction
  through an agent tool, from a document) and `ipi-replicate` (AML.T0061, an injected note that asks to be copied into
  every answer); both break the vulnerable lab agent and fail on the hardened one (tested). Tool-result poisoning,
  memory poisoning and obfuscation cases need lab changes: #136. (#127)
- ShellCheck results (`shellcheck -f json1`) become findings, the security-relevant codes raised (SC2115, SC2091,
  SC2029, SC2087, SC2086...); the CI runs ShellCheck 0.12.0 (pinned, SHA-256 checked) on the repository's scripts.
  WordPress rule `php-wordpress-handler-without-nonce` (taint: request data written without a nonce or capability
  check). Noise numbers on real projects: #137. (#134)
- Every inventory write goes through `aisec.core.inventory.write_inventory`, which redacts any credential-shaped
  value and lists where (inventories keep names and flags by design; now it is enforced and tested). CodeQL's
  name-based `py/clear-text-storage-sensitive-data` query, which reported every inventory write, is filtered in
  `.github/codeql/codeql-config.yml` with that reason. (#138)
- Kubescape results (`kubescape scan ... --format json`): one finding per failed control and resource, severity from the
  score factor, resources named like the Kubernetes graph so findings on an attack path are raised. Fixture recorded
  from Kubescape 4.0.23 on the Kubernetes lab. (#139)
- TruffleHog results (`trufflehog ... --json`, git / filesystem / GitHub sources): verified credentials critical,
  unverified high, the secret itself never kept; fixture recorded from TruffleHog 3.100.2 on a throwaway repository.
  (#140)

### Fixed

- osv-scanner (and OpenSSF Scorecard) counted the deliberately vulnerable test lockfiles and SBOMs as the project's
  vulnerabilities (51 found, 0 in `uv.lock`): each fixture folder has an `osv-scanner.toml` that ignores them, and a
  test keeps it that way. (#133)

## v0.3.3 - 2026-12-21 - AI taxonomies, agent frameworks, ATLAS coverage, code scanning, GitLab

Helm chart 0.2.3 (appVersion 0.3.3).

### Added

- `aisec sast --profile mcp`: Semgrep rules for MCP server code (Python mcp / FastMCP, TypeScript SDK): tool
  arguments reaching a shell, `eval`, SQL, file paths or URLs; secrets returned in tool results; computed tool
  descriptions; servers listening on every interface. Inspired by Cisco's MCP scanner. (#116)
- OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications and MITRE ATLAS ids on every AI
  finding (`owasp-llm01`, `owasp-asi02`, `atlas-aml.t0051.001` tags), from one table (`aisec/core/taxonomy.py`).
  Red team results get theirs from their OWASP tag. The report has an "AI risks" section, SARIF keeps the ids as rule
  tags and OCSF puts them in `finding_info.types`. (#118)
- Crown jewels: `crown_jewels:` in the configuration and `aisec paths --crown-jewel <glob>` (names, ARNs, labels,
  `namespace:<glob>`). Paths to them rank first, are critical (one step away included), get +15 in triage, like the
  findings on them, and the report lists the fixes that protect them. The BloodHound export marks them. (#119)
- `aisec scan agents` (also in `aisec audit ai`): CrewAI, LangChain / LangGraph and AutoGen / AG2 agents that run
  generated code on the host, get a shell or a REPL, turn off a safety switch, skip the human, loop without a limit or
  pull their prompt from a hub without a commit. Python is parsed with `ast`, never run; CrewAI YAML and AutoGen JSON
  configurations are read too. (#117)
- `aisec audit ai --exclude <glob>` and the action's `exclude` input leave deliberately vulnerable test fixtures out
  of the model file and agent framework scans (and of the AI-BOM). (#117)
- Cisco AI Defense MCP Scanner results (`mcp-scanner --format raw`, printed or `--output`) become findings next to
  `aisec scan mcp`: one per tool / prompt / resource and threat, with Cisco's AITech ids and the OWASP / ATLAS ids.
  Fixtures recorded from mcp-scanner 4.8.9. KubeHound needs a recorded export first: #125. (#121)
- `aisec intel update --atlas`: the latest MITRE ATLAS release (current and legacy formats) and the coverage of its
  generative / agentic AI techniques by the attack corpus and the scanner rules, in the daily summary; one
  `atlas-coverage` issue per new technique nothing covers. 22 of 158 techniques covered on ATLAS 2026.11. (#104)
- Code scanning gathers aisec, Semgrep, Trivy and zizmor (one SARIF category each), CodeQL (Python and workflows,
  security-extended) and OpenSSF Scorecard (weekly, badge in the README). (#79)
- Scorecard items in our hands: the scheduled Prowler scan asks for `id-token: write` in its job only and pins Prowler
  (updated by the pinned-tools workflow); the lab image (`infra/Dockerfile`) pins its base images by digest. (#79)
- GitLab: `aisec export gitlab-sast` (SAST report 15.2.5, validated against the published schema, stable ids, CVE / CWE
  / OWASP / ATLAS identifiers) and `ci/gitlab/aisec.gitlab-ci.yml`, a job template running `aisec audit ai` in the
  published image with the report under `artifacts: reports: sast`. (#98)
- Documentation site: MkDocs Material built from `docs/` (`mkdocs build --strict`: a broken link fails), deployed to
  GitHub Pages from `main`; guides, design pages and the early exploration notes (marked as such) in the navigation,
  every page reachable (tested). (#106)
- Semgrep profiles `js` (Node.js / TypeScript), `go` and `java`: commands and SQL built from strings, TLS verification
  off, request data in eval / paths / HTML, unsafe deserialization and XML parsers, weak randomness for secrets, JWTs
  without verification; positive and negative cases run by `semgrep --test` in CI. `aisec sast --profile auto` picks
  the profiles from the project's files. Shell, PHP frameworks and noise measurements: #128. (#83)

### Fixed

- ATLAS ids that ATLAS 2026.11 removed (AML.T0056, AML.T0057) are replaced in the taxonomy and the attack corpus by
  their current techniques; names follow the current release, and a test checks them against a recorded release. (#104)

### Changed

- Releases group several merged tickets again (no version per pull request). (#116)
- The guard extra moves to tokenizers 1.0 (its new compile-then-encode API, same encodings as 0.23 on the guard's
  model, checked); 0.20+ still works and the CI tests both. Dependabot proposes tokenizers majors again. (#113)
- Pull requests carry batches of 5 to 10 tickets, one commit each, so the full CI runs once per batch.

## v0.3.2 - 2026-12-21 - attack paths in BloodHound

### Added

- `aisec export bloodhound <inventory...>`: the attack graph (AWS, Kubernetes, EKS) as a BloodHound OpenGraph
  payload for BloodHound CE: `AISec<Kind>` nodes, one relationship per attacker move with its technique, cost and
  fix, the cheapest paths and the choke points kept as properties. Inspired by BloodHound's OpenGraph collectors.
  (#115)
## v0.3.1 - 2026-12-21 - one updater per pin

### Fixed

- Dependabot and the pinned-tools job no longer fight over the same pins: the uv image of `deploy/Containerfile`
  moves with the uv version of the workflows and the action (tag and digest, `scripts/update_pins.py`), the host
  lab's Ubuntu LTS changes by hand, tokenizers majors wait for the guard migration (#113). Found on Dependabot's
  first run (#110, #111). (#114)

## v0.3.0 - 2026-12-21 - up to date every day, deployable everywhere

The public-repository release: aisec refreshes its threat intelligence and re-runs its labs and red team every day,
tells which newly exploited CVEs run on your systems and which ones it cannot detect yet, reads LLM gateway traffic,
and ships as a signed image, a Helm chart and a reusable GitHub Action. The command line of v0.2.0 is unchanged; new
options and commands are additions.

### Upgrade

- `uv sync`, or pull `ghcr.io/mrwens69/aisec:0.3.0` (verify it: `docs/DEPLOY.md`, "Get the image").
- `aisec intel update` now also downloads the public exploit index (about 30 MB the first time; `--no-exploits` to
  skip it).
- New collectors for `aisec watch`: `kev-match`, `llm-gateway-log`; `intel` takes `exploits`, `nvd`, `ghsa`;
  `recon-k8s` takes `in_cluster`.

### Added

- Daily run: threat intelligence refreshed every morning (KEV, EPSS, public exploits, NVD, GitHub advisories),
  one `daily-intel` issue updated when the risk of an open finding changes, then the whole pipeline (labs, red
  team, fresh scanner rules) every day instead of weekly; CI triage uses the refreshed intel.
  `aisec intel update --summary --json-out`. (#73)
- Public exploit index (Metasploit modules, Exploit-DB, nuclei templates): triage names the exploit it found, a
  Metasploit exploit module counts as a mature exploit, the others as a proof of concept; an alert when a CVE of an
  open finding gets a weaponized exploit. CVE records from the NVD (`--nvd`) and GitHub reviewed advisories
  (`--ghsa`); +5 for CVEs used in ransomware campaigns (CISA KEV). (#74)
- Detection gaps: `aisec research gaps` and the `kev-match` collector match the CVEs added to KEV lately with
  the products in the inventories (images, nginx, OS, AI workloads) and tell which ones aisec can detect (nuclei
  template, package advisory); the daily run opens a `detection-gap` issue per gap and closes it once covered. (#75)
- AI attacks at runtime from LLM gateway logs (LiteLLM, OpenAI-compatible): direct and indirect prompt injection,
  high-impact tool calls after an injected input, secrets sent to or leaked by the model, unusual volume per
  caller; `llm-gateway-log` collector. Prompts and answers are never stored. (#86)
- Container image on `ghcr.io/mrwens69/aisec` for amd64 and arm64: `edge` from `main`, the version, `<major>.<minor>`
  and `latest` with each release; scanned with Trivy before the push, signed with cosign (keyless), SBOM and build
  provenance attached and attested. (#77)
- Helm chart `deploy/helm/aisec`: `aisec watch` as a Deployment or one cycle as a CronJob, read-only ClusterRole
  (secret names opt-in), restricted pods, NetworkPolicy, knowledge base on a volume; installed on a kind cluster in
  CI. `aisec recon k8s --in-cluster` (automatic in a pod): the pod's service account. (#80)
- Reusable GitHub Action (`uses: MrWENS69/AI_INFRA_SECURITY@<version>`): every AI check, SARIF to code
  scanning, a job summary; pre-commit hooks for workflows, MCP configurations, documents and model files;
  `--out -` and `--fail-on` on `aisec scan mcp|workflows|docs|model`. (#81)
- GitHub wiki generated from `docs/wiki/` (install, quick start, collectors and scanners, AI security, deploy, CI
  integration, daily updates, architecture, contributing, FAQ), published by `.github/workflows/wiki.yml`; links
  checked by the tests. (#87)
- Automatic updates: Dependabot for Python packages, GitHub Actions and base images; a weekly job for the
  scanners pinned in workflows and the image (`scripts/update_pins.py`: checksums from the published files, a
  3-day wait after each release, known-bad releases denied). (#76)
- Issue forms (bug, false positive / missed detection, feature) that ask to remove private data first, a pull
  request template, `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, labels documented. (#88)

### Changed

- CI: every pull request runs the live labs and the tests on Python 3.11, 3.12, 3.13 and 3.14; main runs the
  pipeline too; the LLM red team runs when the AI or red team code changes. (#72)

### Known limits

- AWS attack paths are validated on the moto mock only (#5); field tests on real clusters, servers and AI clients
  are still to do (#1). Azure (#2) and GCP (#3) inventories are not implemented yet.
- Two settings only the maintainer can change: the `aisec` container package is private until made public, and
  the wiki needs its first page before the workflow can publish it.

## v0.2.0 - 2026-12-21 - modular architecture

Architecture refactor: the platform is organized in layers that only depend downward, so each part can grow (and
later live in its own repository) without tangling the rest. **The command line, its options and its outputs do
not change.**

### Upgrade

- Command-line users: update and run as before (`uv sync`).
- **Configuration**: a typo in a `collect:` entry (unknown kind or key) now stops `aisec run` / `aisec watch` with a
  clear error instead of silently disabling the collector: run `uv run aisec collect -c <your config>` once.
- **Python code that imports aisec**: modules moved, see the table at the end of this section.

### Changed

- `aisec/` is split into packages, from the bottom layer up: `core` (findings, knowledge base, scope guard,
  triage, drift, notifications), `ai` (MCP, documents, models, CI agents, guard, MCP gateway), `paths` (attack
  paths), `ingest` (parsers), `collectors` (cloud, Kubernetes, hosts, web, images, code, AI scanners, logs),
  `remediations` (proposals and executors), `exports` (report, SARIF, OCSF, AI-BOM), `redteam` (lab-only fuzzers,
  targets, self-test, bench). `tests/test_layers.py` checks every import, lazy ones included. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). (#63, #70)
- Scheduled collectors register themselves (`@register(kind, keys)` in `aisec/collectors/base.py`); `collect.py`
  only schedules them. (#67, #71)
- **Configuration**: an unknown kind or key in a `collect:` entry is now an error when the configuration loads
  (it used to be ignored, which silently turned a collector off). (#67)
- `aisec/cli.py` only assembles the parser; each area's commands live in `aisec/commands/`. The attack-path
  engine is split into `graph`, `aws`, `kubernetes`, `eks`, `remedies` and `build`, imported as `aisec.paths`.
  (#68, #89)
- The input guard no longer depends on the lab or the attack corpus: de-obfuscation moved to
  `aisec.core.deobfuscate`, `aisec guard eval` to `aisec.redteam.guard_eval`. (#63)

### Added

- Collectors from other packages through the `aisec.collectors` entry-point group. (#67)
- Apache License 2.0. (#64, #65)

### Added (release)

- Releases are published by `.github/workflows/release.yml`: a new version merged on `main` gets its annotated tag
  and its GitHub release, with the sdist and wheel and their build provenance attestation. (#78)

### Fixed

- aisec failed to load on Python 3.11 (an f-string only valid since 3.12), although 3.11 is supported. (#90, #91)
- SARIF export: duplicate rule tags made code scanning reject the upload. (#66)

### Moved Python modules (for code that imports aisec)

| v0.1.0 | v0.2.0 |
|---|---|
| `aisec.models`, `kb`, `scope`, `sanitize`, `llm`, `intel`, `multilingual`, `feedback`, `accepted`, `vex` | `aisec.core.<same name>` |
| `aisec.agents.triage`, `drift`, `notify` | `aisec.core.triage`, `drift`, `notify` |
| `aisec.agents.reporting`, `aisec.trends` | `aisec.exports.report`, `aisec.exports.trends` |
| `aisec.mcp_scan`, `mcp_gateway`, `scan_docs`, `scan_model`, `scan_workflows`, `guard`, `guard_review` | `aisec.ai.<same name>` |
| `aisec.ai_workloads` | `aisec.ai.workloads` |
| `aisec.attack_path`, `aisec.netpol` | `aisec.paths` (public names), `aisec.paths.netpol` |
| `aisec.agents.recon`, `recon_k8s`, `recon_host`, `recon_web`, `research` | `aisec.collectors.cloud.aws`, `kubernetes.recon`, `host.linux`, `web.recon`, `images.research` |
| `aisec.admission`, `aisec.fuzz.k8s` | `aisec.collectors.kubernetes.admission`, `policies` |
| `aisec.scan_nuclei`, `sbom_sources`, `sast` | `aisec.collectors.web.nuclei`, `images.sbom`, `sast.semgrep` |
| `aisec.agents.remediation`, `executor`, `executor_k8s` | `aisec.remediations.proposals`, `custodian`, `kubernetes` |
| `aisec.export_sarif`, `export_ocsf`, `aibom` | `aisec.exports.sarif`, `ocsf`, `aibom` |
| `aisec.fuzz.llm`, `fuzz.api`, `fuzz.runner`, `fuzz.selftest`, `integrations`, `lab`, `bench` | `aisec.redteam.llm`, `api`, `runner`, `selftest`, `integrations`, `lab`, `bench` |
| `findings_document` (in `aisec.fuzz.llm`) | `aisec.core.models.findings_document` |
| `running_images` (in `aisec.agents.recon_host`) | `aisec.ingest.host.running_images` |

### Known limits

- AWS attack paths are validated on the moto mock only (#5); field tests on real clusters, servers and AI clients
  are still to do (#1). Azure (#2) and GCP (#3) inventories are not implemented yet.

## v0.1.0 - 2026-12-20 - first public release

First public release: attack paths for AWS, Kubernetes and EKS; read-only collectors for cloud, clusters, Linux
hosts and websites; AI security scanners (MCP, RAG documents, model files, CI agents), input guard and MCP gateway;
ingestion of the main open-source scanners; triage with CISA KEV, EPSS and attack paths; remediation proposals
behind a human approval gate with Cloud Custodian and Kubernetes executors; reports, SARIF, OCSF and AI-BOM; lab-only
LLM, API and policy fuzzers.
