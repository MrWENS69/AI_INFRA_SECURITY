# Field testing: what has never run on a real system

Everything below works on the local labs and in CI (more than 3,000 tests, on real Windows and Linux machines and
on real clusters). What has not happened yet is a run on your systems, and every time aisec met a real
system so far (a real API server, real Docker / Podman, real models, real scanner output, a real Windows build) it
found bugs the labs hid. These tests are in order of value; each one says what to run, what to expect, what to send
back, and the ticket it feeds.

Read-only throughout: no test here asks you to approve or apply a fix on a production system.

The commands are written for a checkout, with `uv run` in front. Installed from PyPI or Homebrew, the same
commands run without it.

| Test | Ticket it unblocks |
|---|---|
| 1. A real AWS account | #5 |
| 2. A real GCP project or Azure subscription | #221 |
| 3. A real Kubernetes cluster, 4. a Linux server, 7. the MCP gateway, 8. the exports, 9. `aisec watch` | #1 |
| 5. A Windows machine | #1 |
| 10. Cloud logs, 11. a training run, 13. where your code, images and models are kept | #1 |

## What to send back, and what never to send

Send: the summary lines aisec prints, counts (paths, findings per severity), the title of any finding you think is
wrong and why, error messages and tracebacks, how long it took.

Never send: credentials or tokens, and not the raw inventories or reports either. They hold account ids, ARNs,
hostnames, IP addresses and user names. Paste a finding's title and your explanation, not the file.

## 1. A real AWS account (read-only) - ticket #5

**Why**: the attack graph (IAM evaluated like AWS, network exposure, IMDS, S3, databases, Lambda, AI services) has
only run on a simulated account.

**Prerequisites**: credentials of a role or user with the AWS managed policy `SecurityAudit` (read-only), in the
usual AWS environment variables or profile. A test or staging account first if you have one.

```bash
uv sync --extra aws
uv run aisec recon aws --region eu-west-1 --out out/aws.json --paths
uv run aisec paths out/aws.json --fixes
uv run aisec run -i out/aws.json
```

**Expect**: one inventory line (instances, roles, users, buckets, databases, functions...), then the attack paths
(or none), the fixes that cut the most paths, and a report. A setting the role is not allowed to read should show
as unknown or as an error, never as "missing": tell me if it does.

**Image registries too, since v0.8.0**: Amazon ECR here, Google Artifact Registry and Azure Container Registry in test 2. They
have only run on emulators: is a repository said to be public, or open to another account, really so?

**Check**: for each path, is every step true in the console? Is an obvious path missing (a public bucket, an admin
user without MFA, an instance with IMDSv1 and an admin role)? Any traceback.

**Do not**: `aisec approvals apply --execute` on this account during the test.

## 2. A real GCP project or Azure subscription (read-only) - ticket #221

**Why**: both graphs (who can become which service account or managed identity, and what that reaches) have only
run on emulators and on the labs of this repository.

**Prerequisites**: for GCP, the roles Viewer and Security Reviewer on the project; for Azure, the Reader role on
the subscription. A test project or subscription first if you have one.

```bash
export AISEC_GCP_TOKEN=$(gcloud auth print-access-token)       # or just be logged in with gcloud
uv run aisec recon gcp --project my-project --out out/gcp.json --paths
uv run aisec run -i out/gcp.json

export AISEC_AZURE_TOKEN=$(az account get-access-token --resource https://management.azure.com/ --query accessToken --output tsv)
uv run aisec recon azure --subscription 00000000-0000-0000-0000-000000000000 --out out/azure.json --paths
uv run aisec run -i out/azure.json
```

**Expect**: one inventory line, then the attack paths (or none) and a report. What the roles above may not read
should show as not looked at or as an error, never as "nothing there": tell me if it does not.

**Check**: is every step of a path true in the console? Is an obvious path missing (a service account with a key
and Owner, a public address on a machine with a powerful identity)? Any traceback, and how long it took.

**One more thing a GCP project can settle**: the reader of the Vertex AI audit logs stands on one
published entry of a real call. No published entry was found for a deployed model, a changed setting or a refused
call. If you use Vertex AI, run the command of test 10 on your entries: if aisec says it found no call to a model and
there are some, send back **the value of `protoPayload.methodName` only**. Nothing else of the entry.

## 3. A real Kubernetes cluster (with nodes)

**Why**: the Kubernetes lab is a real API server, but no pod runs on it: no CNI, no kubelet, no workload identity.

**Covered by CI since #82**: the lab scenario also runs on a kind cluster with Calico (`kubernetes-deploy.yml`):
the CNI is detected from the running calico-node DaemonSet, the pod isolated by a NetworkPolicy is not on a path, the
exposed Ray head is found, and RBAC and Pod Security admission are decided by the real API server
(`tests/test_kind_cluster.py`). Still to check on your cluster: managed CNIs, workload identity, real traffic.

**Prerequisites**: a kubeconfig with `get` / `list` on pods, services, ingresses, service accounts, roles, bindings,
network policies and secrets metadata. A local cluster (kind, k3d) or a staging cluster.

```bash
uv run aisec recon k8s --context staging --out out/k8s.json --paths --fixes
uv run aisec run -i out/k8s.json
uv run aisec paths out/aws.json out/k8s.json              # EKS: the cluster and the account in one graph
```

For EKS or a kubeconfig with an auth plugin, run `kubectl proxy &` and use `--api http://127.0.0.1:8001`.

**Expect**: paths from exposed services to service-account tokens, RBAC escalation, privileged pods; NetworkPolicies
applied only if aisec sees a CNI that enforces them (Calico, Cilium, the AWS VPC CNI agent...), and it says so
otherwise; AI workloads (Ray, Jupyter, model servers) if you run some.

**Check**: was the CNI detected correctly? A path through a pod that cannot really be reached? A cluster-admin binding
or an exposed dashboard it missed?

## 4. One of your Linux servers

**Why**: the host checks were written on a lab container; real servers have other distributions, firewalls,
backup tools and container setups.

**Prerequisites**: SSH access with a key, as a normal user (no sudo needed), a server you own.

```bash
uv run aisec recon host --target ssh://wens@web-1.example.com --name web-1 --authorized --out out/host.json
uv run aisec recon web --url https://example.com/ --scope example.com --authorized --out out/web.json
uv run aisec run -i out/host.json -i out/web.json
```

**Expect**: SSH settings, sockets on public addresses, firewall, pending security updates, reboot needed, failed
units, backups, containers (Docker / Podman), TLS and headers of the site.

The attack paths of the host, from a port the internet reaches to root:

```bash
uv run aisec paths out/host.json
```

**Check**: false positives (a port flagged that is filtered upstream, a backup tool not recognized), a step of a path
that you know does not hold, what `not looked at on host` says, anything it could not read (permission), how long it took. The hardening rules (accounts, sudo, cron, kernel settings,
set-user-ID programs) were written on GitHub's Ubuntu machines and on the official images of five other
distributions: a rule that fires on a server as its distribution ships it is a bug worth reporting.

Then look every version up, on this host and on anything else you inventoried:

```bash
uv run aisec research versions out/host.json out/web.json --out out/versions.json
uv run aisec run -i out/host.json -i out/web.json -i out/versions.json
```

**Check**: a package reported as vulnerable that your distribution already fixed (its own security feed says so),
or one you know is vulnerable that is missing.

## 5. A Windows machine - ticket #1

**Why**: the Windows inventory and the lookup of missing security updates have run on Windows Server 2022 and
2025, on Windows 11 and in Microsoft's Server Core image. The lookup of updates was checked with the values of a real
Windows 10 in French, but the whole inventory has never run on **Windows 10**, nor on a client Windows **in another
language than English**, and nothing has been read on a **32-bit Windows**: those are the most useful here.

On the machine itself, in PowerShell or Windows Terminal:

```bash
uv run aisec recon host --local --name pc-1 --out out/host.json
uv run aisec research versions out/host.json --out out/versions.json
uv run aisec run -i out/host.json -i out/versions.json
```

**Expect**: services, shares, SMB, WinRM, Remote Desktop, firewall, Microsoft Defender, scheduled tasks; then the
security updates the build is missing, with the KB to install, or "nothing missing".

**Check and send back**: the Windows edition and build (`winver`), whether the lookup named the product as
Microsoft does or said it does not know it, any part reported as not looked at, any traceback.

## 6. Your first hour as a new user

**Why**: `aisec init`, the modules, the radar and the dashboard were built and tested by the same hands. Nobody has
yet started from nothing with them.

Install it the way a user would, not from a checkout: `uv tool install ai-infra-sec`, or
`brew install MrWENS69/tap/ai-infra-sec`. Homebrew on macOS is checked on `main` and on a schedule, not for each
pull request: a real Mac is a useful check. Then (without `uv run` once installed that way):

```bash
uv run aisec doctor
uv run aisec init --profile host --profile containers
uv run aisec modules
uv run aisec doctor --suggest -c config/aisec.yaml
uv run aisec collect -c config/aisec.yaml
uv run aisec dashboard --kb data/aisec.db
```

**Check and send back**: where you had to guess (a message that did not say what to do next, a placeholder you
did not know how to fill), a module the radar suggested wrongly or should have suggested, what the dashboard
did not let you find.

## 7. The MCP gateway with a real AI client

**Why**: the gateway was tested with the MCP Python SDK client, Claude Code 2.1.358, Codex CLI 0.180.0 and VS Code 1.151.1
(a stdio server; its tools called by an extension, not by a model), not with Claude Desktop or Cursor.

```bash
uv run aisec scan mcp --user-configs                      # review your MCP servers first
uv run aisec mcp-gateway pending --pins mcp-pins.json --name github
uv run aisec mcp-gateway approve --pins mcp-pins.json --name github --all
uv run aisec mcp-gateway policy --pins mcp-pins.json --name github --tool create_issue --confirm
```

Wrap one stdio server in the client's configuration as shown in
[GETTING-STARTED section 26](GETTING-STARTED.md#26-mcp-gateway-approved-tools-only-tool-results-screened-aisec-mcp-gateway),
restart the client, list the tools (nothing appears before approval), approve, use a tool, then set `--confirm` on
one tool and call it.

**Expect**: tools appear only after approval; a call to a tool with `--confirm` shows a confirmation in the client
if it supports MCP elicitation, and an error otherwise; every decision in the log (`--log`).

**Check and send back**: the client and its version, whether it showed the confirmation, any tool that broke
through the gateway.

## 8. The exports in real tools

| Export | Command | Check |
|---|---|---|
| SIEM / data lake | `uv run aisec export ocsf --ndjson --out out/aisec.ocsf.ndjson` | imported without a mapping error; severity, resource, account / region and the stable id land in the right fields. For OpenSearch or Elasticsearch, add `--index-template` ([section 33](GETTING-STARTED.md#33-findings-to-a-siem-or-security-data-lake-ocsf)) |
| AI bill of materials | `uv run aisec export aibom --repo . --out out/aibom.cdx.json` | accepted by the CycloneDX tool you use; nothing missing from what you know runs |
| GitHub Security tab | `uv run aisec export sarif --out out/aisec.sarif` | only once the repository is public (or has GitHub Advanced Security) |

## 9. A few days of `aisec watch`

**Why**: the always-on loop ran for two days, on a machine that slept for a part of them: 18 cycles where about 40 were due. A
late cycle now says so. What was not seen yet: a week on a machine that stays up, and notifications.

```bash
uv run aisec watch -c config/aisec.yaml --interval 3600
uv run aisec collect -c config/aisec.yaml                 # last run and last error of each collector
```

Or deploy it with `deploy/` (container image and systemd timer, see the guide).

**Check after 3 to 7 days**: still running, no collector stuck in error, the trend in the report makes sense (new /
resolved), notifications useful rather than noisy (how many per day, with `notify: true`), size of `data/aisec.db`, memory
of the process each day, and the lines `this cycle is late`, if there are any.

## 10. Cloud logs, if you run models in a cloud

**Why**: the rules on cloud logs stand on the vendors' documentation and on recorded examples. Some techniques
have no rule at all because no real record was available.

```bash
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=bedrock.amazonaws.com > bedrock-events.json
uv run aisec ingest bedrock-events.json

gcloud logging read 'protoPayload.serviceName="aiplatform.googleapis.com"' --freshness=7d --format=json > vertex.json
uv run aisec ingest vertex.json
```

**Check**: a finding on an identity or a place that is ordinary for you (a false alarm), or a use you know was
odd that it did not report.

**Send back, names only**: for a record of an agent created in Amazon Bedrock, and for one of a log group, a log
stream or the objects of a log bucket being deleted: its `eventSource`, its `eventName`, and the names of the
fields under `requestParameters` (the names, never their values). Never the records themselves.

## 11. A training run of yours (`aisec scan training`)

**Why**: the scan was measured on three public datasets and on one small real fine-tuning run. It has never read
a pipeline somebody depends on.

```bash
uv run aisec scan training --data data/train.jsonl --code train/ --metrics results/all_results.json --write-baseline .aisec/training.json
uv run aisec scan training --data data/train.jsonl --code train/ --metrics results/all_results.json --baseline .aisec/training.json
```

Record a run you trust, then compare the next one. If you train an agent on what it did, add `--traces` with its
conversations; if you run a federated learning, `--rounds` with the folder of its rounds
([what they read](GETTING-STARTED.md#what-a-model-learns-from-without-a-data-file)). Both were measured on public
traces, on one real Flower run and in the lab, never on a system somebody depends on.

**Check and send back**: a "trigger" that is an ordinary new word of your data (how many rows, one label or
several), a setting reported that changes at every run for a good reason, an honest participant reported for the size
of its updates, how long it took for how many rows, a data format it could not read.

## 12. Optional: the prompt-injection guard on real traffic

Only if you put an LLM application in front of users. Record what the guard blocks or flags, then label it:

```bash
uv run aisec guard review
uv run aisec guard review --label 12 benign --by wens
uv run aisec guard eval --guard layered
```

Enough labelled real inputs (a few hundred) is what retraining or recalibrating the classifier would need.

## 13. Where your code, images, packages and models are kept

**Why**: these commands came with v0.8.0. GitLab was read on two real projects of gitlab.com, where each finding was compared
with the settings the API gives. Gitea, Harbor, Nexus, Artifactory (free edition) and MLflow were checked on real servers
started for that, never on one that a team uses. **Azure DevOps, Bitbucket and Weights & Biases have never
run on a real account**: they are written from the vendors' definitions, and are the most useful here.

Take a token that only reads and does not last; the section of each command in the
[guide](GETTING-STARTED.md) names its scopes.

```bash
export AZURE_DEVOPS_TOKEN=...
uv run aisec recon azure-devops --api https://dev.azure.com/<organization> --project <project>
export BITBUCKET_TOKEN=...
uv run aisec recon bitbucket --workspace <workspace> --repo <repository>
export WANDB_API_KEY=...
uv run aisec recon wandb --entity <team>
export GITLAB_TOKEN=...
uv run aisec recon gitlab --project <group>/<project>
uv run aisec run -i out/azure-devops-posture.json
```

**Expect**: GET requests only (Weights & Biases is asked by queries that change nothing), one line of what was read, then the
findings. What the token may not read is listed in one `...-posture-unreadable` finding, never taken for a pass.

**Check and send back**: a finding that the settings page contradicts, a setting you know is wrong and that is not
reported, any part listed as unreadable although the token has the scope, any traceback. Rule names and counts are
enough: no name of a project, no address.
