# Field testing: what has never run on a real system

Everything below works on the local labs and in CI (500+ tests). What has not happened yet is a run on real
systems, and every time aisec met a real system so far (a real API server, real Docker / Podman, real models, real
scanner output) it found bugs the labs hid. These tests are in order of value; each one says what to run, what to
expect, and what to send back.

Read-only throughout: no test here asks you to approve or apply a fix on a production system.

## What to send back, and what never to send

Send: the summary lines aisec prints, counts (paths, findings per severity), the title of any finding you think is
wrong and why, error messages and tracebacks, how long it took.

Never send: credentials or tokens, and not the raw inventories or reports either. They hold account ids, ARNs,
hostnames, IP addresses and user names. Paste a finding's title and your explanation, not the file.

## 1. A real AWS account (read-only) - ticket #39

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

**Check**: for each path, is every step true in the console? Is an obvious path missing (a public bucket, an admin
user without MFA, an instance with IMDSv1 and an admin role)? Any traceback.

**Do not**: `aisec approvals apply --execute` on this account during the test.

## 2. A real Kubernetes cluster (with nodes)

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

## 3. One of your Linux servers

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

**Check**: false positives (a port flagged that is filtered upstream, a backup tool not recognized), anything it
could not read (permission), how long it took.

## 4. The MCP gateway with a real AI client

**Why**: the gateway was tested with the MCP Python SDK client, not with Claude Desktop, Claude Code, Cursor or VS
Code.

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

## 5. The exports in real tools

| Export | Command | Check |
|---|---|---|
| SIEM / data lake | `uv run aisec export ocsf --ndjson --out out/aisec.ocsf.ndjson` | imported without a mapping error; severity, resource, account / region and the stable id land in the right fields |
| AI bill of materials | `uv run aisec export aibom --repo . --out out/aibom.cdx.json` | accepted by the CycloneDX tool you use; nothing missing from what you know runs |
| GitHub Security tab | `uv run aisec export sarif --out out/aisec.sarif` | only once the repository is public (or has GitHub Advanced Security) |

## 6. A few days of `aisec watch`

**Why**: the always-on loop (collectors, drift, notifications) has never run for days.

```bash
uv run aisec watch -c config/aisec.yaml --interval 3600
uv run aisec collect -c config/aisec.yaml                 # last run and last error of each collector
```

Or deploy it with `deploy/` (container image and systemd timer, see the guide).

**Check after 3 to 7 days**: still running, no collector stuck in error, the trend in the report makes sense (new /
resolved), notifications useful rather than noisy (how many per day), size of `data/aisec.db`.

## 7. Optional: the prompt-injection guard on real traffic

Only if you put an LLM application in front of users. Record what the guard blocks or flags, then label it:

```bash
uv run aisec guard review
uv run aisec guard review --label 12 benign --by wens
uv run aisec guard eval --guard layered
```

Enough labelled real inputs (a few hundred) is what retraining or recalibrating the classifier would need.
