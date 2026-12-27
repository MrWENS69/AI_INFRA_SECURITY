# First steps (about 15 minutes)

The short way in. Everything here is read-only or runs on local labs; nothing changes a real system without your
approval. The full reference is [GETTING-STARTED.md](GETTING-STARTED.md).

## 1. Install (3 minutes)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh          # uv, the only Python tool used here
git clone https://github.com/MrWENS69/AI_INFRA_SECURITY.git && cd AI_INFRA_SECURITY
uv sync --extra aws                                      # the exact locked versions, in .venv/
uv run aisec doctor                                      # what works on this machine, how to enable the rest
```

`doctor` lists each capability (AWS, Kubernetes, MCP, classifier, nuclei, Semgrep, container engine) as ready or
with the one command that enables it. The next steps need nothing else, except the approved fix of step 3.

## 2. A first report on one of your projects (2 minutes)

```bash
uv run aisec audit ai ~/code/my-project                  # any folder: MCP configs, CI workflows, docs, model files
xdg-open out/audit-ai/latest-report.html                 # macOS: open
```

Nothing is sent anywhere and no model is loaded. How to read the report:

- **Severity** (critical to info) is what the scanner says; **priority P0-P3** is what aisec says after triage:
  exploited in the wild (CISA KEV), likely to be exploited (EPSS), exposed to the internet, on an attack path.
  Start with P0.
- Each finding has a **proposal**: steps, and when it can be automated a policy waiting for your approval.
- The same scan also wrote `out/audit-ai/aibom.cdx.json`, the list of AI components of the project (CycloneDX).

## 3. The whole loop on local labs (5 minutes, no cloud account)

```bash
MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]==5.2.7" moto_server -H 127.0.0.1 -p 15000 &
uv run aisec demo aws                                    # a fake AWS account: recon, attack paths, the best fix
uv run aisec demo aws --approve                          # you approve: the fix runs and is verified
```

`--approve` runs the fix with [Cloud Custodian](https://cloudcustodian.io/), which is not one of the Python dependencies:
`uv tool install c7n --with c7n-azure --with c7n-gcp --prerelease allow`. Without it the command says so and changes nothing.

What you see: the attack paths from the internet to the account admin, the single fix that cuts the most paths,
the proposal, then the same paths after the fix. This is the loop aisec runs on real systems: **find, rank,
propose, approve, apply, verify**.

## 4. Your own scanner outputs (3 minutes)

aisec reads what your scanners already produce (Prowler, Semgrep, Trivy, Snyk, any SARIF, garak, promptfoo...):

```bash
uv run aisec run -i scans/semgrep.json -i scans/trivy.json   # your files; to try: tests/fixtures/semgrep.json, trivy.json
xdg-open out/latest-report.html
uv run aisec approvals list                              # fixes waiting for a human
```

Run it again later: the report shows what is new, what got fixed and the trend.

## 5. Then, what you have

| You have | Command | Guide |
|---|---|---|
| an AWS account | `uv run aisec recon aws --region eu-west-1 --paths` (read-only, `SecurityAudit` is enough) | [section 15](GETTING-STARTED.md#15-attack-paths-which-findings-chain-into-account-takeover) |
| a Kubernetes cluster | `uv run aisec recon k8s --paths --fixes` (current kubeconfig context) | [section 15](GETTING-STARTED.md#kubernetes-clusters) |
| a Linux server | `uv run aisec recon host --target ssh://wens@web-1.example.com --authorized` | [section 19](GETTING-STARTED.md#19-linux-hosts-read-only-checks-over-ssh-aisec-recon-host) |
| a website | `uv run aisec recon web --url https://example.com/ --scope example.com --authorized` | [section 21](GETTING-STARTED.md#21-sites-seen-from-outside-aisec-recon-web) |
| AI agents with MCP servers | `uv run aisec scan mcp --user-configs`, then the gateway | [sections 23 and 26](GETTING-STARTED.md#23-mcp-servers-given-to-ai-agents-aisec-scan-mcp) |
| an LLM application | `uv run aisec fuzz llm --lab` first; your own app only with written authorization | [section 9](GETTING-STARTED.md#9-fuzzing-your-own-llm-application-authorized-targets-only) |
| a SIEM | `uv run aisec export ocsf --ndjson` | [section 33](GETTING-STARTED.md#33-findings-to-a-siem-or-security-data-lake-ocsf) |
| a server to run it continuously | `uv run aisec watch -c config/aisec.yaml --interval 3600` | [section 5](GETTING-STARTED.md#5-always-on-mode) |

## Three rules aisec keeps for you

- **Read-only first**: every recon reads (Describe / List / Get, metadata only); secret values, environment values
  and file contents are never collected.
- **Your systems only**: fuzzers and web checks refuse non-lab targets unless you pass `--scope` and
  `--authorized` (`aisec/core/scope.py`).
- **Nothing destructive without you**: a fix that changes something waits in `aisec approvals` (dry-run first,
  then approve, then apply, then verify).

Tried it on a real system? [FIELD-TESTING.md](FIELD-TESTING.md) says what to check and what to report back.
