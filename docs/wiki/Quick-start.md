# Quick start

```bash
aisec audit ai ~/code/my-project      # every AI check of a project, one HTML report
aisec doctor                          # what else is available here
```

From a checkout, the same commands start with `uv run`. `aisec audit ai` writes `out/audit-ai/latest-report.html`:
MCP configurations and agent settings, AI agents in GitHub Actions, documents meant for a RAG pipeline, model files.
Nothing is sent anywhere, no model is loaded.

## Watch your own systems

```bash
aisec init --profile host --profile containers    # writes config/aisec.yaml and one file per module in config/config.d/
aisec modules                                     # every module, and its state here
aisec doctor --suggest -c config/aisec.yaml       # what runs on this machine that nothing watches yet
aisec collect -c config/aisec.yaml                # run the collectors that are due, once
aisec dashboard --kb data/aisec.db                # a local page: the last run, open findings, proposed fixes
```

Profiles: `host`, `containers`, `ai-agents`, `web`, `k8s`, `cloud`, `code`. More in [[Modules]] and [[Deploy]].

## The whole loop on local labs

Nothing touches a real cloud:

```bash
MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]==5.2.7" moto_server -H 127.0.0.1 -p 15000 &
uv run aisec demo aws                        # attack paths -> proposal -> approval -> fix -> verification
```

## Reading a report

Severity is what the scanner says; **priority P0-P3** is aisec's triage (exploited in the wild, public exploit,
likely to be exploited, exposed, on an attack path). Start with P0. A finding whose rule starts with `not-tested:`
says what was **not** looked at: no result is never shown as a pass.

The 15-minute tour: [docs/FIRST-STEPS.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/FIRST-STEPS.md). Every feature with its commands:
[docs/GETTING-STARTED.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md).
