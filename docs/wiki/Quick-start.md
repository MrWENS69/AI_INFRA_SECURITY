# Quick start

```bash
uv run aisec audit ai ~/code/my-project      # every AI check of a project, one HTML report
uv run aisec doctor                          # what else is available here
```

Then the whole loop on local labs, nothing touching a real cloud:

```bash
MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]==5.2.7" moto_server -H 127.0.0.1 -p 15000 &
uv run aisec demo aws                        # attack paths -> proposal -> approval -> fix -> verification
```

How to read a report: severity is what the scanner says, **priority P0-P3** is aisec's triage (exploited in the wild,
public exploit, likely to be exploited, exposed, on an attack path). Start with P0.

The 15-minute tour: [docs/FIRST-STEPS.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/FIRST-STEPS.md). Every feature with its commands:
[docs/GETTING-STARTED.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/GETTING-STARTED.md).
