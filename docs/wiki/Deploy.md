# Deploy

| Where | How | Guide |
|---|---|---|
| a server (rootless) | Podman quadlet or systemd timer with the signed image | [docs/DEPLOY.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md) |
| a Kubernetes cluster | Helm chart `deploy/helm/aisec`: `aisec watch` as a Deployment or one cycle as a CronJob, read-only RBAC, restricted pods, NetworkPolicy | [docs/DEPLOY.md, section 6](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md#6-in-a-kubernetes-cluster-helm) |
| CI | the GitHub Action, pre-commit hooks, GitLab CI | [[CI integration]] |

```bash
helm install aisec deploy/helm/aisec -n aisec --create-namespace --set existingSecret=aisec-env
```

## Configure

```bash
aisec init --profile host --profile containers   # aisec.yaml and one file per module in config.d/
aisec config check -c config/aisec.yaml          # the main file and config.d/, before a cycle reads them
```

One file per thing you watch in `config.d/`; `aisec modules enable <id>` writes one, never over a file that
exists. What each module needs: [[Modules]]. A configuration that cannot be read stops the cycle: nothing is
looked at with half a configuration.

`aisec watch` keeps the files of every cycle in `out_dir` (about 2 MB per cycle with 2000 findings). `keep_runs: 100` in
`aisec.yaml` keeps those of the last 100 cycles. To watch the machine it runs on, a `recon-host` collector takes
`target: local` (not in a container).

## Read the results

- the report of each run (Markdown and HTML, with trends);
- `aisec dashboard --kb data/aisec.db`: a local page with the last run, the open findings, the proposed fixes and
  the audit trail. Read-only unless you ask: `--decide` lets you approve or refuse a fix from its page, `--apply`
  lets you apply an approved one ([docs/DASHBOARDS.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DASHBOARDS.md));
- exports: SARIF (GitHub code scanning), GitLab SAST, OCSF, Sigma rules, BloodHound CE, and the AI bill of materials
  (CycloneDX 1.6) with what changed between two (`aisec aibom diff`);
- notifications (Slack, e-mail, webhook): [docs/NOTIFICATIONS.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/NOTIFICATIONS.md).

Keys always come from environment variables or secrets, never from configuration files.
