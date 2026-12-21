# Deploy

| Where | How | Guide |
|---|---|---|
| a server (rootless) | Podman quadlet or systemd timer with the signed image | [docs/DEPLOY.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md) |
| a Kubernetes cluster | Helm chart `deploy/helm/aisec`: `aisec watch` as a Deployment or one cycle as a CronJob, read-only RBAC, restricted pods, NetworkPolicy | [docs/DEPLOY.md, section 6](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/DEPLOY.md#6-in-a-kubernetes-cluster-helm) |
| CI | the GitHub Action, pre-commit hooks | [[CI integration]] |

```bash
helm install aisec deploy/helm/aisec -n aisec --create-namespace --set existingSecret=aisec-env
```

Notifications (Slack, e-mail, webhook): [docs/NOTIFICATIONS.md](https://github.com/MrWENS69/AI_INFRA_SECURITY/blob/main/docs/NOTIFICATIONS.md). Keys always come from
environment variables or secrets, never from configuration files.
