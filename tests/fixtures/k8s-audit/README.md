Audit events written by a real Kubernetes API server (v1.33, the lab API server of `lab/k8s`, `--audit-log-format=json`,
a Metadata-level policy so no request or response body is logged) while these steps ran: an administrator creates two
secrets in the `ml` namespace (`openai-api-key`, `db-password`) and a service account allowed to read them; the service
account reads both and fails to list pods; the administrator opens an exec session in `ml/vllm`, a port-forward to
`ml/notebook` and an exec session in `ci/builder` (the lab has no kubelet, so these end in 400 after the audit
record). Six events of the API server's own controllers are kept as background. The service account's token id
(`user.extra`) was removed.
