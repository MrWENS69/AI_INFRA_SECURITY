A real Vault-compatible server in each state, recorded on 2026-12-24 with HashiCorp Vault 2.2.3 (the vendor's release,
SHA-256 checked) listening on the loopback of a throwaway machine. `scripts/secret_store_lab.sh` plays the same
states; the CI runs it with OpenBao.

- `store-*.json`: the inventories `aisec recon vault` wrote. `dev`: a development server (plain HTTP, storage in
  memory, its token named). `new`: a certificate, integrated storage (raft), never initialized. `sealed`: initialized with one
  key. `no-audit`: unsealed, no audit device. `audit`: one audit device, read by a token whose only policy is read and
  sudo on `sys/audit`. `forbidden`: a token with the default policy. `untrusted`: the certificate not verified, so that
  listener was asked nothing and given no token.
- `api-answers.json`: what the API itself answered to `/v1/sys/health`, `/v1/sys/seal-status` and `/v1/sys/audit` in
  those states, trimmed to the fields aisec reads. The HTTP codes that went with them: health 200 when unsealed, 501
  when not initialized, 503 when sealed; seal-status 200 in every state; audit 200 with the root token or the
  least-privileged one, 403 without a token, with a plain token and with a token that is not one.

No token, no unseal key and no cluster identifier is in these files.
