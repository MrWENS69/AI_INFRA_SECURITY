# Running aisec on a server or in a cluster

aisec can watch your servers and sites from a small rootless container on one of them (or on any machine that
reaches them): collectors on a schedule, triage, reports, notifications, fixes waiting for your approval.

## 1. Get the image

Published images (amd64 and arm64) are on GitHub's registry: `ghcr.io/mrwens69/aisec:<version>` for each release
(`latest` for the newest, `<major>.<minor>` for the newest patch), `edge` for the last commit of `main`. Each one is
scanned with Trivy before it is pushed, signed with cosign (keyless) and carries its SBOM and build provenance.
Check it before you run it:

```bash
podman pull ghcr.io/mrwens69/aisec:latest
cosign verify ghcr.io/mrwens69/aisec:latest \
  --certificate-identity-regexp '^https://github.com/MrWENS69/AI_INFRA_SECURITY/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/mrwens69/aisec:latest --repo MrWENS69/AI_INFRA_SECURITY
```

Then use `ghcr.io/mrwens69/aisec:<version>` (better: `@sha256:<digest>`) wherever the steps below say
`localhost/aisec:latest`. Or build it yourself:

```bash
git clone https://github.com/MrWENS69/AI_INFRA_SECURITY.git && cd AI_INFRA_SECURITY
podman build -f deploy/Containerfile -t localhost/aisec:latest .
podman run --rm localhost/aisec:latest doctor          # what is available inside the image
```

The image: pinned base images (digests), uv and the locked dependencies, Trivy and nuclei pinned and checked against
their SHA-256 for amd64 and arm64 (nuclei's templates live in the data volume, `/data/nuclei-templates`), an SSH
client and OpenSSL for `recon-host` / `recon-web`, a non-root user (uid 10001). Semgrep runs through `uvx` when
`aisec sast` needs it.

A folder of the host mounted into the container must be writable by that user: with rootless Podman,
`--userns keep-id:uid=10001,gid=10001` makes that user the account that starts the container, as the unit files
in `deploy/` do. A command that may not write says so in a
line (`permission denied: ... cannot be written. This command runs as uid 10001, ...`) and exits 2. The image has
no `ss` program: `aisec doctor --suggest` says that the listening ports were not read, and suggests from the
programs, the files and what `--installed` names.

**What goes into it is yours to choose.** Each optional part has a build argument:

| Argument | Default | What it brings | Needed by |
|---|---|---|---|
| `WITH_AWS` | 1 | boto3 (the `aws` extra) | `aisec recon aws`, the `recon-aws` collector |
| `WITH_ANTHROPIC` | 1 | the Claude client (the `anthropic` extra) | explanations and fixes written by Claude (`AISEC_LLM=anthropic`) |
| `WITH_MCP` | 0 | the MCP SDK (the `mcp` extra) | the lab MCP server, the live tests of the gateway |
| `WITH_DOCS` | 1 | the PDF reader (the `docs` extra) | PDF files in `aisec scan docs` and the `scan-docs` collector |
| `WITH_TRIVY` | 1 | Trivy | `aisec scan image`, the `sbom` collector on images and lockfiles |
| `WITH_NUCLEI` | 1 | nuclei | `aisec scan nuclei`, the `scan-nuclei` collector |
| `WITH_TRUFFLEHOG` | 0 | TruffleHog | `aisec scan secrets`, the `scan-secrets` collector |
| `WITH_KUBESCAPE` | 0 | Kubescape | `aisec scan kubescape`, the `scan-kubescape` collector |
| `WITH_TESSERACT` | 0 | the tesseract OCR engine | `aisec scan docs --ocr`, the `scan-docs` collector with `ocr: true` |

The defaults are what the published image has always held, and the PDF reader since v0.7.4 (pure Python, about
4 MB): nothing else changes for a deployment that uses it.

Common combinations:

```bash
# a host, its containers and what AI agents are given (the "light" image): no AWS, no Claude client, no nuclei
podman build -f deploy/Containerfile --build-arg WITH_AWS=0 --build-arg WITH_ANTHROPIC=0 --build-arg WITH_NUCLEI=0 \
  -t localhost/aisec:light .
# cloud and web: the default
podman build -f deploy/Containerfile -t localhost/aisec:latest .
# everything, the optional scanners included
podman build -f deploy/Containerfile --build-arg WITH_MCP=1 --build-arg WITH_TRUFFLEHOG=1 --build-arg WITH_KUBESCAPE=1 \
  -t localhost/aisec:full .
```

What the light image still does: `recon-host` (Linux and Windows), the images and packages of the containers it
finds (`sbom`, with Trivy), `scan-mcp`, `scan-agent-config`, `scan-docs`, `scan-model`, `recon-web`, `recon-vault`,
`recon-k8s`, the Semgrep profiles, the threat intelligence, reports and notifications. What it does not: the AWS
inventory, Claude's explanations (the proposed fixes then come from the catalogue), nuclei.

**The light image is published too**, under the same name with tags that end in `-light`:
`ghcr.io/mrwens69/aisec:<version>-light`, `:latest-light`, and `:light` for the latest release. It is built, scanned,
signed and attested like the other one, for amd64 and arm64; verify it the same way.

**A part that is not there is named.** A command that needs one says which, and how to get it, and exits 2:

```text
$ aisec recon aws
nothing was looked at: boto3 is not installed, and this needs it: the AWS inventory and its attack paths (aisec
recon aws, the recon-aws collector). To get it: `uv sync --extra aws` in a checkout, or `uv tool install
'ai-infra-sec[aws]'`; in the server image, `--build-arg WITH_AWS=1` (it is built in unless the image was built with 0).
```

A scheduled collector that needs one fails at each cycle with the same sentence, and `aisec doctor` (which the
image runs as `podman run --rm <image> doctor`) lists it as a failing check when the configuration schedules that
collector: a configuration and an image that do not go together are said before the first cycle, not found in a log.

Two scanners are off by default, so the published images do not carry them:

```bash
podman build -f deploy/Containerfile --build-arg WITH_TRUFFLEHOG=1 --build-arg WITH_KUBESCAPE=1 -t localhost/aisec:scanners .
```

- `WITH_TRUFFLEHOG=1`: TruffleHog, for `aisec scan secrets` and the `scan-secrets` collector. It is AGPL-3.0;
  aisec runs it as a separate program. The image you build then contains it.
- `WITH_KUBESCAPE=1`: Kubescape, for `aisec scan kubescape` and the `scan-kubescape` collector. Its binary is
  about 300 MB.

A third part is off by default: `WITH_TESSERACT=1` installs the tesseract OCR engine from the packages of the
image's distribution, for `aisec scan docs --ocr` and the `scan-docs` collector with `ocr: true`. It reads the text
images show, at about half a second an image; without it that text is reported as not looked at. It adds 34 MiB
to the image, as the image workflow measures it with and without the engine.

Both are pinned and checked against the SHA-256 of their release, for amd64 and arm64, and follow the weekly
check of pinned tools. Without them, a configuration that schedules one of these two collectors fails at each
cycle with "is not on the PATH".

## 2. Configure

```bash
mkdir -p ~/.config/aisec/ssh && chmod 700 ~/.config/aisec
cp deploy/aisec.yaml.example ~/.config/aisec/aisec.yaml      # collectors: recon-host, recon-web, sbom, intel
cp deploy/aisec.env.example ~/.config/aisec/aisec.env && chmod 600 ~/.config/aisec/aisec.env
ssh-keygen -t ed25519 -N "" -f ~/.config/aisec/ssh/id_ed25519   # a key for a dedicated, unprivileged user
ssh-keyscan -H <host> > ~/.config/aisec/ssh/known_hosts         # check the fingerprint out of band
```

Fill `aisec.yaml` (`<...>` placeholders) and the variables you use in `aisec.env` (notifications, LLM). aisec does
not start on a configuration that still holds a placeholder, and says which one is left:

```bash
podman run --rm -v ~/.config/aisec:/config:ro,Z localhost/aisec:latest config check -c /config/aisec.yaml
```

Or let the image write a first configuration for you, the same way as on a host (`aisec init`, docs/GETTING-STARTED.md
section 5): it writes `aisec.yaml`, `config.d/` and `aisec.env` (names only), and never replaces a file.

```bash
podman run --rm -v ~/.config/aisec:/config:Z localhost/aisec:latest init --dir /config --data /data --profile host --profile containers
```

The same folder can hold `config.d/`, one file per thing that is watched (`~/.config/aisec/config.d/10-host.yaml`):
the mount above gives it to the container, and it is read after `aisec.yaml` (docs/GETTING-STARTED.md, section 5).
With the Helm chart, the fragments are the values of `configFragments` (section 6).

The module radar (`aisec doctor --suggest`, and a section of each report) says what runs on the hosts aisec inspects
that no module watches yet. This mount is read-only, so the radar never changes the configuration from inside the
container, even with `radar: enable-read-only`: it recommends, and you add the fragment on the host.

On the
inspected hosts, create an unprivileged user with the public key; for its containers to be visible, it must be the
user that runs them (rootless Podman), or a member of the group that reaches the Docker daemon.

## 3. Run it

Either continuously (Podman quadlet, `aisec watch`):

```bash
mkdir -p ~/.config/containers/systemd && cp deploy/aisec.container ~/.config/containers/systemd/
systemctl --user daemon-reload && systemctl --user start aisec
loginctl enable-linger "$USER"                                  # keeps user services running after logout
journalctl --user -u aisec -f
```

or once a day (systemd timer, one cycle per run):

```bash
cp deploy/aisec-cycle.service deploy/aisec-cycle.timer ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now aisec-cycle.timer
systemctl --user list-timers aisec-cycle.timer
```

Both run the container read-only, with every capability dropped, `no-new-privileges`, and the config and SSH
material mounted read-only. Secrets stay in `aisec.env` on the server (or Podman secrets: see the commented
`Secret=` line in the quadlet), never in the repository.

## 4. Read the results

The named volume `aisec-data` holds the knowledge base and the reports:

Each run writes `latest-report.md` and a self-contained `latest-report.html` (no external resource, opens offline;
`AISEC_EMAIL_ATTACH_REPORT=1` sends it with the daily `reports` mail):

```bash
podman run --rm -v aisec-data:/data --entrypoint cat localhost/aisec:latest /data/out/latest-report.html > report.html
podman run --rm -v aisec-data:/data --entrypoint cat localhost/aisec:latest /data/out/latest-report.md
podman run --rm -v aisec-data:/data localhost/aisec:latest approvals list --kb /data/aisec.db
podman run --rm -v aisec-data:/data localhost/aisec:latest approvals approve <id> --by wens --kb /data/aisec.db
```

Fixes for hosts and sites are proposals with verification steps: aisec never changes the inspected servers.

## 5. Update

```bash
git pull && podman build -f deploy/Containerfile -t localhost/aisec:latest .
systemctl --user restart aisec        # or wait for the next timer run
```

The CI builds this image and runs `aisec doctor` and a cycle on a sample report in it on every PR.

## 6. In a Kubernetes cluster (Helm)

The chart in `deploy/helm/aisec` runs the same image in a cluster and scans the cluster it runs in, read-only:

```bash
kubectl create namespace aisec
kubectl -n aisec create secret generic aisec-env --from-literal=SLACK_WEBHOOK_URL=...   # optional, never in values
helm install aisec deploy/helm/aisec -n aisec --set existingSecret=aisec-env
helm install aisec deploy/helm/aisec -n aisec --set mode=cycle --set schedule="17 */6 * * *"   # or one cycle per run
```

| What | Default | Why |
|---|---|---|
| `mode` | `watch`: a Deployment running `aisec watch` | `cycle`: a CronJob running one cycle on `schedule` (one writer of the knowledge base either way) |
| `config` | `intel` and `recon-k8s` with `in_cluster: true` | the whole `aisec.yaml` (see `config/aisec.example.yaml`), mounted read-only; paths under `/data` |
| `configFragments` | none | the files of `config.d/`, beside `aisec.yaml` in the pod: one entry per file, its name and its content (`20-agents.yaml: {collect: [...]}`). `aisec modules show <id>` and docs/MODULES.md give the fragment of each module. A change restarts the pod |
| pods | non-root (uid 10001), read-only root filesystem, no capabilities, seccomp `RuntimeDefault`, no privilege escalation | passes the restricted Pod Security profile and this repository's Kyverno policies (`policies/kubernetes/high-priority-kyverno.yml` for Kyverno 1.20 and later, `policies/kubernetes/legacy/` for 1.19 and older) |
| `rbac` | a ClusterRole with get / list / watch on what the attack graph needs, nothing else (of ConfigMaps: only the one named `kyverno`, to know what Kyverno does not check; of Gatekeeper's configuration: only its `Config` named `config`) | `rbac.secretNames=true` adds `list secrets` so paths can end at the secrets a pod reads. Kubernetes cannot limit that to metadata: it also lets the service account read secret data (aisec only asks for names) |
| `networkPolicy` | no ingress; egress to DNS and TCP 443 / 6443 | narrow `networkPolicy.egress` to your API server and proxy |
| `persistence` | a 2 GiB PersistentVolumeClaim for `/data` (knowledge base, reports, intel cache) | `persistence.existingClaim` to reuse one |
| `image` | `ghcr.io/mrwens69/aisec:<appVersion>` | `image.digest=sha256:...` pins it |
| `serviceAccount.annotations` | none | e.g. `eks.amazonaws.com/role-arn` of a read-only role to add `recon-aws` (EKS: one graph for the cluster and the account) |

The reports are on the volume (`/data/out/latest-report.html`). In `cycle` mode, run one now with
`kubectl -n aisec create job --from=cronjob/aisec aisec-now`. The CI installs the chart on a kind cluster with the
image of each change and checks that a cycle sees the cluster (`.github/workflows/kubernetes-deploy.yml`).
