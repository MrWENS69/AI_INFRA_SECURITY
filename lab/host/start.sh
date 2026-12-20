#!/usr/bin/env bash
# Build and start the weak host lab for `aisec recon host`. Ports are bound to 127.0.0.1 only.
#   lab/host/start.sh [STATE_DIR]      -> ssh://lab@127.0.0.1:12222, key and known_hosts in STATE_DIR
#   uv run aisec recon host --target ssh://lab@127.0.0.1:12222 --identity STATE_DIR/id_ed25519 \
#       --known-hosts STATE_DIR/known_hosts --name lab
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="${1:-${AISEC_HOST_STATE:-.lab-host}}"
ENGINE="${CONTAINER_ENGINE:-$(command -v podman || command -v docker)}"
mkdir -p "$STATE"
[ -f "$STATE/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C aisec-lab -f "$STATE/id_ed25519"
"$ENGINE" build -q -t aisec-host-lab -f "$HERE/Containerfile" "$HERE" >/dev/null
"$ENGINE" rm -f aisec-host-lab >/dev/null 2>&1 || true
"$ENGINE" run -d --name aisec-host-lab -e AUTHORIZED_KEY="$(cat "$STATE/id_ed25519.pub")" \
  -p 127.0.0.1:12222:22 -p 127.0.0.1:18080:80 -p 127.0.0.1:18443:443 aisec-host-lab >/dev/null
: > "$STATE/known_hosts"
for _ in $(seq 1 30); do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$STATE/known_hosts" \
      -i "$STATE/id_ed25519" -p 12222 lab@127.0.0.1 true 2>/dev/null && break
  sleep 1
done
echo "host lab ready: ssh://lab@127.0.0.1:12222 (identity $STATE/id_ed25519, known_hosts $STATE/known_hosts)"
