#!/bin/sh
# A real Vault-compatible server in each state, and what `aisec recon vault` says of it (#592).
#
#   sh scripts/secret_store_lab.sh /path/to/bao out/secret-store
#
# The first argument is the server's own program (OpenBao's `bao`, or HashiCorp's `vault`: same commands, same API).
# Everything listens on the loopback and lives in the folder given, which is emptied of its tokens and keys at the
# end. No token and no key is printed: the log of a development server holds its root token, so it is never shown
# and is deleted with the server; when a server does not start, its log is shown without the lines that name a
# token or a key. Used by the Linux probe workflow with the pinned OpenBao image.
set -eu
umask 077

server=$1
out=$2
lab="$out/lab"
dev=http://127.0.0.1:18200
tls=https://127.0.0.1:18210
mkdir -p "$lab/data"
export BAO_DISABLE_MLOCK=true VAULT_DISABLE_MLOCK=true

stop() {
    for pidfile in "$lab"/*.pid; do
        [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null || true
    done
    rm -f "$lab/init.json" "$lab/tls.key" "$lab"/*.token "$lab/dev.log"
}
trap stop EXIT

wait_for() {       # $1: the address, $2: the log of that server, $3: its authority. It answers whatever its state
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if curl -s -o /dev/null -m 2 ${3:+--cacert "$3"} "$1/v1/sys/seal-status"; then return 0; fi
        sleep 1
    done
    echo "$1 did not start. The end of its log, without the lines that name a token or a key:" >&2
    grep -v -i -e token -e 'unseal key' "$2" | tail -n 15 >&2
    return 1
}
cli() {            # the server's own command line, on the store with the certificate; the token comes from a file
    BAO_ADDR=$tls VAULT_ADDR=$tls BAO_CACERT="$lab/tls.crt" VAULT_CACERT="$lab/tls.crt" \
        BAO_TOKEN="$(cat "$lab/root.token")" VAULT_TOKEN="$(cat "$lab/root.token")" "$server" "$@"
}
check() { uv run python scripts/secret_store_check.py "$@"; }
unseal() {         # with the one key of the lab, then wait until the store answers requests (health: 200)
    cli operator unseal "$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['unseal_keys_b64'][0])" "$lab/init.json")" > "$lab/unseal.log"
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if [ "$(curl -s -o /dev/null -m 2 -w '%{http_code}' --cacert "$lab/tls.crt" "$tls/v1/sys/health")" = "200" ]; then return 0; fi
        sleep 1
    done
    echo "the store did not become active after it was unsealed" >&2; return 1
}

echo "== 1. a development server: plain HTTP on the loopback, storage in memory"
python3 -c "import secrets; print('lab-' + secrets.token_hex(12))" > "$lab/dev.token"
"$server" server -dev -dev-listen-address=127.0.0.1:18200 -dev-root-token-id="$(cat "$lab/dev.token")" > "$lab/dev.log" 2>&1 &
echo $! > "$lab/dev.pid"
wait_for "$dev" "$lab/dev.log"
AISEC_LAB_TOKEN="$(cat "$lab/dev.token")" uv run aisec recon vault --url "$dev" --token-env AISEC_LAB_TOKEN --out "$out/store-dev.json"
check "$out/store-dev.json" --expect vault-no-tls --expect vault-storage-in-memory --expect vault-audit-disabled \
    --absent vault-sealed --absent vault-not-initialized --absent not-tested:vault-audit --absent vault-single-unseal-key
kill "$(cat "$lab/dev.pid")"; rm -f "$lab/dev.pid" "$lab/dev.token" "$lab/dev.log"

echo "== 2. a server with a certificate and storage that lasts, never initialized"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$lab/tls.key" -out "$lab/tls.crt" -days 90 -subj "/CN=aisec-lab" \
    -addext "subjectAltName=IP:127.0.0.1" > "$lab/openssl.log" 2>&1
cat > "$lab/server.hcl" <<EOF
storage "raft" {
  path    = "$lab/data"
  node_id = "lab"
}
listener "tcp" {
  address       = "127.0.0.1:18210"
  tls_cert_file = "$lab/tls.crt"
  tls_key_file  = "$lab/tls.key"
}
disable_mlock = true
api_addr      = "$tls"
cluster_addr  = "https://127.0.0.1:18211"
ui            = false
EOF
start() {
    "$server" server -config="$lab/server.hcl" > "$lab/server.log" 2>&1 &
    echo $! > "$lab/server.pid"
    wait_for "$tls" "$lab/server.log" "$lab/tls.crt"
}
start
uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" --out "$out/store-new.json"
check "$out/store-new.json" --expect vault-not-initialized --expect not-tested:vault-audit \
    --absent vault-no-tls --absent vault-tls-certificate-not-verified --absent vault-sealed --absent vault-storage-in-memory

echo "== 3. initialized with one key, and sealed"
BAO_ADDR=$tls VAULT_ADDR=$tls BAO_CACERT="$lab/tls.crt" VAULT_CACERT="$lab/tls.crt" \
    "$server" operator init -key-shares=1 -key-threshold=1 -format=json > "$lab/init.json"
python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['root_token'])" "$lab/init.json" > "$lab/root.token"
AISEC_LAB_TOKEN="$(cat "$lab/root.token")" uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" \
    --token-env AISEC_LAB_TOKEN --out "$out/store-sealed.json"
check "$out/store-sealed.json" --expect vault-sealed --expect vault-single-unseal-key --expect not-tested:vault-audit \
    --audit-reason "the store is sealed" --absent vault-not-initialized

echo "== 4. unsealed, no audit device"
unseal
AISEC_LAB_TOKEN="$(cat "$lab/root.token")" uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" \
    --token-env AISEC_LAB_TOKEN --out "$out/store-no-audit.json"
check "$out/store-no-audit.json" --expect vault-audit-disabled --absent vault-sealed --absent not-tested:vault-audit

echo "== 5. an audit device, read by a token that has one policy: read and sudo on sys/audit"
if ! cli audit enable file file_path="$lab/audit.log" > "$lab/audit-enable.log" 2>&1; then
    # OpenBao (2.3.2 and later) refuses an audit device created through its API: it is declared in the server's
    # configuration. Any other refusal stops the lab.
    grep -q "config-based audit device" "$lab/audit-enable.log" || { cat "$lab/audit-enable.log" >&2; exit 1; }
    echo "this server takes its audit devices from its configuration: one is declared there, and it is restarted"
    cat >> "$lab/server.hcl" <<EOF
audit "file" "to-file" {
  description = "aisec lab"
  options {
    file_path = "$lab/audit.log"
  }
}
EOF
    kill "$(cat "$lab/server.pid")"; sleep 1
    start
    unseal
fi
printf 'path "sys/audit" {\n  capabilities = ["read", "sudo"]\n}\n' > "$lab/audit-read.hcl"
cli policy write aisec-audit-read "$lab/audit-read.hcl" > "$lab/policy.log"
cli token create -policy=aisec-audit-read -ttl=20m -field=token > "$lab/least.token"
cli token create -policy=default -ttl=20m -field=token > "$lab/plain.token"
AISEC_LAB_TOKEN="$(cat "$lab/least.token")" uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" \
    --token-env AISEC_LAB_TOKEN --out "$out/store-audit.json"
check "$out/store-audit.json" --absent vault-audit-disabled --absent not-tested:vault-audit --absent vault-sealed

echo "== 6. a token that may not read the audit devices: not looked at, never 'no audit device'"
AISEC_LAB_TOKEN="$(cat "$lab/plain.token")" uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" \
    --token-env AISEC_LAB_TOKEN --out "$out/store-forbidden.json"
check "$out/store-forbidden.json" --expect not-tested:vault-audit --audit-reason "may not read sys/audit" --absent vault-audit-disabled

echo "== 7. the certificate not verified: said, the state is not read from such a listener, and the token is not sent"
before=$(grep -c '"path":"sys/audit"' "$lab/audit.log" || true)
AISEC_LAB_TOKEN="$(cat "$lab/least.token")" uv run aisec recon vault --url "$tls" --token-env AISEC_LAB_TOKEN \
    --out "$out/store-untrusted.json"
check "$out/store-untrusted.json" --expect vault-tls-certificate-not-verified --expect not-tested:vault-state \
    --expect not-tested:vault-audit --audit-reason "the token was not sent" --absent vault-audit-disabled \
    --absent vault-single-unseal-key --absent vault-sealed
after=$(grep -c '"path":"sys/audit"' "$lab/audit.log" || true)
echo "requests to sys/audit in the store's own audit log: $before before, $after after"
[ "$before" = "$after" ] || { echo "the token was sent to a listener whose certificate was not verified" >&2; exit 1; }
[ "$before" -gt 0 ] || { echo "the audit log holds no request to sys/audit: the comparison proves nothing" >&2; exit 1; }

echo "== 8. nothing that answers as a store: nothing is written, and the command says so"
kill "$(cat "$lab/server.pid")"; rm -f "$lab/server.pid"; sleep 1
if uv run aisec recon vault --url "$tls" --ca-cert "$lab/tls.crt" --out "$out/store-gone.json"; then
    echo "a store that does not answer was read as one" >&2; exit 1
fi
[ ! -e "$out/store-gone.json" ] || { echo "an inventory was written for a store that did not answer" >&2; exit 1; }
echo "all states read as expected"
