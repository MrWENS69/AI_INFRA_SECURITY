#!/usr/bin/env bash
# Local Kubernetes API server for the attack-path lab: etcd + kube-apiserver on 127.0.0.1, no kubelet, no Docker.
# Pods stay Pending; RBAC, services and pod specs are real API objects, which is all the analysis needs.
#
#   lab/k8s/start.sh [STATE_DIR]          # downloads pinned binaries (SHA-256 checked) on first run
#   export KUBECONFIG=STATE_DIR/kubeconfig && kubectl apply -f lab/k8s/scenario.yaml
#   uv run aisec recon k8s --paths
set -euo pipefail
STATE="${1:-${AISEC_K8S_STATE:-.lab-k8s}}"
K8S_VERSION="v1.33.4"
ETCD_VERSION="v3.5.17"
# SHA-256 recorded here (cross-checked with the published .sha256 / SHA256SUMS files); change with the versions
KUBE_APISERVER_SHA256="d4cf921f007c75a446fc66cd9e73cf245ec049459989a71e3ef2e346ddceed2e"
KUBECTL_SHA256="c2ba72c115d524b72aaee9aab8df8b876e1596889d2f3f27d68405262ce86ca1"
ETCD_TGZ_SHA256="eff6ac621d41711085d0f38fab17d8fa3705f6326c3ff11301a1f5a71fc94edd"
mkdir -p "$STATE/bin"
cd "$STATE"

if [ ! -x bin/kube-apiserver ] || [ ! -x bin/kubectl ]; then
  for pair in "kube-apiserver:$KUBE_APISERVER_SHA256" "kubectl:$KUBECTL_SHA256"; do
    b="${pair%%:*}"
    curl -sSfL --retry 3 --retry-delay 5 --retry-all-errors -o "bin/$b" "https://dl.k8s.io/release/$K8S_VERSION/bin/linux/amd64/$b"
    echo "${pair#*:}  bin/$b" | sha256sum -c -
    chmod +x "bin/$b"
  done
fi
if [ ! -x bin/etcd ]; then
  tgz="etcd-$ETCD_VERSION-linux-amd64.tar.gz"
  curl -sSfL --retry 3 --retry-delay 5 --retry-all-errors -O "https://github.com/etcd-io/etcd/releases/download/$ETCD_VERSION/$tgz"
  echo "$ETCD_TGZ_SHA256  $tgz" | sha256sum -c -
  tar -xzf "$tgz" --strip-components=1 -C bin "etcd-$ETCD_VERSION-linux-amd64/etcd" && rm "$tgz"
fi

[ -f sa.key ] || { openssl genrsa -out sa.key 2048 2>/dev/null && openssl rsa -in sa.key -pubout -out sa.pub 2>/dev/null; }
[ -f tokens.csv ] || echo "$(openssl rand -hex 16),lab-admin,1,system:masters" > tokens.csv
TOKEN="$(cut -d, -f1 tokens.csv)"
# EKS-style issuer: the moto lab (lab/aws/seed_moto.py) has an IAM OIDC provider and an IRSA role for it
ISSUER="https://oidc.eks.eu-west-1.amazonaws.com/id/AISECLAB00000000000000000000000"

nohup bin/etcd --data-dir etcd --listen-client-urls http://127.0.0.1:12379 \
  --advertise-client-urls http://127.0.0.1:12379 --listen-peer-urls http://127.0.0.1:12380 > etcd.log 2>&1 &
sleep 2
nohup bin/kube-apiserver --etcd-servers=http://127.0.0.1:12379 --bind-address=127.0.0.1 --secure-port=16443 \
  --advertise-address=127.0.0.1 --cert-dir=certs --token-auth-file=tokens.csv --authorization-mode=RBAC \
  --allow-privileged=true --service-cluster-ip-range=10.96.0.0/16 \
  --service-account-issuer="$ISSUER" --service-account-key-file=sa.pub \
  --service-account-signing-key-file=sa.key > apiserver.log 2>&1 &

cat > kubeconfig <<KUBECONFIG
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: "https://127.0.0.1:16443", insecure-skip-tls-verify: true}}]
users: [{name: lab-admin, user: {token: "$TOKEN"}}]
contexts: [{name: lab, context: {cluster: lab, user: lab-admin}}]
current-context: lab
KUBECONFIG
for _ in $(seq 1 60); do
  bin/kubectl --kubeconfig kubeconfig get --raw /readyz >/dev/null 2>&1 && { echo "lab API server ready: KUBECONFIG=$PWD/kubeconfig"; exit 0; }
  sleep 2
done
echo "API server did not become ready, see $PWD/apiserver.log" >&2; exit 1
