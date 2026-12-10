#!/usr/bin/env bash
# Asks CoreDNS and `dedensd` the captures' questions on one kind cluster (D229), into OUT/coredns/ and OUT/dedensd/,
# a `.txt` per question as `capture.sh` files them: `just kind-golden` runs it, on the cluster `just kind-up` made
# and `KUBECONFIG` names, once `just image`'s `localhost/dedensd` is loaded in it, then compares. `dedensd` is deployed
# by `deploy/kubernetes/` through `golden/`, which says what it changes. Each question goes from the node, by the
# `dedens` binary `DEDENS` (static: the node has no libc of the host's) to each server's Service, back to back, so
# both see one cluster. `CONTAINER` is kind's provider, `docker` or `podman`. A cluster is asked once: `just kind-down` and
# `just kind-up` before the next.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
: "${KUBECONFIG:?the kubeconfig of the kind cluster}" "${CONTAINER:?docker or podman}" \
    "${DEDENS:?a static dedens binary}"
out="${1:?the directory of the answers}"
# shellcheck source=cluster.sh
source "$here/cluster.sh"
node=dedens-control-plane

if kubectl get namespace labelled > /dev/null 2>&1; then
    echo "golden.sh: this cluster was asked already; just kind-down, just kind-up" >&2
    exit 1
fi
rm -rf "$out"
mkdir -p "$out/coredns" "$out/dedensd"

objects
kubectl apply -k "$here/golden" > /dev/null
# Ready once the three lists made a version (D227).
kubectl -n dedensd rollout status deployment/dedensd --timeout=180s > /dev/null

declare -A address
address[coredns]="$(kubectl -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}')"
address[dedensd]="$(kubectl -n dedensd get service dedensd -o jsonpath='{.spec.clusterIP}')"
"$CONTAINER" cp "$DEDENS" "$node:/usr/local/bin/dedens"

# dns STEM ARG...: ask each server, its answer in SERVER/STEM.txt under the command line (`after-STEM` once `after`
# is set).
after=""
dns() {
    local stem="$after$1" server
    shift
    for server in coredns dedensd; do
        {
            echo "\$ dedens @${address[$server]} $*"
            "$CONTAINER" exec "$node" dedens "@${address[$server]}" "$@"
        } > "$out/$server/$stem.txt"
    done
}

sleep 10
for server in coredns dedensd; do
    until answer="$("$CONTAINER" exec "$node" dedens "@${address[$server]}" kubernetes.default.svc.cluster.local A)" \
        && [[ "$answer" == *NOERROR* ]]; do sleep 2; done
done
ask
change
ask_after
