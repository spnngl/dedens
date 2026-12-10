#!/usr/bin/env bash
# Captures a kind cluster's API server and CoreDNS (D220), into `testdata/kubernetes/<minor>/`: `just kind-capture`
# runs it, on the cluster `just kind-up` made and `KUBECONFIG` names. A cluster is captured once: `just kind-down`
# and `just kind-up` before the next.
#
#   api/NAME.json   the bytes of a response, one request each; a list or an error is one line, a watch a line per event
#   api/NAME.txt    its request line, status and content type (never a credential: a token is said, not stored)
#   coredns/*.txt   a `dedens` command line and its answer
#   coredns/Corefile, coredns/IMAGE   what answered
#
# A request goes to the API server with `curl` and the client certificate of the kubeconfig, which is read into a
# directory removed at exit: no certificate, key or kubeconfig reaches a capture. `DEDENS` is the `dedens` command
# (default `cargo run -q -p dedens --`).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
: "${KUBECONFIG:?the kubeconfig of the kind cluster}"
# shellcheck source=cluster.sh
source "$here/cluster.sh"
read -ra dedens <<< "${DEDENS:-cargo run -q -p dedens --}"
dns_port=30053

minor="$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')"
minor="${minor#v}"
minor="${minor%.*}"
out="$here/$minor"
if kubectl get namespace labelled > /dev/null 2>&1; then
    echo "capture.sh: this cluster was captured already; just kind-down, just kind-up" >&2
    exit 1
fi
rm -rf "$out"
mkdir -p "$out/api" "$out/coredns"

creds="$(mktemp -d)"
trap 'rm -rf "$creds"' EXIT
kubeconfig() { kubectl config view --raw --minify -o jsonpath="$1"; }
kubeconfig '{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$creds/ca"
kubeconfig '{.users[0].user.client-certificate-data}' | base64 -d > "$creds/crt"
kubeconfig '{.users[0].user.client-key-data}' | base64 -d > "$creds/key"
server="$(kubeconfig '{.clusters[0].cluster.server}')"
client=(--cert "$creds/crt" --key "$creds/key")

# fetch NAME PATH [CURL ARG]...: GET PATH into api/NAME.json and its request into api/NAME.txt. The server answers a
# browser's pretty-printed JSON over several lines; a `User-Agent` of another name gets the one line.
# `NOTE=text` adds a line to the .txt.
fetch() {
    local name="$1" path="$2" status type
    shift 2
    read -r status type <<< "$(curl -sS --cacert "$creds/ca" -A dedens-capture -H 'Accept: application/json' \
        -o "$out/api/$name.json" -w '%{http_code} %{content_type}' "$@" "$server$path")"
    if [[ -z "$status" ]]; then exit 1; fi
    {
        echo "file: $name.json"
        echo "request: GET $path"
        echo "status: $status"
        echo "content-type: $type"
        if [[ -n "${NOTE:-}" ]]; then echo "note: $NOTE"; fi
    } > "$out/api/$name.txt"
}

# The `continue` token and the resource version of a list in a file.
continue_of() { sed -n 's/.*"continue":"\([^"]*\)".*/\1/p' "$1"; }
version_of() { sed -n '1s/^{"kind":"[A-Za-z]*","apiVersion":"[^"]*","metadata":{"resourceVersion":"\([0-9]*\)".*/\1/p' "$1"; }

# pages NAME PATH: the list of PATH by pages of two, NAME-page-N.json. `page_one` is the token the first gives.
pages() {
    local name="$1" path="$2" n=1 token="" query
    page_one=""
    while :; do
        query="limit=2"
        if [[ -n "$token" ]]; then query="$query&continue=$token"; fi
        fetch "$name-page-$n" "$path?$query" "${client[@]}"
        token="$(continue_of "$out/api/$name-page-$n.json")"
        if [[ $n == 1 ]]; then page_one="$token"; fi
        if [[ -z "$token" ]]; then break; fi
        n=$((n + 1))
    done
}

# watch NAME PATH VERSION SECONDS: the events of PATH after VERSION for SECONDS, bookmarks asked for.
watch() {
    fetch "$1" "$2?watch=true&allowWatchBookmarks=true&resourceVersion=$3&timeoutSeconds=$4" \
        --max-time "$(($4 + 20))" "${client[@]}"
}

# dns FILE ARG...: ask CoreDNS, the answer in coredns/FILE.txt under the command line (`after-FILE` once `after` is
# set).
after=""
dns() {
    local args=("@127.0.0.1" -p "$dns_port" "${@:2}")
    {
        echo "\$ dedens ${args[*]}"
        "${dedens[@]}" "${args[@]}"
    } > "$out/coredns/$after$1.txt"
}

objects
# CoreDNS is asked through kube-dns's own Service, which kind.yaml publishes on the node's port 30053.
kubectl -n kube-system patch service kube-dns --type=json -p '[
    {"op": "add", "path": "/spec/type", "value": "NodePort"},
    {"op": "add", "path": "/spec/ports/0/nodePort", "value": 30053},
    {"op": "add", "path": "/spec/ports/1/nodePort", "value": 30053}]' > /dev/null
sleep 10
until answer="$("${dedens[@]}" @127.0.0.1 -p "$dns_port" kubernetes.default.svc.cluster.local A)" \
    && [[ "$answer" == *NOERROR* ]]; do sleep 2; done

# The API group of the EndpointSlices.
fetch discovery-v1 /apis/discovery.k8s.io/v1 "${client[@]}"

# Lists, whole and by pages of two with their `continue` tokens.
fetch namespaces /api/v1/namespaces "${client[@]}"
fetch services /api/v1/services "${client[@]}"
fetch endpointslices /apis/discovery.k8s.io/v1/endpointslices "${client[@]}"
fetch endpointslices-db \
    '/apis/discovery.k8s.io/v1/namespaces/labelled/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Ddb' "${client[@]}"
pages namespaces /api/v1/namespaces
pages services /api/v1/services
pages endpointslices /apis/discovery.k8s.io/v1/endpointslices
expired_token="$page_one"

# CoreDNS: its image and Corefile, then a name of each shape.
kubectl -n kube-system get deployment coredns -o jsonpath='{.spec.template.spec.containers[0].image}' > "$out/coredns/IMAGE"
echo >> "$out/coredns/IMAGE"
kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}' > "$out/coredns/Corefile"

ask

# Watches on every resource the server reads, from the version of a list, while the objects change.
namespaces_version="$(version_of "$out/api/namespaces.json")"
services_version="$(version_of "$out/api/services.json")"
endpointslices_version="$(version_of "$out/api/endpointslices.json")"
watch namespaces-watch /api/v1/namespaces "$namespaces_version" 60 &
watch services-watch /api/v1/services "$services_version" 60 &
watch endpointslices-watch /apis/discovery.k8s.io/v1/endpointslices "$endpointslices_version" 60 &
sleep 3
change
ask_after
wait

# The churn: ten pods, then a rollout, then three, the slices of the namespace watched.
fetch churn-endpointslices-list /apis/discovery.k8s.io/v1/namespaces/churn/endpointslices "${client[@]}"
churn_version="$(version_of "$out/api/churn-endpointslices-list.json")"
watch churn-endpointslices-watch /apis/discovery.k8s.io/v1/namespaces/churn/endpointslices "$churn_version" 90 &
sleep 3
kubectl -n churn scale deployment/churn --replicas=10 > /dev/null
kubectl -n churn rollout status deployment/churn --timeout=180s > /dev/null
kubectl -n churn patch deployment churn -p '{"spec":{"template":{"metadata":{"annotations":{"rolled":"1"}}}}}' > /dev/null
kubectl -n churn rollout status deployment/churn --timeout=180s > /dev/null
kubectl -n churn scale deployment/churn --replicas=3 > /dev/null
wait

# The errors: a token without rights, a bad one, a version and a continue token the server no longer has (etcd
# compacted to the present).
token="$(kubectl -n plain create token no-rbac)"
NOTE="bearer token of the ServiceAccount plain/no-rbac, not stored" \
    fetch services-forbidden /api/v1/services -H "Authorization: Bearer $token"
NOTE="bearer token of the ServiceAccount plain/no-rbac, not stored" \
    fetch endpointslices-watch-forbidden "/apis/discovery.k8s.io/v1/endpointslices?watch=true&allowWatchBookmarks=true" \
    -H "Authorization: Bearer $token"
NOTE="a bearer token the server does not know, not stored" \
    fetch services-unauthorized /api/v1/services -H "Authorization: Bearer not-a-token"
node="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
now="$(kubectl create namespace compact -o jsonpath='{.metadata.resourceVersion}')"
kubectl -n kube-system exec "etcd-$node" -- etcdctl --endpoints=https://127.0.0.1:2379 \
    --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt \
    --key=/etc/kubernetes/pki/etcd/server.key compact "$now" > /dev/null
fetch endpointslices-continue-expired "/apis/discovery.k8s.io/v1/endpointslices?limit=2&continue=$expired_token" "${client[@]}"
watch endpointslices-watch-expired /apis/discovery.k8s.io/v1/endpointslices 1 5
kubectl delete namespace compact --wait=false > /dev/null
