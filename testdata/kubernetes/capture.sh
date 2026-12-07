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

# dns FILE NAME TYPE: ask CoreDNS, the answer in coredns/FILE.txt under the command line (`after-FILE` once `after` is
# set).
after=""
dns() {
    local args=("@127.0.0.1" -p "$dns_port" "${@:2}")
    {
        echo "\$ dedens ${args[*]}"
        "${dedens[@]}" "${args[@]}"
    } > "$out/coredns/$after$1.txt"
}
# dns_svc NAME TYPE...: NAME under labelled.svc.cluster.local, for each TYPE.
dns_svc() {
    local name="$1" type
    shift
    for type in "$@"; do dns "$name.$type" "$name.labelled.svc.cluster.local" "$type"; done
}

kubectl apply -f "$here/objects.yaml" > /dev/null
# CoreDNS is asked through kube-dns's own Service, which kind.yaml publishes on the node's port 30053.
kubectl -n kube-system patch service kube-dns --type=json -p '[
    {"op": "add", "path": "/spec/type", "value": "NodePort"},
    {"op": "add", "path": "/spec/ports/0/nodePort", "value": 30053},
    {"op": "add", "path": "/spec/ports/1/nodePort", "value": 30053}]' > /dev/null
kubectl -n labelled rollout status deployment/web --timeout=180s > /dev/null
kubectl -n labelled rollout status statefulset/db --timeout=180s > /dev/null
kubectl -n plain rollout status deployment/web --timeout=180s > /dev/null
kubectl -n labelled wait --for=condition=Ready pod/terminating --timeout=180s > /dev/null
kubectl -n labelled wait --for=jsonpath='{.status.phase}'=Running pod/never-ready pod/never-ready-published \
    --timeout=180s > /dev/null
kubectl -n kube-system rollout status deployment/coredns --timeout=180s > /dev/null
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

dns_svc named-ports A AAAA TXT
dns_svc unnamed-port A
dns_svc dual-stack A AAAA
dns_svc ipv6-only A AAAA
dns_svc db A AAAA
dns_svc db-0.db A AAAA
dns_svc db-1.db A AAAA
dns_svc publish-not-ready A
dns_svc not-ready A
dns_svc terminating A
dns_svc going.terminating A
dns_svc external-name A AAAA CNAME
dns_svc external-name-address A AAAA CNAME
dns_svc manual A AAAA
dns_svc manual-a.manual A
dns_svc nonexistent A
dns_svc _http._tcp.named-ports SRV
dns_svc _dns._udp.named-ports SRV
dns_svc _tcp.named-ports SRV
dns_svc _http._udp.named-ports SRV
dns_svc _http._tcp.unnamed-port SRV
dns_svc _http._tcp.dual-stack SRV
dns_svc _sql._tcp.db SRV
dns_svc _statsd._udp.db SRV
dns_svc _sql._tcp.db-0.db SRV
dns_svc _http._tcp.publish-not-ready SRV
dns_svc _http._tcp.not-ready SRV
dns_svc _http._tcp.terminating SRV
dns_svc _http._tcp.external-name SRV
dns_svc _http._tcp.manual SRV
dns named-ports.upper "NAMED-PORTS.Labelled.SVC.Cluster.Local" A
dns web.plain.A web.plain.svc.cluster.local A
dns _http._tcp.web.plain.SRV _http._tcp.web.plain.svc.cluster.local SRV
dns kubernetes.default.A kubernetes.default.svc.cluster.local A
dns kube-dns.kube-system.A kube-dns.kube-system.svc.cluster.local A
dns _dns._udp.kube-dns.kube-system.SRV _dns._udp.kube-dns.kube-system.svc.cluster.local SRV
dns nonexistent-namespace.A anything.nonexistent.svc.cluster.local A
dns labelled.svc.A labelled.svc.cluster.local A
dns svc.A svc.cluster.local A
dns apex.SOA cluster.local SOA
dns apex.NS cluster.local NS
dns svc.SOA labelled.svc.cluster.local SOA
dns ns.dns.A ns.dns.cluster.local A
dns ns.dns.AAAA ns.dns.cluster.local AAAA
dns dns-version.TXT dns-version.cluster.local TXT
dns outside.A example.com A

# PTR of a cluster IP and of a pod, A of a pod name (`pods insecure`: any address under `.pod.`).
for family in 0 1; do
    ip="$(kubectl -n labelled get service dual-stack -o jsonpath="{.spec.clusterIPs[$family]}")"
    { echo "\$ dedens @127.0.0.1 -p $dns_port -x $ip"; "${dedens[@]}" @127.0.0.1 -p "$dns_port" -x "$ip"; } \
        > "$out/coredns/ptr-cluster-ip-$family.txt"
done
for pod in db-0 db-1 never-ready never-ready-published terminating; do
    for family in 0 1; do
        ip="$(kubectl -n labelled get pod "$pod" -o jsonpath="{.status.podIPs[$family].ip}")"
        if [[ -z "$ip" ]]; then continue; fi
        { echo "\$ dedens @127.0.0.1 -p $dns_port -x $ip"; "${dedens[@]}" @127.0.0.1 -p "$dns_port" -x "$ip"; } \
            > "$out/coredns/ptr-$pod-$family.txt"
    done
done
ip="$(kubectl -n labelled get pod db-0 -o jsonpath='{.status.podIPs[0].ip}')"
dns pod-name.A "${ip//./-}.labelled.pod.cluster.local" A
ip="$(kubectl -n labelled get pod db-0 -o jsonpath='{.status.podIPs[1].ip}')"
dns pod-name.AAAA "${ip//:/-}.labelled.pod.cluster.local" AAAA
dns pod-name-unknown.A 192-0-2-1.labelled.pod.cluster.local A
dns pod-name-nonexistent-namespace.A 192-0-2-1.nonexistent.pod.cluster.local A
dns pod-name-mapped.A -- --ffff-c000-201.labelled.pod.cluster.local A
dns pod-name-mapped.AAAA -- --ffff-c000-201.labelled.pod.cluster.local AAAA
dns pod-name-unknown.ANY 192-0-2-1.labelled.pod.cluster.local ANY
dns pod-name-unknown.SRV 192-0-2-1.labelled.pod.cluster.local SRV
dns pod-name-endpoint.A x.192-0-2-1.labelled.pod.cluster.local A
dns pod.A pod.cluster.local A
dns pod-namespace.A labelled.pod.cluster.local A
dns pod-name-no-address.A blah.labelled.pod.cluster.local A
dns nothing.svc.SOA nothing.svc.cluster.local SOA

# Watches on every resource the server reads, from the version of a list, while the objects change.
namespaces_version="$(version_of "$out/api/namespaces.json")"
services_version="$(version_of "$out/api/services.json")"
endpointslices_version="$(version_of "$out/api/endpointslices.json")"
watch namespaces-watch /api/v1/namespaces "$namespaces_version" 60 &
watch services-watch /api/v1/services "$services_version" 60 &
watch endpointslices-watch /apis/discovery.k8s.io/v1/endpointslices "$endpointslices_version" 60 &
sleep 3
kubectl create namespace added > /dev/null
kubectl label namespace plain team=edge > /dev/null
kubectl -n labelled create deployment added --image=registry.k8s.io/pause:3.10 --replicas=2 > /dev/null
kubectl -n labelled create service clusterip added --tcp=80:8080 > /dev/null
kubectl -n labelled rollout status deployment/added --timeout=120s > /dev/null
kubectl -n labelled scale deployment/web --replicas=4 > /dev/null
kubectl -n labelled rollout status deployment/web --timeout=120s > /dev/null
kubectl -n labelled scale deployment/web --replicas=3 > /dev/null
kubectl -n labelled label service unnamed-port capture=label > /dev/null
kubectl -n labelled patch service named-ports --type=json \
    -p '[{"op":"add","path":"/spec/ports/-","value":{"name":"extra","port":9090,"protocol":"TCP"}}]' > /dev/null
kubectl -n labelled delete pod db-1 --wait=false > /dev/null
kubectl -n labelled delete pod terminating --wait=false > /dev/null
kubectl -n labelled delete service added > /dev/null
kubectl delete namespace added --wait=false > /dev/null
sleep 10
after="after-"
dns_svc terminating A
dns_svc going.terminating A
dns_svc _http._tcp.terminating SRV
dns_svc _http._tcp.named-ports SRV
dns_svc db-1.db A AAAA
dns_svc added A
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
