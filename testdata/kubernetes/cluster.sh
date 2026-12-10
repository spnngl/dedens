# shellcheck shell=bash disable=SC2034,SC2154
# What `capture.sh` (D220) and `golden.sh` (D229) do to a kind cluster and ask of it, sourced by both: the same
# objects, queries and changes, so a capture's file and a golden answer of one stem answer one question. The script
# sourcing it sets `here`, its directory, and defines `dns STEM ARG...`: ask `dedens ARG...` (a name and type, or
# `-x ADDRESS`), the answer filed as STEM, `after-STEM` once `after` is set.

# Every kubectl call names the kind cluster `dedens`: never another of the kubeconfig.
kubectl() { command kubectl --context kind-dedens "$@"; }

# Applies `objects.yaml` and waits for its workloads and CoreDNS.
objects() {
    kubectl apply -f "$here/objects.yaml" > /dev/null
    kubectl -n labelled rollout status deployment/web --timeout=180s > /dev/null
    kubectl -n labelled rollout status statefulset/db --timeout=180s > /dev/null
    kubectl -n plain rollout status deployment/web --timeout=180s > /dev/null
    kubectl -n labelled wait --for=condition=Ready pod/terminating --timeout=180s > /dev/null
    kubectl -n labelled wait --for=jsonpath='{.status.phase}'=Running pod/never-ready pod/never-ready-published \
        --timeout=180s > /dev/null
    kubectl -n kube-system rollout status deployment/coredns --timeout=180s > /dev/null
}

# dns_svc NAME TYPE...: NAME under labelled.svc.cluster.local, for each TYPE.
dns_svc() {
    local name="$1" type
    shift
    for type in "$@"; do dns "$name.$type" "$name.labelled.svc.cluster.local" "$type"; done
}

# A name of each shape.
ask() {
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
    local family ip pod
    for family in 0 1; do
        ip="$(kubectl -n labelled get service dual-stack -o jsonpath="{.spec.clusterIPs[$family]}")"
        dns "ptr-cluster-ip-$family" -x "$ip"
    done
    for pod in db-0 db-1 never-ready never-ready-published terminating; do
        for family in 0 1; do
            ip="$(kubectl -n labelled get pod "$pod" -o jsonpath="{.status.podIPs[$family].ip}")"
            if [[ -z "$ip" ]]; then continue; fi
            dns "ptr-$pod-$family" -x "$ip"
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
}

# Changes a namespace, Services, EndpointSlices and pods, then waits 10 s: past CoreDNS's watch and `dedensd`'s
# debounce (D225, 1 s at most).
change() {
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
}

# The names `change` changed, filed as `after-STEM`.
ask_after() {
    after="after-"
    dns_svc terminating A
    dns_svc going.terminating A
    dns_svc _http._tcp.terminating SRV
    dns_svc _http._tcp.named-ports SRV
    dns_svc db-1.db A AAAA
    dns_svc added A
}
