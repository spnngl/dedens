# Kubernetes captures

What the API server and CoreDNS of a kind cluster answer: the test data of the Kubernetes names (D220, D221). `just
kind-capture-all` writes it, `just kind-up [minor]`, `just kind-capture` and `just kind-down` one minor of it (never edit
by hand). Outside the gate: a container engine (docker, or podman with `DEDENS_CONTAINER=podman`), `kubectl`, `curl` and
the pinned kind release (the `justfile` says which: `DEDENS_KIND` names the binary). A capture takes about ten minutes
and the cluster, once captured, is deleted. `dedens_testkit::kubernetes` reads the files.

| File | Holds |
|---|---|
| [`kind.yaml`](kind.yaml) | the cluster: one control-plane node, dual-stack, the node's port 30053 published on the host's loopback |
| [`objects.yaml`](objects.yaml) | the namespaces, workloads, Services and EndpointSlices, a comment each saying what it shows |
| [`capture.sh`](capture.sh) | the capture, from the cluster `kind-up` made; the header says what it writes |
| [`cluster.sh`](cluster.sh) | what `capture.sh` and `golden.sh` both do to the cluster and ask of it, sourced by both |
| [`golden.sh`](golden.sh) | `just kind-golden`'s questions to CoreDNS and `dedensd` on one cluster, compared by D229 |
| [`golden/`](golden/) | `deploy/kubernetes/` as `golden.sh` applies it: the image built, kubeadm's reverse zones |
| `<minor>/api/` | the API server's responses, bytes beside their request |
| `<minor>/coredns/` | CoreDNS's answers, its Corefile and its image |

`<minor>` is a Kubernetes minor: `1.35`, the oldest the project supports upstream when D220 was recorded, and `1.37`, the
newest. Each minor is a kind node image of the release the `justfile` pins, with the CoreDNS kubeadm of that version
installs: `<minor>/coredns/IMAGE` and `Corefile` say which. A capture of another minor is a new directory, and a new row of
`MINORS` in `dedens-testkit`.

## The cluster

A control-plane node on the container engine, IPv4 and IPv6, with the pods and Services the two families need. kube-dns
is made a NodePort Service (30053, UDP and TCP) for the capture, so `dedens` on the host asks CoreDNS: its `Service` in
the captures is of that type. Nothing else is changed: CoreDNS's Corefile is kubeadm's (`ttl 30`, `pods insecure`), its
answers' TTL 30, not D221's 5.

## `api/`

`NAME.json` is the response of one request as received, from the API server over TLS with the kubeconfig's client
certificate; a list or an error is one line (a `User-Agent` of a browser would get it indented), a watch one line for
each event. `NAME.txt` is `file`, `request` (the request line, without the protocol), `status`, `content-type`, and a
`note` where the credential is not the kubeconfig's: a bearer token is said, never kept. Nothing of the kubeconfig (the
server's address, certificates, key) is in a file.

| Capture | Request |
|---|---|
| `discovery-v1` | `/apis/discovery.k8s.io/v1`: the group of the EndpointSlices, and that `EndpointSlice` is in it |
| `namespaces`, `services`, `endpointslices` | the whole list of the cluster |
| `endpointslices-db` | the slices of one Service by label selector |
| `<kind>-page-N` | the same list by pages of two: each `continue` token is the next page's, the last has none |
| `<kind>-watch` | a watch from the list's resource version, with bookmarks, for 60 s while `capture.sh` adds, scales, relabels and deletes: ADDED, MODIFIED, DELETED, BOOKMARK; a pod terminating, a replaced pod, a patched port |
| `churn-endpointslices-list`, `churn-endpointslices-watch` | the slices of a Deployment of ten replicas scaled to ten, rolled out with `maxSurge: 25%`, scaled to three: a hundred events of readiness |
| `services-forbidden`, `endpointslices-watch-forbidden` | the 403 Status of a ServiceAccount without rights, list and watch |
| `services-unauthorized` | the 401 Status of a token the server does not know |
| `endpointslices-continue-expired` | the 410 of a `continue` token after etcd compacted: an HTTP status of 410, a Status `Expired` |
| `endpointslices-watch-expired` | a watch from resource version 1, after the churn: HTTP 200, and in the stream one ERROR event with the Status `Expired`, code 410 |

A watch ends with its bookmark (the server's `timeoutSeconds`). The API server serves a watch from the version of a list
it still holds: a watch from version 1 on a young cluster is a replay, not an error; the churn's events are why the last
is a 410.

## `coredns/`

`NAME.txt` is the line `$ dedens @127.0.0.1 -p 30053 NAME TYPE` and `dedens`'s answer as printed (`NAME` is the object
and `TYPE` the record type, `ptr-` a reverse lookup of an address). `after-` files ask again after `capture.sh` deleted a
pod, a Service and a namespace. The names: a Service of each shape in `objects.yaml` (A, AAAA, SRV per named port, NODATA
and NXDOMAIN), an endpoint's name, a pod's name by its address (`pods insecure` answers any address) and the forms
of D224 (an IPv4-mapped label, an endpoint label below it, a label with no address, ANY and SRV, `pod`, `<ns>.pod`,
SOA below the apex), the PTR of a
ClusterIP and of each address, `dns-version`, the apex SOA and NS, and a name in no namespace, a name outside the cluster,
a name in capitals.

## Reading a recapture

What changes from one capture to the next: uids, times, resource versions, ClusterIPs and pod addresses (so the names
of the pods, the `ptr-` and `pod-name` commands and the SOA serial), the order of the endpoints in an answer, round trip
times and the sizes of what holds a generated name. Nothing else but the PTR of the address of the pod that is never
ready: NXDOMAIN on docker, NODATA in one capture on podman, from the same CoreDNS. These captures are docker's but
the pod-name forms of D224 (`pod-name-mapped`, `pod-name-unknown.{ANY,SRV}`, `pod-name-endpoint`,
`pod-name-no-address`, `pod`, `pod-namespace`, `nothing.svc.SOA`), podman's. A
changed shape is a change of kind, of Kubernetes or of CoreDNS, and the reason for a new decision (D220).

## Golden answers

`dedensd` is asked every question of `coredns/` and compared with CoreDNS's answer (D229): offline in
`apps/dedensd/tests/kubernetes.rs`, on the captures; live by `just kind-golden` after `just kind-up`, which deploys
`dedensd` by `deploy/kubernetes/` beside CoreDNS and asks both the questions of `cluster.sh` from the node, into
`target/kind/golden/{coredns,dedensd}/` (deep.yml's `kind` job). `KNOWN` in `dedens_testkit::kubernetes::golden` lists
the answers that differ, by part, each with its reason.
