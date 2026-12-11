# dedensd in a Kubernetes cluster

Example manifests (D228) that run `dedensd` as the server of the cluster domain, `cluster.local` and the Services'
reverse zones, built from the API (D227) and served beside CoreDNS, which forwards those zones to it. They are
examples, not a chart: read them, edit the values below, apply them. CoreDNS in `kube-system` stays as it is, except
for the `forward` block of "Send the zones to dedensd". Tried on kind 1.37 (containerd 2.3, kindnet), `just kind-up`.

| File | What |
|---|---|
| `namespace.yaml` | Namespace `dedensd`, Pod Security `restricted` enforced, audited and warned |
| `rbac.yaml` | ServiceAccount, and a ClusterRole that lists and watches Services, Namespaces and EndpointSlices, nothing else |
| `config.yaml` | ConfigMap: `dedensd.yaml`, the cluster domain and the reverse zones |
| `deployment.yaml` | Deployment (2 replicas) and PodDisruptionBudget |
| `service.yaml` | Service `dedensd` (ClusterIP, port 53) and headless Service `dedensd-pods` |
| `networkpolicy.yaml` | NetworkPolicy for the health port; **not** in `kustomization.yaml` |
| `kustomization.yaml` | Everything above but the NetworkPolicy |

`apps/dedensd/tests/manifests.rs` reads `config.yaml` as the binary does and checks the ports and the privileges the
files agree on, so they do not drift from the code.

## Apply

```sh
cd deploy/kubernetes
kustomize edit set image ghcr.io/spnngl/dedensd=ghcr.io/spnngl/dedensd:vX.Y.Z   # a release with the `kubernetes` zone source
kubectl apply -k .
kubectl -n dedensd rollout status deploy/dedensd
```

The image has no tag in the files: the first release that holds the `kubernetes` source sets it. For a kind
cluster, load a local build: `kind load docker-image` and `kustomize edit set image` to it.

A change of `config.yaml` is read at the next start, not by the pods running: `kubectl -n dedensd rollout restart
deploy/dedensd`. (A ConfigMap volume is updated in place by kubelet, and `dedensd` reloads on SIGHUP alone.)

## The cluster's own values

Edit these in `config.yaml` to the cluster's:

- The domain: `cluster.local` is kubeadm's and kind's default; kubelet's `--cluster-domain` and CoreDNS's Corefile
  name yours.
- The reverse zones: one for each block of the Service CIDR that is aligned on an octet. kind's `10.96.0.0/16` is one
  zone, `96.10.in-addr.arpa`; kubeadm's default `10.96.0.0/12` is sixteen, `96.10.in-addr.arpa` to
  `111.10.in-addr.arpa`. An IPv6 Service CIDR the same way under `ip6.arpa`, on a nibble. Each zone has the
  `reverse_of: <the domain>` setting alone.
- `ns_service`: the Service that `ns.dns.<domain>` stands for, its ClusterIP the address of the name server. Here
  `dedensd/dedensd`.
- Families: `listen` has both; a pod with no IPv6 address at all should drop `[::]:1053`, and the Service's
  `ipFamilyPolicy: PreferDualStack` follows the cluster. `health` has one address, the pod's primary family: on an
  IPv6-primary cluster use `"[::]:8053"`.

## Send the zones to dedensd

CoreDNS stays the cluster's resolver (kubelet's `resolv.conf`) and answers what is not the cluster's. Add a server
block to its Corefile, before the `.:53` block (the `kubernetes` plugin there can stay: the longest zone wins), with
the ClusterIP of the Service and the zones of `config.yaml`:

```sh
kubectl -n dedensd get svc dedensd -o jsonpath='{.spec.clusterIP}'
kubectl -n kube-system edit configmap coredns
```

```
cluster.local:53 96.10.in-addr.arpa:53 {
    errors
    forward . 10.96.183.120      # the ClusterIP above
    cache 30
}
```

CoreDNS reloads its Corefile after a delay; `kubectl -n kube-system rollout restart deploy/coredns` at once. Write
the address, not a name: CoreDNS cannot resolve one here, and a Service deleted and created again has a new address.

Check with a query that no other server can answer, a Service created after the pods started:

```sh
kubectl create service clusterip probe --tcp=80:80
kubectl run -it --rm client --image=alpine:3 --restart=Never -- nslookup probe.default.svc.cluster.local
kubectl run -it --rm client --image=alpine:3 --restart=Never -- nslookup ns.dns.cluster.local   # dedensd's ClusterIP
kubectl -n dedensd get pods                       # both pods ready: /readyz is 200 once the three lists are done
kubectl auth can-i list services --as=system:serviceaccount:dedensd:dedensd         # yes
kubectl auth can-i list pods --as=system:serviceaccount:dedensd:dedensd             # no
```

## The port

The container listens on 1053 and the Service maps 53 to it: the container has no capability and the runtime sets no
sysctl. A runtime that sets `net.ipv4.ip_unprivileged_port_start=0` (containerd's `enable_unprivileged_ports`, true
by default in 2.x, kind's) allows 53 itself: change `listen` and the container ports together, and the Service's
`targetPort`s follow the names.

## io_uring

`seccompProfile: RuntimeDefault` (what Pod Security `restricted` asks) refuses `io_uring_setup`: `dedensd` serves on
`poll` (D107, D174) and says so, in the `serving` event (`"driver":"poll"`) and a warning at start. A profile that
allows `io_uring_setup`, `io_uring_enter` and `io_uring_register`, installed on the nodes and named with
`type: Localhost`, restores it; the manifests do not ship one, as a profile is a file on each node.

## Zone transfers

Only for a secondary (another server that copies `cluster.local`), and unsigned or signed with a TSIG key
(D115, D211). Put the key in a Secret and mount it for the process:

```yaml
volumes:
  - name: tsig
    secret: {secretName: dedensd-tsig, defaultMode: 0400}
# and in the container: volumeMounts: [{name: tsig, mountPath: /etc/dedensd/tsig, readOnly: true}]
# and in dedensd.yaml: keys: [{name: secondary, algorithm: hmac-sha256, secret_file: /etc/dedensd/tsig/secondary.key}]
#                      and on the zone: transfer: [{networks: ["<the secondary's addresses>"], key: secondary}]
```

With `fsGroup: 10001` kubelet makes the file group-readable (root's, group 10001, mode 0440): D115's check accepts it
without a warning, a file others can read it refuses.

A secondary names one pod's address, **never** the ClusterIP: the replicas build their versions apart, with the same
records and serials that differ (D227), so a transfer or an IXFR through the Service may ask a replica for the
history of another. `dedensd-pods` (headless) gives the addresses of the pods (`<pod>.dedensd-pods`, or the
EndpointSlice's addresses); a pod's address changes with the pod, and the secondary's `primaries` with it.

## Who reaches the health port

`/livez` and `/readyz` have no access list (D222): any peer that reaches port 8053 gets an answer, and the endpoints
say only whether the process is up and its gates open. `networkpolicy.yaml` admits 1053 from anywhere and 8053 from
`172.18.0.0/16` alone, kind's node network on the docker driver: **replace it with the subnet of your nodes** and apply
it only on a CNI that enforces NetworkPolicy (kindnet, Calico and Cilium do; a policy elsewhere does nothing). Whether
kubelet's probes come from the node's address, the CNI's gateway or the pod network differs by CNI: after applying
it, `kubectl -n dedensd get pods` must stay ready.

## A zone for some namespaces

`namespaces`, `namespace_labels` and `labels` of the `kubernetes` settings narrow what the zone holds, not what the
process may read: it lists and watches the whole cluster and filters (D225, D226), so the ClusterRole is cluster-wide
whatever they say. Namespaced Roles cannot do it (`docs/TODECIDE.md`, "Kubernetes: watches per namespace").

## Probes, rollout and resources

- Startup: `/readyz` for up to 60 s (the lists of a large cluster); then readiness every 5 s and liveness `/livez`
  every 10 s. A watch lost keeps `/readyz` at 200 and the last version served (D222, D227).
- Stop: `preStop` sleeps 5 s (CoreDNS's `lameduck`), as kube-proxy and the EndpointSlices still send queries while
  the pod ends, and SIGTERM closes the listeners at once (D222). `maxUnavailable: 0` and the PodDisruptionBudget keep
  one pod up through a rollout or a drain. A rolling restart under 250 queries in 25 s lost none on kind.
- Resources from `docs/benchmarks.md` "Kubernetes against CoreDNS" (D230): `dedensd` holds 8 MiB and 7.7 MiB a
  thousand Services once it answers (CoreDNS 7.3), 400 MiB at its peak at 50 000. The request fits 10 000 Services and the limit 50 000:
  scale both with your cluster. The CPU request is kubeadm's CoreDNS value; `dedensd` spends 9 to 14 µs a query.
  `threads: 2`: without it a pod with no CPU limit starts a thread per core of the node.
