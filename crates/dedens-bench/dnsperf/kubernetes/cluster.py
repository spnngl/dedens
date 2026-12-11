"""The cluster of the `kubernetes` mode (D230): the API objects of a number of Services, made of step 01's captured
objects renamed, and the queries a pod's resolver sends for their names.

Service `n` is `s<n>` in the namespace `ns<n // 100>`. One in ten is headless, the capture's `db` (two named ports,
both families required); the others are the capture's `named-ports` (two named ports, IPv4), at the ClusterIP
`cluster_ip(n)`. Each has an EndpointSlice of 3 ready IPv4 endpoints, `p0` to `p2`, made of the capture's slice of
its Service. The Services have no selector and the slices name their own manager, so no controller of the cluster
touches them; a slice names no owner, so the garbage collector leaves it.

The queries are those of a pod with kubelet's `ndots:5` and the search list `<its namespace>.svc.<domain>`,
`svc.<domain>`, `<domain>`: a name of fewer than 5 dots is tried under each search domain in turn, then as it is,
until one answers; A and AAAA are asked together, as glibc and musl do. `LOOKUPS` holds the share of each kind of
name an application asks; the last try of a missing name, the name as it is, leaves the cluster domain and is the
upstream's, so it is not asked. Everything is deterministic: the names come from `random.Random`'s `random()`
alone (the one method whose stream no Python release has changed), so that `corpora.sha256` pins the query files.
"""

import json
import pathlib
import random

REPO = pathlib.Path(__file__).resolve().parents[4]
# The kind node's minor: `just kind-up`'s default, whose CoreDNS compare.sh pins.
MINOR = "1.37"
DOMAIN = "cluster.local"
PER_NAMESPACE = 100
HEADLESS_EVERY = 10
ENDPOINTS = 3
# The labels of the bench's slices: the Service's name, and a manager no controller is.
MANAGER = "dedens-bench"
CORPUS_LINES = 1_000_000
SEED = 230
# The share of each kind of lookup, in percent: the name an application asks, before the search list.
LOOKUPS = (
    ("short", 40),  # `s<n>` from its own namespace: the first try answers
    ("namespaced", 30),  # `s<n>.ns<m>` from another namespace: the second try answers
    ("qualified", 10),  # `s<n>.ns<m>.svc.cluster.local` without the dot (4 dots): the fourth try, as it is
    ("missing", 5),  # `gone<n>.ns<m>`: a Service deleted, every try NXDOMAIN
    ("endpoint", 5),  # `p<k>.s<n>.ns<m>.svc.cluster.local` of a headless Service: 5 dots, as it is first
    ("srv", 5),  # `_<port>._<proto>.s<n>.ns<m>.svc.cluster.local` SRV: as it is first
    ("ptr", 5),  # the PTR of a ClusterIP
)


def name_of(n):
    """The namespace and the name of Service `n`."""
    return f"ns{n // PER_NAMESPACE}", f"s{n}"


def headless(n):
    return n % HEADLESS_EVERY == 0


def cluster_ip(n):
    """The ClusterIP of Service `n` if it is not headless: from 10.96.1.0 up, past kind's `kubernetes` (10.96.0.1)
    and `kube-dns` (10.96.0.10), inside its Service range 10.96.0.0/16."""
    if not 0 <= n < 255 * 256:
        raise ValueError(f"Service {n}: past the Service range")
    return f"10.96.{1 + n // 256}.{n % 256}"


def endpoint_address(n, k):
    """The address of endpoint `k` of Service `n`, from 10.128.0.0 up: no Service's."""
    i = ENDPOINTS * n + k
    return f"10.{128 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}"


def captured(resource, name):
    """The item `name` of the list capture `resource` of MINOR."""
    items = json.loads((REPO / f"testdata/kubernetes/{MINOR}/api/{resource}.json").read_text())["items"]
    return next(item for item in items if item["metadata"]["name"] == name)


def captured_slice(service):
    """The capture's IPv4 slice of the Service `service`: a slice's name is generated."""
    items = json.loads((REPO / f"testdata/kubernetes/{MINOR}/api/endpointslices.json").read_text())["items"]
    return next(item for item in items if item["addressType"] == "IPv4"
                and item["metadata"].get("labels", {}).get("kubernetes.io/service-name") == service)


class Templates:
    """The captured objects the bench's are made of, headless (True) or not."""

    def __init__(self):
        self.service = {True: captured("services", "db"), False: captured("services", "named-ports")}
        self.slice = {True: captured_slice("db"), False: captured_slice("named-ports")}


SERVICE_SPEC = ("ports", "type", "clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy", "sessionAffinity",
                "internalTrafficPolicy")


def objects(templates, first, end):
    """The objects of Services `first` to `end` (excluded) for `kubectl create`: the namespaces they start, then the
    Services, then their slices. What the API server set (uids, versions, times, managed fields, status, the
    allocated ClusterIP of a captured Service) is left out, and so is the selector."""
    namespaces, services, slices = [], [], []
    for n in range(first, end):
        namespace, name = name_of(n)
        if n % PER_NAMESPACE == 0:
            namespaces.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}})
        is_headless = headless(n)
        spec = {k: v for k, v in templates.service[is_headless]["spec"].items() if k in SERVICE_SPEC}
        if not is_headless:
            spec["clusterIP"] = cluster_ip(n)
            spec["clusterIPs"] = [cluster_ip(n)]
        services.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": namespace},
                         "spec": spec})
        template = templates.slice[is_headless]
        labels = dict(template["metadata"]["labels"])
        labels |= {"kubernetes.io/service-name": name, "endpointslice.kubernetes.io/managed-by": MANAGER}
        first_endpoint = template["endpoints"][0]
        endpoints = []
        for k in range(ENDPOINTS):
            endpoint = dict(first_endpoint, addresses=[endpoint_address(n, k)], hostname=f"p{k}")
            endpoint["targetRef"] = {"kind": "Pod", "namespace": namespace, "name": f"{name}-p{k}"}
            endpoints.append(endpoint)
        slices.append({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                       "metadata": {"name": f"{name}-bench", "namespace": namespace, "labels": labels},
                       "addressType": "IPv4", "endpoints": endpoints, "ports": template["ports"]})
    return namespaces + services + slices


def search(name, namespace):
    """The names a pod of `namespace` asks for `name` (no final dot) until one answers, the last the name as it is:
    the search domains first, as for a name of fewer than 5 dots (`ndots:5`). Those outside the cluster domain are
    left out."""
    if name.count(".") >= 5:
        raise ValueError(f"{name}: 5 dots or more, asked as it is first")
    tries = [f"{name}.{namespace}.svc.{DOMAIN}", f"{name}.svc.{DOMAIN}", f"{name}.{DOMAIN}", name]
    return [t for t in tries if t == DOMAIN or t.endswith(f".{DOMAIN}")]


def lookup(kind, n, namespace):
    """The queries of a lookup of kind `kind` of Service `n` from a pod of `namespace`, each `(name type, rcode)`,
    in the order the pod asks them."""
    own, name = name_of(n)
    fqdn = f"{name}.{own}.svc.{DOMAIN}"
    if kind == "srv":
        port = "_sql._tcp" if headless(n) else "_http._tcp"
        return [(f"{port}.{fqdn} SRV", "NOERROR")]
    if kind == "ptr":
        a, b, c, d = cluster_ip(n).split(".")
        return [(f"{d}.{c}.{b}.{a}.in-addr.arpa PTR", "NOERROR")]
    if kind == "endpoint":
        k = n % ENDPOINTS
        return [(f"p{k}.{fqdn} {qtype}", "NOERROR") for qtype in ("A", "AAAA")]
    asked = {"short": (name, own), "namespaced": (f"{name}.{own}", namespace),
             "qualified": (fqdn, namespace), "missing": (f"gone{n}.{own}", namespace)}[kind]
    queries = []
    for tried in search(*asked):
        found = kind != "missing" and tried == fqdn
        queries += [(f"{tried} {qtype}", "NOERROR" if found else "NXDOMAIN") for qtype in ("A", "AAAA")]
        if found:
            break
    return queries


def corpus(services, lines=CORPUS_LINES, seed=SEED):
    """The `lines` queries of a cluster of `services` Services, each `(name type, rcode)`: lookups of the kinds of
    LOOKUPS in their shares, each of a Service drawn at random, from a pod of a namespace drawn at random, cut
    at `lines`."""
    if services < 2:
        raise ValueError("a corpus needs a headless Service and another")
    rng = random.Random(seed)
    namespaces = (services + PER_NAMESPACE - 1) // PER_NAMESPACE
    bounds = [sum(share for _, share in LOOKUPS[:i + 1]) for i in range(len(LOOKUPS))]
    out = []
    while len(out) < lines:
        draw = rng.random() * bounds[-1]
        kind = next(kind for (kind, _), bound in zip(LOOKUPS, bounds) if draw < bound)
        n = int(rng.random() * services)
        if kind == "endpoint":
            n -= n % HEADLESS_EVERY  # the headless one of its ten
        elif kind == "ptr" and headless(n):
            n = n + 1 if n + 1 < services else n - 1  # a ClusterIP one
        namespace = f"ns{int(rng.random() * namespaces)}"
        out += lookup(kind, n, namespace)
    return out[:lines]
