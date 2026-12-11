#!/usr/bin/env python3
"""The `kubernetes` mode of compare.sh (D230): dedensd and CoreDNS serving the cluster domain of the kind cluster
`dedens` from its API server, each in turn in its own container on the server's cores, outside the cluster (the
harness of compare.py: host network, cgroups, dnsperf from the loader's cores).

`bench.py <cores> <work>`, with DEDENS_KUBECONFIG the cluster's kubeconfig (`just kind-up`'s) and DEDENS_KUBECTL a
kubectl, and compare.sh's environment. It refuses a kubeconfig holding a context other than `kind-dedens`, and
names that context in every kubectl call. For each size of DEDENS_SIZES ("0 10000 50000" Services, cluster.py's,
created on the way up): each server's memory once it answers; past 0, the rounds of compare.py (its check pass,
the answers sampled against CoreDNS's, saturation, half and common rates) over cluster.py's corpus, then lag.py's
change-to-answer lag for each server. Writes <work>/results/<time>-kubernetes.json and prints the tables.
"""

import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import time
from collections import Counter

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "compare"))

import cluster  # noqa: E402
import compare  # noqa: E402
import lag  # noqa: E402

CONTEXT = "kind-dedens"
SIZES = "0 10000 50000"
CHUNK = 500  # Services a `kubectl create`, with their slices
CREATORS = 8  # `kubectl create` at once
CHANGES = int(os.environ.get("DEDENS_CHANGES", "100"))  # lag.py's, per server and size
# The cluster's own Service, which a cluster without the bench's answers.
EMPTY_PROBE = f"kubernetes.default.svc.{cluster.DOMAIN}"


def check_context(config):
    """Refuses (SystemExit) a kubeconfig, as `kubectl config view -o json` gives it, other than the kind cluster's
    alone: its current context and every context `kind-dedens`, on the cluster `kind-dedens`. A kubeconfig merged
    with another cluster's is refused too, so no command can reach it."""
    contexts = {c["name"]: c["context"].get("cluster") for c in config.get("contexts") or []}
    if config.get("current-context") != CONTEXT or contexts != {CONTEXT: CONTEXT}:
        raise SystemExit(f"the kubeconfig is not kind's `{CONTEXT}` alone: current context "
                         f"{config.get('current-context')!r}, contexts {sorted(contexts)}")


class Kubectl:
    """kubectl on the kubeconfig `path`, whose contexts check_context has checked, naming the context each call."""

    def __init__(self, binary, path):
        self.binary, self.path = binary, path
        check_context(json.loads(self.run("config", "view", "--raw", "-o", "json", context=False)))

    def run(self, *args, stdin=None, context=True):
        cmd = [self.binary, "--kubeconfig", str(self.path), *(["--context", CONTEXT] if context else []), *args]
        p = subprocess.run(cmd, input=stdin, check=False, capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"kubectl {' '.join(args)}: {p.stderr.strip()}")
        return p.stdout

    def create(self, objects):
        self.run("create", "-f", "-", "-o", "name", stdin=json.dumps({"apiVersion": "v1", "kind": "List",
                                                                       "items": objects}))


def dedensd_config(configmap, cores):
    """09's configuration (the `dedensd.yaml` of deploy/kubernetes/config.yaml) as the bench serves it: on the
    harness's port and the server's cores, its API server the kubeconfig's. Fails if a line it changes moved."""
    lines = configmap.splitlines()
    start = lines.index("  dedensd.yaml: |") + 1
    end = next((i for i in range(start, len(lines)) if lines[i] and not lines[i].startswith("    ")), len(lines))
    text = "\n".join(line[4:] for line in lines[start:end]) + "\n"
    for old, new in ((r'listen: ["0.0.0.0:1053", "[::]:1053"]', f'listen: ["127.0.0.1:{compare.PORT}"]'),
                     ('health: "0.0.0.0:8053"', 'health: "127.0.0.1:8053"'),
                     ("threads: 2", f"threads: {cores}"),
                     ("kubernetes: {}", f"kubernetes: {{kubeconfig: /w/kubeconfig, context: {CONTEXT}}}")):
        if text.count(f"\n{old}\n") != 1:
            raise SystemExit(f"deploy/kubernetes/config.yaml: no line `{old}` to set")
        text = text.replace(f"\n{old}\n", f"\n{new}\n")
    return text


def corefiles(captured):
    """kubeadm's Corefile (`shipped`) and its `kubernetes` block alone (`lean`) as the bench serves them: on the
    harness's port, the API server the kubeconfig's. Fails if a line it changes moved."""
    lines = captured.splitlines()
    if lines[0] != ".:53 {":
        raise SystemExit(f"the captured Corefile starts with {lines[0]!r}, not `.:53 {{`")
    head = f".:{compare.PORT} {{"
    first = next(i for i, line in enumerate(lines) if line.lstrip().startswith("kubernetes "))
    def indent(line):
        return line[:len(line) - len(line.lstrip())]

    last = lines.index(f"{indent(lines[first])}}}", first)
    config = [f"{indent(lines[first + 1])}kubeconfig /w/kubeconfig {CONTEXT}"]
    block = lines[first:first + 1] + config + lines[first + 1:last + 1]
    shipped = [head] + lines[1:first] + block + lines[last + 1:]
    return "\n".join([head, *block, "}"]) + "\n", "\n".join(shipped) + "\n"


def fqdn(n):
    namespace, name = cluster.name_of(n)
    return f"{name}.{namespace}.svc.{cluster.DOMAIN}"


class KubeBench(compare.Bench):
    def __init__(self, cores, work):
        super().__init__("kubernetes", cores, work)
        self.kubeconfig = pathlib.Path(os.environ["DEDENS_KUBECONFIG"])
        self.kubectl = Kubectl(os.environ.get("DEDENS_KUBECTL", "kubectl"), self.kubeconfig)
        self.sizes = [int(s) for s in os.environ.get("DEDENS_SIZES", SIZES).split()]
        if self.sizes != sorted(set(self.sizes)) or self.sizes[0] < 0:
            raise SystemExit(f"DEDENS_SIZES grows: {self.sizes}")
        self.size = 0
        self.corpus = None  # write_corpus's, from the first size above 0: none to prime a cache with before
        self.changes = 0  # made by lag.py so far: each change sets an address of its own
        self.result |= {"sizes": self.sizes, "changes": CHANGES, "kind_cpus": os.environ.get("DEDENS_KIND_CPUS"),
                        "by_size": {}}

    def setup(self):
        w = self.work
        for d in ("conf", "data", "results", "corpora", "api"):
            (w / d).mkdir(exist_ok=True)
        for script in (HERE.parent / "compare/probe.py", HERE / "lag.py"):
            shutil.copy(script, w / script.name)
        if self.kubectl.run("get", "namespace", "ns0", "--ignore-not-found", "-o", "name").strip():
            raise SystemExit("the cluster has the bench's Services already: `just kind-down`, `just kind-up`")
        shutil.copy(self.kubeconfig, w / "kubeconfig")
        raw = json.loads(self.kubectl.run("config", "view", "--raw", "--minify", "-o", "json"))
        user, server = raw["users"][0]["user"], raw["clusters"][0]["cluster"]
        for file, data in (("ca.pem", server["certificate-authority-data"]),
                           ("cert.pem", user["client-certificate-data"]), ("key.pem", user["client-key-data"])):
            (w / "api" / file).write_bytes(base64.b64decode(data))
        (w / "api/server").write_text(server["server"] + "\n")
        # The cluster's own CoreDNS and kube-proxy would follow the bench's Services on the node's core: neither
        # answers the bench, so neither runs.
        self.kubectl.run("-n", "kube-system", "scale", "deployment", "coredns", "--replicas=0")
        self.kubectl.run("-n", "kube-system", "patch", "daemonset", "kube-proxy", "--type", "merge", "-p",
                         json.dumps({"spec": {"template": {"spec": {"nodeSelector": {"dedens.bench/off": "true"}}}}}))
        self.loader = self.engine.start("loader", ["sleep", "infinity"])
        lean, shipped = corefiles((compare.REPO / f"testdata/kubernetes/{cluster.MINOR}/coredns/Corefile").read_text())
        dedensd = dedensd_config((compare.REPO / "deploy/kubernetes/config.yaml").read_text(), self.count["server"])
        texts = {"coredns-kubernetes-lean.Corefile": lean, "coredns-kubernetes.Corefile": shipped,
                 "dedensd-kubernetes.yaml": dedensd}
        for server in self.servers:
            for template in {compare.config_of(server, c, self.mode) for c in self.configs}:
                (w / "conf" / template).write_text(texts[template])
                self.result["configs"][template] = hashlib.sha256(texts[template].encode()).hexdigest()

    def probes(self):
        """The last Service created: a server answering it has listed them all."""
        return [([fqdn(self.size - 1) if self.size else EMPTY_PROBE], 1)]

    def grow(self, size):
        """Creates the Services from the current size up to `size`: their namespaces first."""
        templates = cluster.Templates()
        if size == self.size:
            return
        t0 = time.monotonic()
        namespaces = [o for o in cluster.objects(templates, self.size, size) if o["kind"] == "Namespace"]
        if namespaces:
            self.kubectl.create(namespaces)
        chunks = [(first, min(first + CHUNK, size)) for first in range(self.size, size, CHUNK)]
        with concurrent.futures.ThreadPoolExecutor(CREATORS) as pool:
            list(pool.map(lambda c: self.kubectl.create(
                [o for o in cluster.objects(templates, *c) if o["kind"] != "Namespace"]), chunks))
        compare.log(f"{size} Services, created in {time.monotonic() - t0:.0f} s")
        self.size = size

    def write_corpus(self):
        lines = cluster.corpus(self.size)
        name = f"kubernetes-{self.size}.txt"
        data = "".join(f"{q}\n" for q, _ in lines).encode()
        self.corpus = self.work / "corpora" / name
        self.corpus.write_bytes(data)
        self.corpus_lines = len(lines)
        (self.work / "corpora/check.txt").write_bytes(b"".join(data.splitlines(keepends=True)[:compare.CHECK_QUERIES]))
        self.expected_rcodes = Counter(rcode for _, rcode in lines[:compare.CHECK_QUERIES])
        digest = hashlib.sha256(data).hexdigest()
        self.result["corpora"][name] = digest
        pinned = dict(ln.split()[::-1] for ln in (compare.HERE / "corpora.sha256").read_text().splitlines()
                      if ln.strip() and not ln.startswith("#"))
        if pinned.get(name) != digest:
            raise SystemExit(f"{name}: sha256 {digest}, corpora.sha256 says {pinned.get(name)}")

    def lag(self, session):
        """lag.py against the server of `session`, on the first headless Service's first endpoint."""
        label, server, template = session
        name = self.start(session)
        try:
            namespace, service = cluster.name_of(0)
            out = self.engine("exec", self.loader, "python3", "/w/lag.py", str(compare.PORT), namespace,
                              f"{service}-bench", f"p0.{fqdn(0)}", str(self.changes), str(CHANGES))
        finally:
            self.engine.stop(name)
            self.changes += CHANGES
        got = json.loads(out)
        entry = {"label": label, "server": server, "template": template, **got}
        if got["lags_ms"]:
            entry |= {"p50_ms": lag.percentile(got["lags_ms"], 50), "p99_ms": lag.percentile(got["lags_ms"], 99)}
        self.result["lags"].append(entry)
        compare.log(f"  {label:16} lag p50 {entry.get('p50_ms', float('nan')):.0f} ms, p99 "
                    f"{entry.get('p99_ms', float('nan')):.0f} ms, {got['timeouts']} timeouts")

    def run(self):
        self.setup()
        sessions = compare.sessions_of(self.servers, self.configs, self.mode)
        for size in self.sizes:
            for key in ("starts", "checks", "runs", "lags"):
                self.result[key] = []
            self.result.pop("common_rate", None)
            self.grow(size)
            compare.log(f"{size} Services")
            if size == 0:  # no corpus: the memory of an empty cluster
                for session in sessions:
                    self.engine.stop(self.start(session))
            else:
                self.write_corpus()
                self.reference_answers(sessions)
                self.measure_sessions(sessions)
                # One session a server: the lag does not depend on its configuration's other plugins.
                for label in dict.fromkeys(s[0] for s in sessions):
                    self.lag(next(s for s in sessions if s[0] == label))
            self.result["by_size"][str(size)] = {k: self.result.pop(k) for k in
                                                 ("starts", "checks", "runs", "lags", "common_rate")
                                                 if k in self.result}


def tables(result):
    """compare.py's table for each size measured, the memory and lag tables of D230."""
    out = []
    labels = compare.labels(result["servers"])
    for size, sub in result["by_size"].items():
        if sub["runs"]:
            out.append(f"\n## {size} Services")
            out.append(compare.table({**result, **sub}))
    out.append("\nMiB idle (anonymous, once it answers), median of the starts; the slope per 10 000 Services")
    out.append("| server | " + " | ".join(result["by_size"]) + " | per 10k |")
    out.append("|---|" + "---|" * (len(result["by_size"]) + 1))
    for label in labels:
        mib = {int(size): statistics.median(s["idle_mib"] for s in sub["starts"] if s["label"] == label)
               for size, sub in result["by_size"].items() if any(s["label"] == label for s in sub["starts"])}
        if not mib:
            continue
        lo, hi = min(mib), max(mib)
        slope = (mib[hi] - mib[lo]) / (hi - lo) * 10_000 if hi > lo else float("nan")
        out.append(f"| {label} | " + " | ".join(f"{mib.get(int(s), float('nan')):.0f}" for s in result["by_size"])
                   + f" | {compare.fmt(slope, '.1f')} |")
    out.append(f"\nlag, ms from the patch to the answer, {CHANGES} changes")
    out.append("| Services | server | p50 / p99 (timeouts) |\n|---|---|---|")
    for size, sub in result["by_size"].items():
        for entry in sub.get("lags", []):
            out.append(f"| {size} | {entry['label']} | {compare.fmt(entry.get('p50_ms', float('nan')), '.0f')} / "
                       f"{compare.fmt(entry.get('p99_ms', float('nan')), '.0f')} ({entry['timeouts']}) |")
    return "\n".join(out)


def main():
    cores, work = int(sys.argv[1]), pathlib.Path(sys.argv[2])
    bench = KubeBench(cores, work)
    status = 0
    try:
        bench.run()
    except compare.Fail as e:
        compare.log(f"FAILED: {e}")
        bench.result["failed"] = str(e)
        status = 1
    finally:
        for role in ("server", "loader"):
            bench.engine.stop(f"dedens-compare-{role}")
        bench.result["host"]["load_avg_end"] = os.getloadavg()
        out = work / "results" / f"{bench.result['time'].replace(':', '')}-kubernetes.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps(bench.result, indent=1, default=str))
        compare.log(f"wrote {out}")
    if not status:
        print(tables(bench.result))
    sys.exit(status)


if __name__ == "__main__":
    main()
