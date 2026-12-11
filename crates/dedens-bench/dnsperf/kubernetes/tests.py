"""The logic of the `kubernetes` mode (D230): `python3 -m unittest` in this directory, which `just bench-kubernetes`
runs before the bench. The standard library only, no cluster."""

import collections
import json
import pathlib
import struct
import unittest

import bench
import cluster
import lag

REPO = pathlib.Path(__file__).resolve().parents[4]


def kubeconfig(current, *contexts):
    return {"current-context": current, "contexts": [{"name": n, "context": {"cluster": c}} for n, c in contexts]}


class Context(unittest.TestCase):
    def test_kind_alone_passes(self):
        bench.check_context(kubeconfig("kind-dedens", ("kind-dedens", "kind-dedens")))

    def test_another_context_is_refused(self):
        for config in (kubeconfig("default", ("default", "default")),
                       kubeconfig("default", ("kind-dedens", "kind-dedens"), ("default", "default")),
                       kubeconfig("kind-dedens", ("kind-dedens", "kind-dedens"), ("default", "default")),
                       kubeconfig("kind-dedens", ("kind-dedens", "default")),
                       {"current-context": "kind-dedens"}):
            with self.assertRaises(SystemExit, msg=config):
                bench.check_context(config)


class Configs(unittest.TestCase):
    def test_dedensd_is_09s_on_the_harness(self):
        text = bench.dedensd_config((REPO / "deploy/kubernetes/config.yaml").read_text(), 2)
        self.assertIn('\nlisten: ["127.0.0.1:5301"]\n', text)
        self.assertIn("\nthreads: 2\n", text)
        self.assertIn("\nkubernetes: {kubeconfig: /w/kubeconfig, context: kind-dedens}\n", text)
        self.assertIn("\n      - name: cluster.local\n", text)
        self.assertFalse(any(line.startswith("  dedensd.yaml") for line in text.splitlines()))

    def test_dedensd_refuses_a_moved_line(self):
        with self.assertRaises(SystemExit):
            bench.dedensd_config("data:\n  dedensd.yaml: |\n    threads: 4\n", 2)

    def test_corefiles_are_kubeadms(self):
        captured = (REPO / f"testdata/kubernetes/{cluster.MINOR}/coredns/Corefile").read_text()
        lean, shipped = bench.corefiles(captured)
        self.assertEqual(shipped.replace("\n       kubeconfig /w/kubeconfig kind-dedens", "")
                         .replace(".:5301 {", ".:53 {"), captured if captured.endswith("\n") else captured + "\n")
        self.assertTrue(lean.startswith(".:5301 {\n    kubernetes cluster.local in-addr.arpa ip6.arpa {\n"
                                        "       kubeconfig /w/kubeconfig kind-dedens\n"))
        self.assertNotIn("forward", lean)
        self.assertNotIn("cache", lean)
        self.assertTrue(lean.endswith("    }\n}\n"))


class Objects(unittest.TestCase):
    def test_services_and_slices(self):
        objects = cluster.objects(cluster.Templates(), 0, 101)
        kinds = collections.Counter(o["kind"] for o in objects)
        self.assertEqual(kinds, {"Namespace": 2, "Service": 101, "EndpointSlice": 101})
        services = {o["metadata"]["name"]: o for o in objects if o["kind"] == "Service"}
        self.assertEqual(services["s0"]["spec"]["clusterIP"], "None")
        self.assertEqual(services["s1"]["spec"]["clusterIP"], "10.96.1.1")
        self.assertEqual(services["s100"]["metadata"]["namespace"], "ns1")
        self.assertEqual([p["name"] for p in services["s1"]["spec"]["ports"]], ["http", "dns"])
        self.assertNotIn("selector", services["s1"]["spec"])
        slices = [o for o in objects if o["kind"] == "EndpointSlice"]
        self.assertTrue(all(len(s["endpoints"]) == 3 and "ownerReferences" not in s["metadata"]
                            and s["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"] == "dedens-bench"
                            for s in slices))
        self.assertEqual(slices[0]["endpoints"][2]["hostname"], "p2")
        self.assertTrue(slices[0]["endpoints"][2]["conditions"]["ready"])

    def test_addresses_are_distinct(self):
        n = 50_000
        self.assertEqual(len({cluster.cluster_ip(i) for i in range(n)}), n)
        self.assertEqual(len({cluster.endpoint_address(i, k) for i in range(n) for k in range(3)}), 3 * n)
        with self.assertRaises(ValueError):
            cluster.cluster_ip(255 * 256)


class Corpus(unittest.TestCase):
    def test_search_list(self):
        self.assertEqual(cluster.lookup("short", 5, "ns0"), [("s5.ns0.svc.cluster.local A", "NOERROR"),
                                                             ("s5.ns0.svc.cluster.local AAAA", "NOERROR")])
        self.assertEqual([q for q, _ in cluster.lookup("namespaced", 5, "ns3")],
                         ["s5.ns0.ns3.svc.cluster.local A", "s5.ns0.ns3.svc.cluster.local AAAA",
                          "s5.ns0.svc.cluster.local A", "s5.ns0.svc.cluster.local AAAA"])
        qualified = cluster.lookup("qualified", 5, "ns3")
        self.assertEqual(len(qualified), 8)
        self.assertEqual(qualified[-1], ("s5.ns0.svc.cluster.local AAAA", "NOERROR"))
        missing = cluster.lookup("missing", 5, "ns3")
        self.assertEqual({r for _, r in missing}, {"NXDOMAIN"})
        self.assertEqual(missing[-1][0], "gone5.ns0.cluster.local AAAA")
        with self.assertRaises(ValueError):
            cluster.search("a.b.c.d.e.f", "ns0")

    def test_direct_names(self):
        self.assertEqual(cluster.lookup("srv", 10, "ns0"), [("_sql._tcp.s10.ns0.svc.cluster.local SRV", "NOERROR")])
        self.assertEqual(cluster.lookup("srv", 11, "ns0"), [("_http._tcp.s11.ns0.svc.cluster.local SRV", "NOERROR")])
        self.assertEqual(cluster.lookup("ptr", 257, "ns0"), [("1.2.96.10.in-addr.arpa PTR", "NOERROR")])
        self.assertEqual(cluster.lookup("endpoint", 10, "ns0")[0], ("p1.s10.ns0.svc.cluster.local A", "NOERROR"))

    def test_corpus_is_deterministic_and_mixed(self):
        corpus = cluster.corpus(10_000, 20_000)
        self.assertEqual(corpus, cluster.corpus(10_000, 20_000))
        self.assertEqual(len(corpus), 20_000)
        types = collections.Counter(q.split()[1] for q, _ in corpus)
        self.assertEqual(set(types), {"A", "AAAA", "SRV", "PTR"})
        self.assertGreater(collections.Counter(r for _, r in corpus)["NXDOMAIN"], 5_000)
        # Every Service named is one of the cluster's, the PTRs of ClusterIP ones.
        for q, _ in corpus:
            name = q.split()[0]
            if name.endswith(".in-addr.arpa"):
                d, c, b, a = name.split(".")[:4]
                self.assertTrue(int(b) == 96 and (int(c) - 1) * 256 + int(d) < 10_000)


class Lag(unittest.TestCase):
    def test_query(self):
        q = lag.query(0x1234, "p0.s0.ns0.svc.cluster.local")
        self.assertEqual(q[:12], struct.pack(">HHHHHH", 0x1234, 0, 1, 0, 0, 0))
        self.assertEqual(q[12:15], b"\x02p0")
        self.assertEqual(q[-4:], b"\x00\x01\x00\x01")

    def test_addresses_of_a_captured_answer(self):
        # testdata/dnssec/README.md: google.com A, one answer by a compression pointer, and an OPT record.
        message = (REPO / "testdata/dnssec/google_com_a.bin").read_bytes()
        qid = struct.unpack(">H", message[:2])[0]
        got = lag.addresses(message, qid)
        self.assertEqual(len(got), 1)
        self.assertEqual(got, {".".join(str(b) for b in message[-4 - 11:-11])})
        self.assertIsNone(lag.addresses(message, qid ^ 1))
        self.assertIsNone(lag.addresses(lag.query(qid, "google.com"), qid))  # a query, not a response

    def test_percentile(self):
        self.assertEqual(lag.percentile(list(range(1, 101)), 50), 50)
        self.assertEqual(lag.percentile(list(range(1, 101)), 99), 99)
        self.assertEqual(lag.percentile([7], 99), 7)
        self.assertEqual(lag.percentile([3, 1, 2], 50), 2)

    def test_patch_and_addresses(self):
        self.assertEqual(json.loads(lag.patch("10.254.0.1")),
                         [{"op": "replace", "path": "/endpoints/0/addresses/0", "value": "10.254.0.1"}])
        self.assertEqual(lag.change_address(257), "10.254.1.1")
        self.assertEqual(len({lag.change_address(i) for i in range(1000)}), 1000)


if __name__ == "__main__":
    unittest.main()
