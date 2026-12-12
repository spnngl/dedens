"""The logic of `compare.py` that needs no containers (D234): `python3 -m unittest` in this directory, which `just
bench-compare` runs before the bench. The standard library only. The runs are real ones, from the JSON of
D201's run of record on the bench machine, `docs/comparison/results/`."""

import json
import pathlib
import unittest

import compare

RESULTS = pathlib.Path(__file__).resolve().parents[4] / "docs/comparison/results"


def runs(name):
    """The runs of a recorded JSON, each given the `right` count `measure` adds: those with the mode's rcode."""
    out = json.loads((RESULTS / name).read_text())["runs"]
    for r in out:
        r["right"] = r["rcodes"].get("NOERROR", 0)
    return out


def first(name, server, **want):
    return next(r for r in runs(name) if r["server"] == server and all(r[k] == v for k, v in want.items()))


class RerunRate(unittest.TestCase):
    def test_a_run_void_for_loss_goes_10_percent_under_what_it_answered(self):
        # Unbound's first saturation run (loss), and the rate of the run that followed it in the JSON.
        r = first("2026-12-05T191023Z-recurse-dnssec.json", "unbound", kind="sat", rate=None)
        self.assertEqual(r["void"], ["loss"])
        follow = first("2026-12-05T191023Z-recurse-dnssec.json", "unbound", kind="sat", rate=6428.6188299000005)
        self.assertAlmostEqual(compare.rerun_rate(r), follow["rate"], places=6)

    def test_a_run_void_for_rcodes_goes_10_percent_under_its_right_answers(self):
        # dedensd past its validation allowance (D77): 47 152 answers a second, 59 663 of 471 712 NOERROR.
        r = first("2026-12-05T191023Z-recurse-dnssec.json", "dedensd", kind="sat")
        self.assertEqual(r["void"], ["rcodes"])
        rate = compare.rerun_rate(r)
        self.assertAlmostEqual(rate, 0.9 * 47152.0 * 59663 / 471712, delta=1)
        self.assertLess(rate, 6000)  # not 42 436, which is what 10% under the answers would be

    def test_a_run_void_for_both_counts_the_right_answers(self):
        r = {"void": ["loss", "rcodes"], "qps": 1000.0, "right": 250, "completed": 500}
        self.assertEqual(compare.rerun_rate(r), 450.0)

    def test_a_run_void_for_another_reason_is_not_run_again(self):
        for why in ("dnsperf busy", "rate missed", "Knot busy"):
            r = {"void": [why], "qps": 1000.0, "right": 500, "completed": 500}
            self.assertIsNone(compare.rerun_rate(r), why)
        self.assertIsNone(compare.rerun_rate({"void": [], "qps": 1000.0, "right": 500, "completed": 500}))

    def test_a_run_with_nothing_right_is_not_run_again(self):
        # `-Q 0` would take no rate: an unlimited run.
        self.assertIsNone(compare.rerun_rate({"void": ["rcodes"], "qps": 1000.0, "right": 0, "completed": 500}))
        self.assertIsNone(compare.rerun_rate({"void": ["loss", "rcodes"], "qps": 0.0, "right": 0, "completed": 0}))


if __name__ == "__main__":
    unittest.main()
