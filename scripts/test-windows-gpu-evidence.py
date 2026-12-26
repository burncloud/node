#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).with_name("windows-gpu-evidence.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

DEVICE = {"high": 0, "low": 47058}
PREFIX = "pid_1234_luid_0x0_0xb7d2_phys_0"


def sample(t=100, dedicated=500, utilization=7, name=PREFIX, kind="Compute_0"):
    return {
        "process_id": 1234, "start_utc_ticks": 999,
        "memory_observed": True, "engine_observed": True,
        "memory_rows": [{"Name": name, "DedicatedUsage": dedicated, "Timestamp_Sys100NS": t}],
        "engine_rows": [{"Name": name+"_eng_1_engtype_"+kind, "UtilizationPercentage": utilization,
                         "RunningTime": 42, "Timestamp_Sys100NS": t}],
    }


def summarize(*items):
    return e.summarize(list(items), 1234, 999, DEVICE)


class EvidenceTests(unittest.TestCase):
    def test_padded_luid(self):
        v = summarize(sample(name="pid_1234_luid_0x00000000_0x0000b7d2_phys_0"),
                      sample(t=101, dedicated=600))
        self.assertEqual(v["dedicated_peak_bytes"], 600)
        self.assertEqual(v["fresh_positive_compute_samples"], [7, 7])

    def test_wrong_adapter_is_not_zero(self):
        v = summarize(sample(name="pid_1234_luid_0x0_0xdead_phys_0"))
        self.assertIsNone(v["dedicated_peak_bytes"])
        self.assertEqual(v["fresh_positive_compute_samples"], [])

    def test_foreign_pid_fails(self):
        with self.assertRaises(ValueError):
            summarize(sample(name=PREFIX.replace("1234", "12345")))

    def test_reused_pid_fails(self):
        s = sample()
        s["start_utc_ticks"] += 1
        with self.assertRaises(ValueError):
            summarize(s)

    def test_duplicate_cached_sample_not_fresh(self):
        v = summarize(sample(), sample())
        self.assertEqual(v["fresh_positive_compute_samples"], [7])
        self.assertEqual(v["dedicated_samples_bytes"], [500])
        with self.assertRaises(ValueError):
            e.require_positive({"dedicated_peak_bytes": None}, {"dedicated_peak_bytes": None}, v)

    def test_same_timestamp_two_engines_not_two_samples(self):
        s = sample()
        row = dict(s["engine_rows"][0])
        row["Name"] = row["Name"].replace("_eng_1_", "_eng_2_")
        s["engine_rows"].append(row)
        self.assertEqual(summarize(s)["fresh_positive_compute_samples"], [7])

    def test_changed_cached_values_fail(self):
        for other in (sample(dedicated=501), sample(utilization=8)):
            with self.assertRaises(ValueError):
                summarize(sample(), other)

    def test_copy_3d_not_compute(self):
        v = summarize(sample(kind="Copy"), sample(t=101, kind="3D"))
        self.assertEqual(v["fresh_positive_compute_samples"], [])

    def test_regression_fails(self):
        with self.assertRaises(ValueError):
            summarize(sample(t=100), sample(t=99))

    def test_two_phys_rejected(self):
        with self.assertRaises(ValueError):
            summarize(sample(), sample(t=101, name=PREFIX[:-1]+"1"))

    def test_empty_distinct_from_zero(self):
        s = sample()
        s.update(memory_rows=[], engine_rows=[], memory_observed=False, engine_observed=False)
        self.assertIsNone(summarize(s)["dedicated_peak_bytes"])
        self.assertEqual(summarize(sample(dedicated=0))["dedicated_peak_bytes"], 0)

    def test_invalid_numeric_and_observation_boundary(self):
        for v in (None, True, -1, 1.5, "NaN"):
            with self.subTest(value=v), self.assertRaises(ValueError):
                summarize(sample(dedicated=v))
        s = sample()
        s["engine_observed"] = False
        with self.assertRaises(ValueError):
            summarize(s)

    def test_comparison_requires_increment(self):
        v = summarize(sample(), sample(t=101, dedicated=600))
        self.assertTrue(e.require_positive({"dedicated_peak_bytes": 200}, {"dedicated_peak_bytes": 100}, v))
        with self.assertRaises(ValueError):
            e.require_positive({"dedicated_peak_bytes": 600}, {"dedicated_peak_bytes": None}, v)


if __name__ == "__main__":
    unittest.main(verbosity=2)
