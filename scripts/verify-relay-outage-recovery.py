#!/usr/bin/env python3
"""Offline classifier of exact controlled relay-outage receipts, no network or live probe."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import runpy
import zipfile

from hostile_network_profiles import gate

ROOT = Path(__file__).resolve().parent
OLD = runpy.run_path(str(ROOT / "test-wan-relay-outage.py"))
HANDLES = OLD["PORT_HANDLES"]
MAX_RECEIPT = 2 * 1024 * 1024
MAX_ZIP = 1024 * 1024


def need(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def read_receipt(path, expected_sha):
    need(re.fullmatch(r"[0-9a-f]{64}", expected_sha) is not None, "bad expected SHA")
    need(0 < path.stat().st_size <= MAX_ZIP, "oversized receipt ZIP")
    need(hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha, "receipt SHA mismatch")
    names = {"transfer.json", "outage-qdisc.json", "summary.json"}
    with zipfile.ZipFile(path) as z:
        need(len(z.infolist()) == 3 and set(z.namelist()) == names, "unexpected receipt members")
        need(all(not i.is_dir() and 0 < i.file_size <= MAX_RECEIPT for i in z.infolist()),
             "receipt entry too large")
        need(z.testzip() is None, "receipt CRC mismatch")
        return {n: json.loads(z.read(n), object_pairs_hook=unique) for n in names}


def check_samples(r):
    samples = r["samples"]
    need(isinstance(samples, list) and 2 <= len(samples) <= 1000, "sample count")
    old_ms, old = -1, [0, 0]
    for s in samples:
        ms, current = s["elapsed_ms"], s["per_source_verified"]
        need(type(ms) is int and ms >= old_ms and 0 <= ms <= r["elapsed_ms"], "bad sample clock")
        need(isinstance(current, list) and len(current) == 2
             and all(type(v) is int and v >= prev for v, prev in zip(current, old)),
             "non-monotonic per-source bytes")
        need(type(s["peer_bytes"]) is int and s["peer_bytes"] == sum(current)
             and s["origin_bytes"] == 0, "peer accounting mismatch")
        old_ms, old = ms, current
    need(old_ms == r["elapsed_ms"] and old == r["per_source_verified"]
         and sum(old) == r["peer_bytes"], "final sample mismatch")
    return samples


def first_after(samples, restore, idx):
    baseline = [row for row in samples if row["elapsed_ms"] <= restore]
    need(baseline, "no pre-restore sample")
    previous = baseline[-1]["per_source_verified"][idx]
    for row in samples:
        if row["elapsed_ms"] > restore and row["per_source_verified"][idx] > previous:
            return row["elapsed_ms"] - restore
    return None


def classify(receipt, case):
    r, q, published = (receipt[n] for n in
                        ("transfer.json", "outage-qdisc.json", "summary.json"))
    handles = HANDLES if case == "both" else HANDLES[:1]
    need(case in ("one", "both"), "unknown case")
    samples = check_samples(r)
    baseline = OLD["summarize"](r, q["snapshots"], handles, q["events_ms"])
    for k,v in baseline.items():
        need(published.get(k) == v, "published summary mismatch")
    need(type(published.get("fixture_process_exit")) is int, "no child exit receipt")
    calculated = gate(samples, r["peer_bytes"], r["elapsed_ms"], r["first_verified_ms"],
                      r["origin_bytes"], r["disk_verified_bytes"], r["relay_coverage"],
                      r["full_hash_verified"])
    need(r["gate"] == calculated, "strict gate calculation mismatch")
    exit_ok = published["fixture_process_exit"] == 0
    affected = [i for i,h in enumerate(HANDLES) if h in handles]
    first = [first_after(samples, baseline["restore_ms"], i) for i in affected]
    recovery = (all(baseline["affected_recovered"]) and all(x is not None for x in first)
                and (baseline["unaffected_continued"] is True if case == "one"
                     else baseline["unaffected_continued"] is None))
    # Keep independent verdicts: a healthy lane can carry aggregate throughput
    # even when an affected lane has died permanently. Fixture validity and
    # recovery are not implied by the aggregate rate or by the child exit.
    return {"scope": "offline classification of controlled relay outage receipts; not WAN",
            "case": case, "fixture_valid": True, "underlying_fixture_exit": published["fixture_process_exit"],
            "underlying_fixture_exit_ok": exit_ok, "recovery_pass": recovery,
            "strict_transfer_pass": calculated["pass"], "affected_recovered": baseline["affected_recovered"],
            "unaffected_continued": baseline["unaffected_continued"],
            "first_post_restore_verified_sample_ms_by_affected_lane": first,
            "outage_start_ms": baseline["outage_start_ms"], "restore_ms": baseline["restore_ms"],
            "before": baseline["before"], "during": baseline["during"], "after": baseline["after"],
            "strict_gate": calculated, "binary_sha256": r["binary_sha256"]}


def regression_control(receipt):
    # Use the exact valid one-lane receipt as shape evidence, but mutate only a
    # copy in memory to model permanently dead affected lane 0. Preserve the
    # original aggregate samples and valid qdisc so this is not a WAN trial.
    negative = copy.deepcopy(receipt)
    r = negative["transfer.json"]
    q = negative["outage-qdisc.json"]
    restore = q["events_ms"][1]
    state = [s for s in r["samples"] if s["elapsed_ms"] <= restore][-1]["per_source_verified"][0]
    for row in r["samples"]:
        if row["elapsed_ms"] > restore:
            row["per_source_verified"] = [state, row["peer_bytes"]-state]
    r["per_source_verified"] = r["samples"][-1]["per_source_verified"]
    summary = OLD["summarize"](r, q["snapshots"], HANDLES[:1], q["events_ms"])
    summary["fixture_process_exit"] = 0
    negative["summary.json"] = summary
    result = classify(negative, "one")
    need(result["fixture_valid"] and result["strict_transfer_pass"]
         and result["underlying_fixture_exit_ok"] and not result["recovery_pass"]
         and result["affected_recovered"] == [False]
         and result["first_post_restore_verified_sample_ms_by_affected_lane"] == [None],
         "aggregate-green dead route mislabeled")
    bad = copy.deepcopy(negative)
    bad["transfer.json"]["samples"][-1]["per_source_verified"][0] -= 1
    try:
        classify(bad, "one")
    except ValueError:
        pass
    else:
        raise ValueError("bad accounting accepted")
    bad = copy.deepcopy(negative)
    bad["summary.json"]["affected_recovered"] = [True]
    try:
        classify(bad, "one")
    except ValueError:
        pass
    else:
        raise ValueError("forged summary accepted")
    print("3 offline recovery verdict controls passed; synthetic mutations not published")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--case", choices=("one", "both"), required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--regression-control", action="store_true")
    p.add_argument("--require-recovery", action="store_true")
    a = p.parse_args()
    try:
        receipt = read_receipt(a.archive, a.sha256)
        result = classify(receipt, a.case)
        if a.regression_control:
            need(a.case == "one", "regression requires single-lane control")
            regression_control(receipt)
    except (ValueError, KeyError, OSError, TypeError, IndexError, zipfile.BadZipFile) as exc:
        result = {"scope": "offline controlled receipt classifier; not WAN",
                  "case": a.case, "fixture_valid": False,
                  "recovery_pass": None, "strict_transfer_pass": None,
                  "error_type": type(exc).__name__}
    with a.report.open("x") as f:
        json.dump(result,f,indent=2)
    print(json.dumps(result),flush=True)
    if not result["fixture_valid"]:
        raise SystemExit(1)
    if a.require_recovery and (not result["recovery_pass"] or not result["underlying_fixture_exit_ok"]):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
