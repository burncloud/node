#!/usr/bin/env python3
"""Validate candidate-bound native Windows WDDM observations.

This is a parser, not an inference harness. It does not interpret aggregate
card activity, copy/3D engines, or absent instances as GPU inference proof.
"""
import re

NAME = re.compile(
    r"pid_(?P<pid>[1-9][0-9]*)_luid_0x(?P<high>[0-9a-fA-F]{1,8})"
    r"_0x(?P<low>[0-9a-fA-F]{1,8})_phys_(?P<phys>[0-9]+)"
    r"(?:_eng_(?P<engine>[0-9]+)_engtype_(?P<kind>[A-Za-z0-9_]+))?"
)
COMPUTE = re.compile(r"Compute(?:_[0-9]+)?\Z", re.IGNORECASE)


def require(ok, label):
    if not ok:
        raise ValueError(label)


def uint(value, label, upper=2**64-1):
    # Reject bool, float, null, and ambiguous localized strings.
    require(type(value) in (int, str) and re.fullmatch(r"[0-9]+", str(value)),
            label)
    result = int(value)
    require(0 <= result <= upper, label)
    return result


def normalize_sample(sample, pid, start_ticks, device):
    require(type(sample) is dict and type(pid) is int and pid > 0
            and type(start_ticks) is int and start_ticks > 0,
            "invalid expected process identity")
    require(sample.get("process_id") == pid
            and sample.get("start_utc_ticks") == start_ticks,
            "sample belongs to another process instance")
    high, low = device["high"], device["low"]
    require(type(high) is int and type(low) is int
            and 0 <= high <= 0xffffffff and 0 <= low <= 0xffffffff
            and (high or low), "invalid selected CUDA LUID")
    memory, engines, physical = {}, {}, set()
    for field, observed, is_engine in (
        ("memory_rows", "memory_observed", False),
        ("engine_rows", "engine_observed", True),
    ):
        rows = sample.get(field)
        require(type(rows) is list and sample.get(observed) is bool(rows),
                "invalid observation boundary")
        for row in rows:
            require(type(row) is dict and type(row.get("Name")) is str,
                    "invalid WDDM row")
            match = NAME.fullmatch(row["Name"])
            require(match is not None and int(match["pid"]) == pid,
                    "foreign PID or unrecognized counter instance")
            require((match["engine"] is not None) == is_engine,
                    "counter type does not match instance")
            if (int(match["high"], 16), int(match["low"], 16)) != (high, low):
                continue
            phys = int(match["phys"])
            physical.add(phys)
            stamp = uint(row["Timestamp_Sys100NS"], "invalid timestamp")
            require(stamp > 0, "unavailable provider timestamp")
            if is_engine:
                key = (phys, int(match["engine"]), match["kind"].lower())
                require(key not in engines, "duplicate engine observation")
                engines[key] = {
                    "timestamp": stamp,
                    "utilization": uint(row["UtilizationPercentage"], "invalid utilization", 100),
                    "running_time": uint(row["RunningTime"], "invalid running time"),
                    "compute": bool(COMPUTE.fullmatch(match["kind"])),
                }
            else:
                require(phys not in memory, "duplicate memory observation")
                memory[phys] = {
                    "timestamp": stamp,
                    "dedicated_bytes": uint(row["DedicatedUsage"], "invalid memory"),
                }
    # Never sum different physical adapters sharing a LUID or infer the WDDM
    # phys index from CUDA ordinal/node mask. Ambiguous attribution fails.
    require(len(physical) <= 1, "ambiguous physical adapter under selected LUID")
    return {"physical": next(iter(physical), None),
            "memory": next(iter(memory.values()), None), "engines": engines}


def summarize(samples, pid, start_ticks, device):
    require(type(samples) is list and samples, "empty sample sequence")
    normalized = [normalize_sample(s, pid, start_ticks, device) for s in samples]
    physical = {s["physical"] for s in normalized if s["physical"] is not None}
    require(len(physical) <= 1, "physical adapter changed across samples")
    memories, positive_compute = [], {}
    previous_memory, previous_engine = None, {}
    for sample in normalized:
        m = sample["memory"]
        if m is not None:
            if previous_memory is not None:
                require(m["timestamp"] >= previous_memory["timestamp"], "memory timestamp regressed")
            if previous_memory is not None and m["timestamp"] == previous_memory["timestamp"]:
                require(m == previous_memory, "cached memory changed without a new timestamp")
            else:
                memories.append(m["dedicated_bytes"])
                previous_memory = m
        for key, e in sample["engines"].items():
            last = previous_engine.get(key)
            if last is not None:
                require(e["timestamp"] >= last["timestamp"], "engine timestamp regressed")
            # A repeat of a cached provider sample cannot count as a fresh
            # utilization sample. RunningTime is retained only for inspection;
            # different provider versions may format it differently.
            if e["timestamp"] != (last["timestamp"] if last else None):
                if e["compute"] and e["utilization"] > 0:
                    positive_compute[e["timestamp"]] = max(positive_compute.get(e["timestamp"], 0), e["utilization"])
                previous_engine[key] = e
            else:
                require(e == last, "cached engine changed without a new timestamp")
    return {"physical": next(iter(physical), None),
            "dedicated_samples_bytes": memories,
            "dedicated_peak_bytes": max(memories) if memories else None,
            "fresh_positive_compute_samples": [positive_compute[t] for t in sorted(positive_compute)],
            "scope": "WDDM observation only; not standalone inference proof"}


def require_positive(control, baseline, workload):
    peak = workload["dedicated_peak_bytes"]
    require(type(peak) is int and peak > 0,
            "no matching selected-device dedicated memory")
    for previous in (control, baseline):
        if previous.get("physical") is not None:
            require(previous["physical"] == workload["physical"], "physical adapter differs across arms")
        value = previous["dedicated_peak_bytes"]
        if value is not None:
            require(peak > value, "no dedicated increment over measured comparison")
    require(len(workload["fresh_positive_compute_samples"]) >= 2,
            "two fresh positive selected-device compute observations required")
    require(len(workload["dedicated_samples_bytes"]) >= 2,
            "two fresh matching dedicated memory observations required")
    # No claim that the baseline was zero if its row was absent.
    return True
