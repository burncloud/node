#!/usr/bin/env python3
"""Independently audit a pinned, redacted, completed native Windows acquisition.
A model SHA pass alone is not useful-speed WAN proof. No network, ticket,
private key, actual model, or device access. A consistent report is not
geographic attestation, a source revocation receipt, or release approval.
"""
import argparse
import bisect
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

_spec = importlib.util.spec_from_file_location(
    "native_probe_audit", Path(__file__).with_name("verify-native-long-probe.py"))
_common = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_common)
AuditError = _common.AuditError
need, count, pin, exact, utc = (_common.need, _common.count, _common.pin,
                                _common.exact, _common.utc)
MODEL, PIN, SIZE, MIN = _common.MODEL, _common.PIN, _common.SIZE, _common.MIN
ROUTES = ("direct_bytes", "relay_bytes", "unknown_bytes")
COUNTERS = ("peer_bytes", "reused_bytes", "origin_bytes", *ROUTES)
MAX_BYTES = 16 * 1024 * 1024


def read_report(path, sha):
    """Bounded JSON and independently supplied digest, no secret inputs."""
    pin(sha)
    p = Path(path)
    need(p.suffix.lower() == ".json", "only redacted JSON receipts are accepted")
    info = p.lstat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES,
         "redacted report must be a bounded regular file")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        need(stat.S_ISREG(opened.st_mode) and (opened.st_dev, opened.st_ino, opened.st_size) ==
             (info.st_dev, info.st_ino, info.st_size), "redacted report changed before reading")
        raw = f.read(MAX_BYTES + 1)
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == sha,
         "redacted original receipt SHA-256 mismatch")
    try:
        data = json.loads(raw, object_pairs_hook=_common.without_duplicate_keys,
                          parse_constant=_common.reject_constant)
    except (UnicodeError, json.JSONDecodeError):
        raise AuditError("malformed redacted report") from None
    need(type(data) is dict, "redacted report must be an object")
    return data


def bytes_checked(row, size, *, completed=None):
    need(type(row) is dict, "byte accounting must be an object")
    q = {k: count(row[k], maximum=size) for k in COUNTERS}
    need(q["origin_bytes"] == 0 and q["peer_bytes"] + q["reused_bytes"] <= size and
         sum(q[k] for k in ROUTES) == q["peer_bytes"], "full byte accounting is invalid")
    if completed is not None:
        need(q["peer_bytes"] + q["reused_bytes"] == completed,
             "completed bytes differ from verified peer and cache")
    return q


def route_ok(row, route):
    if row["unknown_bytes"] != 0:
        return False
    if route == "direct":
        return row["relay_bytes"] == 0 and row["direct_bytes"] == row["peer_bytes"]
    if route == "forced-relay":
        return row["direct_bytes"] == 0 and row["relay_bytes"] == row["peer_bytes"]
    return row["direct_bytes"] + row["relay_bytes"] == row["peer_bytes"]


def calculate(trace, route, size, transfer):
    """Calculate from raw observations, not PowerShell self-reported speed.
    Missing frames are absent, never zero samples. Every available rolling
    window uses the latest eligible baseline and all verified quantities.
    """
    need(type(trace) is dict, "missing full trace")
    elapsed = count(trace["elapsed_ms"], maximum=14415000)
    rows = trace["samples"]
    need(type(rows) is list and len(rows) <= 1450, "invalid full trace sample count")
    exact(trace, "interval_target_ms", 10000)
    final_claim = trace["final_sample_proven"]
    need(type(final_claim) is bool, "invalid final sample claim")
    available, missing = [], 0
    previous_wall = -1
    previous = dict.fromkeys(COUNTERS, 0)
    route_proven = True
    for row in rows:
        need(type(row) is dict, "invalid full trace row")
        wall = count(row["wall_elapsed_ms"], maximum=elapsed)
        need(wall > previous_wall, "full observation wall time regressed")
        previous_wall = wall
        if row["observation"] == "unavailable-or-rejected":
            need(set(row) == {"wall_elapsed_ms", "observation"}, "missing frame contains invented metrics")
            missing += 1
            continue
        exact(row, "observation", "available")
        c = bytes_checked(row, size, completed=count(row["completed_bytes"], maximum=size))
        need(all(c[k] >= previous[k] for k in COUNTERS), "verified full trace regressed")
        route_proven = route_proven and route_ok(c, route)
        available.append((wall, c, row))
        previous = c
    exact(trace, "available_samples", len(available))
    exact(trace, "unavailable_or_rejected_samples", missing)
    times = [t for t, _, _ in available]
    coverage = [0, *times, elapsed]
    observation_gap = max((b-a for a,b in zip(coverage,coverage[1:])), default=0)
    post_300_gap=max((max(0,b-max(a,300000)) for a,b in zip(coverage,coverage[1:])), default=0)
    post_300_coverage=post_300_gap<=13500
    progress = []
    prior = 0
    for t,c,_ in available:
        if c["peer_bytes"] > prior:
            progress.append(t)
        prior = c["peer_bytes"]
    first = progress[0] if progress else None
    gap = max((b-a for a,b in zip(progress,[*progress[1:],elapsed])), default=0)
    overall = previous["peer_bytes"]*1000//max(1,elapsed)
    windows = []
    for i,(t,c,_) in enumerate(available):
        j = bisect.bisect_right(times,t-120000,0,i)-1
        if j >= 0:
            span = t-times[j]
            windows.append((c["peer_bytes"]-available[j][1]["peer_bytes"])*1000//span
                           if span <= 150000 else 0)
    minimum = min(windows) if windows else None
    timing = (bool(available) and observation_gap <= 30000 and post_300_coverage and first is not None
              and first <= 60000 and gap <= 60000 and overall >= MIN)
    long_proven = bool(windows) and minimum >= MIN and timing and route_proven
    final = bool(final_claim and available and times[-1] == elapsed and
                 available[-1][2]["status"] == "success" and
                 available[-1][2]["completed_bytes"] == size)
    if final_claim:
        need(final and available[-1][1] == transfer,
             "claimed final frame does not match the completed transfer")
    passed = (timing and route_proven and (not windows or long_proven)
              and (elapsed < 150000 or bool(windows)) and final)
    return {"result":"pass" if passed else "fail",
            "complete_verified_model":True, "final_sample_proven":final,
            "route_proven":route_proven and previous["peer_bytes"] > 0,
            "timing_gate_passed":timing, "elapsed_ms":elapsed,
            "verified_peer_bytes":previous["peer_bytes"],
            "verified_goodput_bps":overall,"available_samples":len(available),
            "unavailable_samples":missing,"first_verified_progress_ms":first,
            "max_observation_gap_ms":observation_gap,"max_sampled_progress_gap_ms":gap,
            "rolling_windows":len(windows),"minimum_rolling_verified_goodput_bps":minimum,
            "long_window_proven":long_proven,"interval_target_ms":10000,
            "post_300_max_observation_gap_ms":post_300_gap,"post_300_coverage_proven":post_300_coverage}


def verify(report, source, binary, route, config=None, *, allow_short=False):
    pin(source,40);pin(binary)
    need(route in ("direct","owned-relay","forced-relay"), "invalid independent route policy")
    exact(report,"source_sha",source);exact(report,"binary_sha256",binary)
    exact(report,"model",MODEL);exact(report,"sha256",PIN);exact(report,"bytes",SIZE)
    exact(report,"result","pass");exact(report,"verified",True)
    exact(report,"acquisition","p2p-transfer-or-verified-resume")
    exact(report,"probe_profile","Resume")
    for key in ("long_direct_probe","transfer_timeout"):
        if key in report: exact(report,key,False)
    relay = route != "direct"
    forced = route == "forced-relay"
    expected = "custom" if relay else "disabled"
    exact(report,"relay_allowed",relay);exact(report,"requested_relay_policy",expected)
    exact(report,"confirmed_relay_policy",expected);exact(report,"requested_relay_only",forced)
    exact(report,"confirmed_relay_only",forced)
    exact(report,"requested_relay_auth_configured",relay)
    exact(report,"confirmed_relay_auth_configured",relay)
    if relay:
        pin(config);exact(report,"owned_relay_config_sha256",config)
    else:
        need(config is None and "owned_relay_config_sha256" not in report,
             "unexpected independent relay configuration")
    exact(report,"relay_only_route_proven",forced)
    transfer=bytes_checked(report["transfer"],SIZE,completed=SIZE)
    need(transfer["peer_bytes"]>0,"no new verified peer bytes")
    trace=report["full_transfer_trace"]
    start, begin, end = utc(report["start_utc"]), utc(trace["transfer_started_utc"]), utc(report["end_utc"])
    need(start <= begin <= end, "report UTC sequence is inconsistent")
    need((end-begin).total_seconds()*1000+2000 >= count(trace["elapsed_ms"]),
         "monotonic full observation exceeds the report interval")
    calc=calculate(trace,route,SIZE,transfer)
    claimed=report["full_transfer_performance"]
    need(type(claimed) is dict and set(claimed) == set(calc)|{"scope"},
         "unexpected full performance receipt schema")
    for key,value in calc.items():
        exact(claimed,key,value)
    good = calc["result"] == "pass" and (calc["long_window_proven"] or allow_short)
    return {"result":"pass" if good else "fail",
            "scope":"independently consistent full model report; not geographic, GPU, source revocation or release attestation",
            "route_policy":route,"full_verified_model":True,
            "peer_bytes":transfer["peer_bytes"],"reused_bytes":transfer["reused_bytes"],
            "performance":calc}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--report-sha256",required=True)
    p.add_argument("--source-sha",required=True)
    p.add_argument("--binary-sha256",required=True)
    p.add_argument("--route",choices=["direct","owned-relay","forced-relay"],required=True)
    p.add_argument("--owned-relay-config-sha256")
    p.add_argument("--allow-short-completion",action="store_true",
                   help="only assess short completion; never claim sustained long WAN")
    a=p.parse_args()
    try:
        result=verify(read_report(a.report,a.report_sha256),a.source_sha,a.binary_sha256,a.route,
                      a.owned_relay_config_sha256,allow_short=a.allow_short_completion)
    except (AuditError,KeyError,TypeError,ValueError,IndexError,OSError,OverflowError):
        # Do not print raw exception strings, paths, receiver IDs or contents.
        print(json.dumps({"result":"invalid","reason":"redacted receipt or independent contract did not verify"}))
        return 2
    print(json.dumps(result))
    return 0 if result["result"]=="pass" else 1


if __name__ == "__main__":
    sys.exit(main())
