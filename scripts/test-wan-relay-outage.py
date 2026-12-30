#!/usr/bin/env python3
"""Test-only outage supervisor for a disposable two-relay loopback namespace."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import sys
import time

PIN = "05c423a61b79caf0c0060389499818307029414c8c75ac77bbb271af64570652"
PORT_HANDLES = ("30:", "40:")
START = 60
OUTAGE = 45


def check(ok, message):
    if not ok:
        raise ValueError(message)


def snapshot():
    return json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"]))


def path(q, handle, loss):
    rows = [r for r in q if r.get("kind") == "netem" and r.get("handle") == handle]
    check(len(rows) == 1, "missing owned netem handle")
    row = rows[0]
    opts = row.get("options", {})
    check(abs(opts.get("delay", {}).get("delay", -1) - .05) < 1e-6, "wrong qdisc delay")
    check(abs(opts.get("loss-random", {}).get("loss", -1) - loss) < 1e-6, "wrong qdisc loss")
    return row


def change(handles, percent):
    for handle in handles:
        parent = "1:3" if handle == "30:" else "1:4"
        subprocess.run(["tc", "qdisc", "change", "dev", "lo", "parent", parent,
                        "handle", handle, "netem", "limit", "20000", "delay",
                        "50ms", "loss", f"{percent}%"], check=True)


def record(child, marker, deadline):
    while time.monotonic() < deadline:
        if marker.exists():
            t = json.loads(marker.read_text())["start_monotonic_ns"]
            check(isinstance(t, int) and abs(time.monotonic_ns() - t) < 10_000_000_000,
                  "bad observation marker")
            return t
        check(child.poll() is None, "fixture ended before observation")
        time.sleep(.1)
    raise ValueError("observation marker timeout")


def wait_until(child, when):
    while time.monotonic_ns() < when:
        check(child.poll() is None, "fixture ended during planned observation")
        time.sleep(min(.1, max(0, (when - time.monotonic_ns()) / 1e9)))


def contributions(report, lo, hi):
    samples = [x for x in report["samples"] if lo <= x["elapsed_ms"] <= hi]
    check(samples, "missing receiver sample window")
    return samples[0]["per_source_verified"], samples[-1]["per_source_verified"]


def summarize(r, qrows, handles, events):
    start, stop = events
    check(58_000 <= start <= 62_000 and 103_000 <= stop <= 108_000,
          "outage timing outside bounded window")
    q0, q1, q2, q3 = qrows
    for h in PORT_HANDLES:
        path(q0, h, .05)
        begin = path(q1, h, 1.0 if h in handles else .05)
        end = path(q2, h, 1.0 if h in handles else .05)
        path(q3, h, .05)
        if h in handles:
            check(end.get("drops", 0) > begin.get("drops", 0), "no injected drops observed")
    check(r["binary_sha256"] == PIN and r["elapsed_ms"] >= 300000
          and r["stream_ceiling"] == 2 and r["source_upload_caps_bps"] == [2097152, 2097152]
          and r["origin_bytes"] == r["reused_bytes"] == 0 and r["udp_reachable"]
          and r["shared_content_pin"] and r["receiver_no_ip_observations"] > 0
          and r["disk_verified_bytes"] >= r["peer_bytes"] and r["revoked"]
          and not r["full_hash_verified"], "invalid controlled transfer evidence")
    before, at_start = contributions(r, 5_000, 58_000)
    during0, during1 = contributions(r, start + 5_000, stop - 3_000)
    after0, after1 = contributions(r, stop + 5_000, 300_100)
    check(all(v > 0 for v in at_start), "both sources did not contribute before outage")
    healthy = [i for i,h in enumerate(PORT_HANDLES) if h not in handles]
    affected = [i for i,h in enumerate(PORT_HANDLES) if h in handles]
    continued = all(during1[i] > during0[i] for i in healthy) if healthy else None
    recovered = [after1[i] > after0[i] for i in affected]
    return {"scope": "controlled owned relay outage and recovery; not WAN",
            "outage_handles": list(handles), "outage_start_ms": start, "restore_ms": stop,
            "proof": True, "route_coverage_at_end": r["relay_coverage"],
            "before": at_start, "during": [during1[i]-during0[i] for i in range(2)],
            "after": [after1[i]-after0[i] for i in range(2)],
            "unaffected_continued": continued, "affected_recovered": recovered,
            "strict_gate": r["gate"], "binary_sha256": r["binary_sha256"]}


def child(a):
    # Use the very same fixture runtime and route/disk accounting, adding only
    # a readiness marker immediately before the real fetch call.
    fixture = runpy.run_path(str(Path(__file__).with_name("test-wan-multi-owned-relays.py")))
    run = fixture["run"]
    base = run.__globals__["MultiReceiver"]

    class MarkingReceiver(base):
        def api(self, name, *args, **kwargs):
            if name == "/api/p2p/fetch":
                temporary = a.marker.with_suffix(".tmp")
                with temporary.open("x") as f:
                    json.dump({"start_monotonic_ns": time.monotonic_ns()}, f)
                temporary.rename(a.marker)
            return super().api(name, *args, **kwargs)

    run.__globals__["MultiReceiver"] = MarkingReceiver
    try:
        run(a.binary, a.relay, a.output / "transfer.json", 2, 0)
    finally:
        run.__globals__["MultiReceiver"] = base


def supervise(a):
    check(os.geteuid() == 0, "supervisor must run only in isolated net namespace")
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
    check([x["ifname"] for x in links] == ["lo"], "not isolated loopback namespace")
    check(re.fullmatch(r"[A-Za-z0-9_.-]+", a.user) is not None and a.user != "root", "invalid runner user")
    check(a.output.is_dir() and not a.marker.exists() and not (a.output / "transfer.json").exists(),
          "output or marker not fresh")
    handles = PORT_HANDLES if a.case == "both" else PORT_HANDLES[:1]
    script = Path(__file__).resolve()
    p = subprocess.Popen(["runuser", "-u", a.user, "--", sys.executable, str(script),
                          "--child", "--case", a.case, "--binary", str(a.binary),
                          "--relay", str(a.relay), "--relay-sha", a.relay_sha,
                          "--output", str(a.output), "--marker", str(a.marker)],
                         start_new_session=True)
    qrows = []
    events = []
    changed = False
    try:
        t = record(p, a.marker, time.monotonic() + 150)
        wait_until(p, t + START * 10**9)
        qrows.append(snapshot())
        for h in PORT_HANDLES:
            path(qrows[-1], h, .05)
        changed = True
        change(handles, 100)
        events.append((time.monotonic_ns() - t) // 1_000_000)
        qrows.append(snapshot())
        wait_until(p, t + (START + OUTAGE) * 10**9)
        qrows.append(snapshot())
        change(handles, 5)
        changed = False
        events.append((time.monotonic_ns() - t) // 1_000_000)
        qrows.append(snapshot())
        rc = p.wait(timeout=260)
        r = json.loads((a.output / "transfer.json").read_text())
        summary = summarize(r, qrows, handles, events)
        summary["fixture_process_exit"] = rc
        with (a.output / "summary.json").open("x") as f:
            json.dump(summary, f, indent=2)
        print(json.dumps(summary), flush=True)
        # A closed route or slow valid result is not throughput success.
        # The original fixture's nonzero exit is not silently overridden.
        check(rc == 0, "underlying fixture failed")
    finally:
        if changed:
            change(handles, 5)
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=10)
        with (a.output / "outage-qdisc.json").open("x") as f:
            json.dump({"events_ms": events, "snapshots": qrows}, f, indent=2)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--child", action="store_true")
    p.add_argument("--case", choices=("one", "both"), required=True)
    p.add_argument("--user")
    p.add_argument("--relay-sha", required=True)
    for k in ("binary", "relay", "output", "marker"):
        p.add_argument("--" + k, type=Path, required=True)
    a = p.parse_args()
    import hashlib
    check(hashlib.sha256(a.binary.read_bytes()).hexdigest() == PIN, "candidate pin mismatch")
    check(re.fullmatch(r"[0-9a-f]{64}", a.relay_sha) is not None
          and hashlib.sha256(a.relay.read_bytes()).hexdigest() == a.relay_sha, "relay pin mismatch")
    if a.child:
        child(a)
    else:
        supervise(a)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("controlled outage fixture failed: " + type(e).__name__, file=sys.stderr)
        raise SystemExit(1) from None
