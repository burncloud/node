#!/usr/bin/env python3
"""Owner-triggered Linux physical reverse receiver. No origin, GPU or seed.
The existing approved capability is passed as an opaque private FD to Node.
Only aggregate verified-byte/route/timing receipts are written. No cleanup of
model files, no new service account, firewall, paid resource, or grant.
"""
import argparse
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import signal
import stat
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone

import benchmark_owned_relay as owned_relay

MODEL = "qwen3-4b-pilot:q4_k_m"
PIN = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
SIZE = 2_497_280_256
MIN_RATE = 524288
MIN_REUSE = 64 * 1024**2
MAX_OBSERVATION_GAP_MS = 30000
SAMPLE_INTERVAL_MS = 10000
# Loopback status RPC has a 4-second deadline. Allow that measured jitter,
# but never accept a missed 10-second slot or the historic 15-second cadence.
POST_300_MAX_GAP_MS = 14500
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Refused(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def integer(x):
    need(type(x) is int and 0 <= x <= 2**63 - 1, "bad-integer")
    return x


def private_fd(path, limit, *, allow_empty=False, create=False):
    # No follow, regular owner-only file, no shared hardlinks. The caller
    # keeps the ticket descriptor open; this module never reads its contents.
    flags = os.O_RDONLY if not create else os.O_RDWR | os.O_CREAT
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        m = os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid() and
             stat.S_IMODE(m.st_mode) == 0o600 and m.st_nlink == 1 and
             (0 if allow_empty else 1) <= m.st_size <= limit, "private-file-refused")
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_root(path, profile, pin=PIN, size=SIZE):
    path = Path(path)
    need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
         "absolute-local-work-root-required")
    fresh = not path.exists()
    if path.is_symlink():
        raise Refused("work-root-symlink")
    if fresh:
        need(profile == "cold", "resume-requires-existing-marked-cache")
        path.mkdir(mode=0o700)
    else:
        need(profile == "resume", "cold-requires-new-work-root")
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o700, "private-work-root-required")
    marker = path / "pilot.json"
    expected = {"schema": 1, "model": MODEL, "sha256": pin, "bytes": size}
    def check_marker():
        fd = private_fd(marker, 4096)
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            need(json.load(f) == expected, "cache-pin-mismatch")
    # Do not create a lock or adopt an unmarked pre-existing directory.
    if not fresh:
        check_marker()
    lock = private_fd(path / "receiver.lock", 1, allow_empty=True, create=True)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if fresh:
            with marker.open("x", encoding="utf-8") as f:
                json.dump(expected, f)
                f.flush()
                os.fsync(f.fileno())
        else:
            check_marker()
        # Only the dedicated test directory is inspected. Never delete any
        # existing entries; reject links/unrelated state rather than adopt.
        for i, entry in enumerate(path.rglob("*"), 1):
            m = entry.lstat()
            need(i <= 4096 and m.st_uid == os.geteuid() and
                 (stat.S_ISDIR(m.st_mode) or (stat.S_ISREG(m.st_mode) and m.st_nlink == 1)) and
                 entry.name not in ("identity.key", "identity.port", "state.json"),
                 "unexpected-cache-entry")
        return path, lock
    except BaseException:
        os.close(lock)
        raise


def request(host, endpoint, timeout=4, data=None):
    req = urllib.request.Request(host + endpoint,
                                data=None if data is None else json.dumps(data).encode(),
                                headers={"Content-Type": "application/json"})
    with OPENER.open(req, timeout=timeout) as f:
        return json.load(f)


def receiver_status(r, relay, force):
    need(r.get("receive_only") is True and r.get("relay") is relay and
         r.get("relay_policy") == ("custom" if relay else "disabled") and
         r.get("relay_auth_configured") is relay and r.get("relay_only") is force and
         r.get("shares") == [] and r.get("peers") == [] and integer(r["uploaded"]) == 0,
         "receive-only-policy-mismatch")


def sample(status, elapsed_ms, pin, size, relay, force):
    active = status.get("active", [])
    need(type(active) is list and len(active) <= 1, "ambiguous-active-transfer")
    candidates = [s for s in active if s.get("model") == MODEL and s.get("digest") == "sha256:" + pin]
    need(len(candidates) == len(active), "unexpected-active-transfer")
    last = status.get("last")
    s = candidates[0] if candidates else (
        last if isinstance(last, dict) and last.get("model") == MODEL and
        last.get("digest") == "sha256:" + pin else None)
    if s is None:
        return {"elapsed_ms": elapsed_ms, "peer_bytes": 0, "reused_bytes": 0,
                "origin_bytes": 0, "direct_bytes": 0, "relay_bytes": 0, "unknown_bytes": 0}
    need(integer(s["total"]) == size, "wrong-model-size")
    peer, reuse, origin = (integer(s[k]) for k in ("peer_bytes", "reused_bytes", "origin_bytes"))
    need(origin == 0 and peer + reuse <= size and integer(s["completed"]) == peer + reuse,
         "invalid-verified-accounting")
    routes = dict.fromkeys(("direct", "relay", "unknown"), 0)
    sources = s.get("sources", [])
    need(type(sources) is list and len(sources) <= 32, "invalid-source-count")
    for src in sources:
        counts = src["sampled_route_bytes"]
        need(set(counts) == set(routes) and sum(integer(v) for v in counts.values()) == integer(src["bytes"]),
             "invalid-route-accounting")
        for kind in routes:
            routes[kind] += counts[kind]
    need(sum(routes.values()) == peer and (relay or routes["relay"] == 0) and
         (not force or routes["direct"] == routes["unknown"] == 0),
         "invalid-route-accounting")
    if force and peer:
        net = status.get("network_observation")
        need(isinstance(net, dict) and net.get("bound_ipv4") is False and net.get("bound_ipv6") is False,
             "forced-relay-direct-binding-observed")
    return {"elapsed_ms":elapsed_ms, "peer_bytes":peer, "reused_bytes":reuse,
            "origin_bytes":origin, **{k+"_bytes":v for k,v in routes.items()}}


def route_proven(sample, relay, force):
    """A complete piece can verify without a known selected path.
    Preserve these bytes in diagnostic reports, but do not accept them as
    proof of either bidirectional route. Mixed direct/owned-relay is a
    distinct, explicitly authorized mode.
    """
    if sample["unknown_bytes"] != 0:
        return False
    if force:
        return relay and sample["direct_bytes"] == 0 and sample["relay_bytes"] == sample["peer_bytes"]
    if not relay:
        return sample["relay_bytes"] == 0 and sample["direct_bytes"] == sample["peer_bytes"]
    return sample["direct_bytes"] + sample["relay_bytes"] == sample["peer_bytes"]


def next_sample_wait(elapsed, limit):
    """Wait until the next absolute 10-second slot, not 10s after each RPC."""
    next_slot = (math.floor(elapsed / 10) + 1) * 10
    return max(0, min(limit, next_slot) - elapsed)


def post_300_gap(previous_ms, current_ms):
    return max(0, current_ms - max(300000, previous_ms))


def probe_gate(samples, profile, size=SIZE, *, relay=False, force=False):
    need(profile in ("cold", "resume") and 2 <= len(samples) <= 40, "invalid-probe")
    prev = {"elapsed_ms":-1,"peer_bytes":0,"reused_bytes":0,
            "direct_bytes":0,"relay_bytes":0,"unknown_bytes":0}
    first = last = None
    gap = observation_gap = after_300_gap = 0
    route_is_proven = not force or relay
    for s in samples:
        ms, peer, reuse = (integer(s[k]) for k in ("elapsed_ms","peer_bytes","reused_bytes"))
        need(ms > prev["elapsed_ms"] and peer >= prev["peer_bytes"] and
             reuse >= prev["reused_bytes"] and peer+reuse<=size and integer(s["origin_bytes"]) == 0,
             "invalid-probe-accounting")
        route = ("direct_bytes","relay_bytes","unknown_bytes")
        need(all(integer(s[k]) >= prev[k] for k in route) and sum(s[k] for k in route) == peer,
             "invalid-probe-routes")
        # Include startup-to-first-sample; later gaps cannot be hidden by
        # having good end-point throughput or a single recent window.
        observation_gap = max(observation_gap, ms - max(0, prev["elapsed_ms"]))
        after_300_gap = max(after_300_gap, post_300_gap(prev["elapsed_ms"], ms))
        route_is_proven = route_is_proven and route_proven(s, relay, force)
        if peer > prev["peer_bytes"]:
            first = ms if first is None else first
            if last is not None:
                gap = max(gap, ms-last)
            last = ms
        prev = s
    ms = prev["elapsed_ms"]
    need(300000 <= ms <= 330000, "full-300-second-probe-required")
    need(first is not None and last is not None, "no-verified-probe-progress")
    gap = max(gap, ms-last)
    baselines = [s for s in samples if s["elapsed_ms"] <= ms-120000]
    need(bool(baselines), "recent-window-missing")
    base = baselines[-1]
    recent_ms = ms-base["elapsed_ms"]
    need(120000 <= recent_ms <= 150000, "recent-window-missing")
    rate = prev["peer_bytes"] * 1000 // ms
    recent = (prev["peer_bytes"]-base["peer_bytes"]) * 1000 // recent_ms
    remaining = size - prev["peer_bytes"] - prev["reused_bytes"]
    passed = (rate >= MIN_RATE and recent >= MIN_RATE and first <= 60000 and gap <= 60000 and remaining > 0 and
              observation_gap <= MAX_OBSERVATION_GAP_MS and after_300_gap <= POST_300_MAX_GAP_MS and route_is_proven and
              (prev["reused_bytes"] == 0 if profile == "cold" else prev["reused_bytes"] >= MIN_REUSE))
    return {**prev,"result":"pass" if passed else "fail","profile":profile,
            "verified":False,"verified_goodput_bps":rate,"recent_verified_goodput_bps":recent,
            "recent_window_ms":recent_ms,"first_verified_progress_ms":first,
            "max_sampled_progress_gap_ms":gap,"max_observation_gap_ms":observation_gap,
            "interval_target_ms":SAMPLE_INTERVAL_MS,"post_300_max_observation_gap_ms":after_300_gap,
            "post_300_coverage_proven":after_300_gap <= POST_300_MAX_GAP_MS,
            "route_proven":route_is_proven,"remaining_bytes":remaining,
            "verified_cache_bytes":size-remaining,"samples":samples}


FULL_COUNTERS = ("peer_bytes", "reused_bytes", "origin_bytes",
                 "direct_bytes", "relay_bytes", "unknown_bytes")


def append_full_sample(rows, row):
    # Capture at most one snapshot per monotonic millisecond. An immediate
    # completion can update the initial frame; verified totals may not
    # regress, even across two reads in the same millisecond.
    if rows:
        old = rows[-1]
        need(row["elapsed_ms"] >= old["elapsed_ms"] and
             all(row[k] >= old[k] for k in FULL_COUNTERS),
             "full-observation-regressed")
        if row["elapsed_ms"] == old["elapsed_ms"]:
            rows[-1] = row
            return
    rows.append(row)


def full_progress(rows, relay=False, force=False):
    """Independent full-transfer timing; the 300s probe is never reused as
    evidence of the following acquisition's throughput. A fast completion
    that takes <120s can pass the short gate but cannot prove a long window.
    """
    need(bool(rows) and len(rows) <= 730, "full-observation-missing")
    previous = {"elapsed_ms": 0, **dict.fromkeys(FULL_COUNTERS, 0)}
    first_progress = last_progress = None
    max_observation_gap = max_progress_gap = after_300_gap = 0
    route_is_proven = not force or relay
    windows = []
    baseline = -1
    for i, row in enumerate(rows):
        ms = integer(row["elapsed_ms"])
        need((i == 0 or ms > previous["elapsed_ms"]) and
             all(integer(row[k]) >= previous[k] for k in FULL_COUNTERS) and
             row["origin_bytes"] == 0 and
             row["direct_bytes"]+row["relay_bytes"]+row["unknown_bytes"] == row["peer_bytes"],
             "full-observation-accounting")
        max_observation_gap = max(max_observation_gap, ms - previous["elapsed_ms"])
        after_300_gap = max(after_300_gap, post_300_gap(previous["elapsed_ms"], ms))
        route_is_proven = route_is_proven and route_proven(row, relay, force)
        if row["peer_bytes"] > previous["peer_bytes"]:
            if first_progress is None:
                first_progress = ms
            if last_progress is not None:
                max_progress_gap = max(max_progress_gap, ms-last_progress)
            last_progress = ms
        # Every eligible 120–150s rolling window is evaluated. With dense
        # sampling, no endpoint in the measured long segment can be omitted.
        while baseline+1 < i and rows[baseline+1]["elapsed_ms"] <= ms-120000:
            baseline += 1
        if baseline >= 0:
            elapsed = ms-rows[baseline]["elapsed_ms"]
            speed = (row["peer_bytes"]-rows[baseline]["peer_bytes"])*1000//elapsed
            windows.append(speed if elapsed <= 150000 else 0)
        previous = row
    ms = previous["elapsed_ms"]
    if last_progress is not None:
        max_progress_gap = max(max_progress_gap, ms-last_progress)
    rate = previous["peer_bytes"]*1000//max(1,ms)
    window_min = min(windows) if windows else None
    long_window_proven = (bool(windows) and window_min >= MIN_RATE and
                          max_observation_gap <= MAX_OBSERVATION_GAP_MS and
                          after_300_gap <= POST_300_MAX_GAP_MS)
    passed = (route_is_proven and max_observation_gap <= MAX_OBSERVATION_GAP_MS and
              after_300_gap <= POST_300_MAX_GAP_MS and
              first_progress is not None and first_progress <= 60000 and max_progress_gap <= 60000 and
              rate >= MIN_RATE and (not windows or long_window_proven) and
              (ms < 150000 or bool(windows)))
    return {"result": "pass" if passed else "fail",
            "scope": "sampled full-acquisition goodput, not source ACKs or geographic proof",
            "verified_goodput_bps":rate, "first_verified_progress_ms":first_progress,
            "max_sampled_progress_gap_ms":max_progress_gap,
            "max_observation_gap_ms":max_observation_gap,
            "interval_target_ms":SAMPLE_INTERVAL_MS,"post_300_max_observation_gap_ms":after_300_gap,
            "post_300_coverage_proven":after_300_gap <= POST_300_MAX_GAP_MS,
            "rolling_windows":len(windows),"minimum_rolling_verified_goodput_bps":window_min,
            "long_window_proven":long_window_proven,"route_proven":route_is_proven}


def lease_plan(report, lease, elapsed, max_wait):
    need(report["result"] == "pass", "probe-gate-failed")
    need(60<=lease<=7200 and 60<=max_wait<=7200 and elapsed>=0,"invalid-acceptance-pins-or-window")
    rate = min(report["verified_goodput_bps"], report["recent_verified_goodput_bps"])
    need(rate>=524288 and report["remaining_bytes"]>0,"invalid-acceptance-pins-or-window")
    cap = min(max_wait, lease - math.ceil(elapsed) - 120)
    eta = math.ceil(report["remaining_bytes"] / rate)
    need(cap >= 60 and eta <= cap, "authorized-source-lease-too-short")
    return {"transfer_seconds":cap,"estimated_remaining_seconds":eta,
            "reserve_seconds":120,"scope":"owner-reported lease planning, not guarantee"}


def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


def start_node(binary, env):
    proc = subprocess.Popen([str(binary),"serve"], cwd=env["HOME"], env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True, errors="replace")
    ready = queue.Queue(maxsize=1)
    def drain():
        seen = False
        for line in proc.stderr:
            match = re.search(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}(?![0-9])", line)
            if match and not seen:
                seen = True
                ready.put(match.group(0))
        if not seen:
            ready.put(None)
    threading.Thread(target=drain,daemon=True).start()
    try:
        host = ready.get(timeout=20)
        need(host is not None, "receiver-startup-failed")
        need(request(host,"/api/runtime").get("runtime") == "burncloud-node", "wrong-runtime")
        return proc,host
    except BaseException:
        stop(proc)
        raise


def attempt(binary, env, fd, fingerprint, relay, force, seconds, pin=PIN, size=SIZE, probe=False):
    node = fetch = None
    rows = []
    try:
        node,host = start_node(binary,env)
        receiver_status(request(host,"/api/p2p"),relay,force)
        st=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==fingerprint,
             "private-ticket-file-changed")
        os.lseek(fd,0,os.SEEK_SET)
        child_env={**env,"BURNCLOUD_HOST":host}
        fetch=subprocess.Popen([str(binary),"p2p","fetch",MODEL,"--sha256",pin,"--bytes",str(size),"-"],
                              stdin=fd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=child_env,cwd=env["HOME"])
        start=time.monotonic()
        if probe:
            # Probe intentionally interrupts only this owned fetch and daemon
            # after observing the last sample. All model cache remains.
            while True:
                elapsed=time.monotonic()-start
                if fetch.poll() is not None:
                    try:
                        state=request(host,"/api/p2p")
                        receiver_status(state,relay,force)
                        rows.append(sample(state,round((time.monotonic()-start)*1000),pin,size,relay,force))
                    except (Exception, KeyboardInterrupt):
                        pass
                    return {"result":"fail","reason":"transfer-finished-before-full-probe","samples":rows}
                try:
                    state=request(host,"/api/p2p")
                    receiver_status(state,relay,force)
                    rows.append(sample(state,round((time.monotonic()-start)*1000),pin,size,relay,force))
                except Refused as exc:
                    return {"result":"fail","reason":str(exc),"samples":rows}
                except Exception:
                    return {"result":"fail","reason":"local-observation-failed","samples":rows}
                if rows[-1]["elapsed_ms"] >= seconds*1000:
                    return {"result":"observed","samples":rows}
                time.sleep(next_sample_wait(time.monotonic()-start, seconds))
        # Keep valid samples through the full acquisition, not just the
        # successful short probe. The wait is capped by the original
        # authorization; no automatic retry, new grant or change of route.
        while True:
            rc=fetch.poll()
            try:
                state=request(host,"/api/p2p")
                receiver_status(state,relay,force)
                final=sample(state,round((time.monotonic()-start)*1000),pin,size,relay,force)
                append_full_sample(rows,final)
            except Refused as exc:
                return {"result":"fail","reason":str(exc),"samples":rows}
            except Exception:
                return {"result":"fail","reason":"local-full-observation-failed","samples":rows}
            if rc is not None:
                break
            remaining=seconds-(time.monotonic()-start)
            if remaining <= 0:
                # Stop owned fetch/daemon in finally and leave verified cache.
                return {"result":"fail","reason":"transfer-timeout","partial":final,
                        "samples":rows,"performance":full_progress(rows,relay,force)}
            try:
                fetch.wait(timeout=next_sample_wait(time.monotonic()-start, seconds))
            except subprocess.TimeoutExpired:
                pass
        performance=full_progress(rows,relay,force)
        if rc != 0:
            return {"result":"fail","reason":"peer-fetch-failed","partial":final,
                    "samples":rows,"performance":performance}
        need(final["peer_bytes"]>0 and final["peer_bytes"]+final["reused_bytes"]==size,
             "incomplete-peer-only-transfer")
        result=request(host,"/api/verify",timeout=120,data={"model":MODEL})
        blob=Path(env["BURNCLOUD_MODELS"])/"blobs"/("sha256-"+pin)
        need(result.get("verified") is True and result.get("model")==MODEL and result.get("digest")=="sha256:"+pin and integer(result["size"])==size and
             blob.is_file() and not blob.is_symlink() and blob.stat().st_size==size and sha(blob)==pin,
             "full-independent-weight-proof-missing")
        # Hash acceptance, route attribution and transfer timing are
        # independent. If either observation gate fails, retain the fully
        # verified model but do not report a reverse acquisition pass.
        proven = performance["route_proven"] and route_proven(final, relay, force)
        passed = proven and performance["result"] == "pass"
        return {"result":"pass" if passed else "fail","verified":True,"sha256":pin,
                "bytes":size,"route_proven":proven,"samples":rows,"performance":performance,**final}
    finally:
        stop(fetch)
        stop(node)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--binary-sha256",required=True)
    p.add_argument("--source-sha",required=True)
    p.add_argument("--work-root",type=Path,required=True)
    p.add_argument("--ticket-file",type=Path,required=True)
    p.add_argument("--profile",choices=["cold","resume"],required=True)
    p.add_argument("--probe-only",action="store_true")
    p.add_argument("--source-lease-remaining-seconds",type=int,required=True)
    p.add_argument("--max-transfer-seconds",type=int,default=3600)
    owned_relay.add_arguments(p)
    p.add_argument("--owned-relay-auth-file",type=Path)
    p.add_argument("--relay-only",action="store_true")
    a=p.parse_args()
    start=time.monotonic()
    os.umask(0o077)
    lock=fd=None
    report_path=None
    report={"result":"fail","scope":"owner-triggered Linux reverse receiver, geographic independence and release not proven","direction":"reverse-linux-receiver","binary_sha256":a.binary_sha256,"source_sha":a.source_sha,"model":MODEL,"sha256":PIN,"bytes":SIZE,"start_utc":datetime.now(timezone.utc).isoformat(),"probe_only":a.probe_only}
    phase="preflight"
    try:
        need(os.geteuid()!=0,"nonroot-isolated-owner-required")
        need(re.fullmatch(r"[0-9a-f]{64}",a.binary_sha256) is not None and re.fullmatch(r"[0-9a-f]{40}",a.source_sha) is not None and
             60<=a.source_lease_remaining_seconds<=7200 and 60<=a.max_transfer_seconds<=7200,"invalid-acceptance-pins-or-window")
        binary=a.binary.resolve(strict=True)
        need(binary.is_file() and sha(binary)==a.binary_sha256,"binary-pin-mismatch")
        relay=any((a.owned_relay_config,a.owned_relay_sha256,a.owned_relay_auth_file,a.relay_only))
        need(not relay or all((a.owned_relay_config,a.owned_relay_sha256,a.owned_relay_auth_file)),"explicit-authenticated-owner-relay-required")
        config=owned_relay.load(a.owned_relay_config,a.owned_relay_sha256,"receive-relay" if relay else "receive-direct")
        if relay:
            need(a.owned_relay_auth_file.is_absolute() and a.owned_relay_auth_file.parent.resolve(strict=True) == a.owned_relay_auth_file.parent,
                 "absolute-protected-authorization-file-required")
            auth=private_fd(a.owned_relay_auth_file,16384)
            os.close(auth)
        fd=private_fd(a.ticket_file,65536)
        st=os.fstat(fd);fingerprint=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        root,lock=private_root(a.work_root,a.profile)
        attempt_dir=root/("attempt-"+os.urandom(16).hex());attempt_dir.mkdir(mode=0o700)
        report_path=attempt_dir/"reverse-report.json"
        env={"HOME":str(root),"PATH":str(root),"BURNCLOUD_MODELS":str(root/"models"),
             "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off","BURNCLOUD_HOST":"127.0.0.1:0",
             "BURNCLOUD_P2P":"receive-relay" if relay else "receive-direct","BURNCLOUD_P2P_PARALLELISM":"2" if relay else "6"}
        if relay:
            owned_relay.configured_env(env,config)
            env["BURNCLOUD_P2P_RELAY_AUTH_FILE"]=str(a.owned_relay_auth_file)
            if a.relay_only:env["BURNCLOUD_P2P_RELAY_ONLY"]="1"
        report["relay_policy"]="custom" if relay else "disabled"
        report["relay_only"]=a.relay_only
        phase="bounded-probe"
        need(a.source_lease_remaining_seconds-math.ceil(time.monotonic()-start)>=420,"authorized-source-lease-too-short")
        observation=attempt(binary,env,fd,fingerprint,relay,a.relay_only,300,probe=True)
        report["probe_observation"]=observation
        need(observation["result"]=="observed","probe-ended-without-full-window")
        report["probe"]=probe_gate(observation["samples"],a.profile,relay=relay,force=a.relay_only)
        need(report["probe"]["result"]=="pass","probe-gate-failed")
        if a.probe_only:
            report["result"]="probe-pass"
        else:
            phase="source-lease-plan"
            report["lease_plan"]=lease_plan(report["probe"],a.source_lease_remaining_seconds,time.monotonic()-start,a.max_transfer_seconds)
            phase="full-peer-acquisition"
            full=attempt(binary,env,fd,fingerprint,relay,a.relay_only,report["lease_plan"]["transfer_seconds"])
            report["acquisition"]=full
            need(full["result"]=="pass" and full["reused_bytes"]>=report["probe"]["verified_cache_bytes"],
                 "full-acquisition-or-probe-cache-proof-failed")
            report["result"]="pass"
    except Refused as exc:
        report["failure_stage"]=phase
        report["failure_reason"]=str(exc)
    except (Exception,KeyboardInterrupt):
        report["failure_stage"]=phase
        report["failure_reason"]="receiver-failed-or-interrupted"
    finally:
        if fd is not None:os.close(fd)
        report["end_utc"]=datetime.now(timezone.utc).isoformat()
        try:
            if report_path:
                with report_path.open("x",encoding="utf-8") as f:json.dump(report,f,indent=2);f.write("\n")
                print("Reverse report:",report_path)
            else:
                print("Reverse receiver refused before creating an attempt; no owner cache changed.")
        finally:
            if lock is not None:os.close(lock)
    if report["result"] not in ("probe-pass","pass"):
        raise SystemExit(1)


if __name__=="__main__":
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    main()
