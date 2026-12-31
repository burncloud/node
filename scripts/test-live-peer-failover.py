"""Exact CPU artifact: live source loss and a slow-tail hedge with real GGUF."""
import argparse
import json
from pathlib import Path
import re
import signal
import runpy
import sys
import tempfile
import threading
import time
import urllib.error

BASE = runpy.run_path(str(Path(__file__).resolve().with_name("test-real-peer-resume.py")))
Daemon, SHA, SIZE, PIECE = (BASE[k] for k in ("Daemon", "SHA", "SIZE", "PIECE"))
digest = BASE["digest"]


def contributions(progress):
    rows = progress["sources"]
    counts = {row["node_id"]: row["bytes"] for row in rows}
    assert len(counts) == len(rows)
    assert all(row["sampled_route_bytes"]["relay"] == 0 for row in rows)
    return counts


def complete(receiver, model, *, no_restart_pid=None, node_id=None):
    state = receiver.status()
    BASE["verify_status"](state)
    assert receiver.proc.poll() is None
    if no_restart_pid is not None:
        assert receiver.proc.pid == no_restart_pid and state["node_id"] == node_id
    last = state["last"]
    assert last["status"] == "success" and last["completed"] == last["total"] == SIZE
    assert last["peer_bytes"] == SIZE and last["origin_bytes"] == last["reused_bytes"] == 0
    counts = contributions(last)
    assert sum(counts.values()) == SIZE
    blob = receiver.models / "blobs" / ("sha256-" + SHA)
    assert blob.stat().st_size == SIZE and digest(blob) == SHA
    assert all(not blob.with_suffix(ext).exists() for ext in (".swarm.part", ".swarm.map", ".swarm.hashes"))
    ver = json.loads(receiver.cli("deploy", model, "--offline", "--verify-only", "--json"))
    assert ver["verified"] and ver["digest"] == "sha256:" + SHA and ver["size"] == SIZE
    return last, counts


def revoke(source):
    source.api("/api/p2p/unshare", {"model": "seed"})
    assert not source.status()["shares"]
    source.stop()


def no_persistence(receiver, tickets):
    receiver.stop()
    assert BASE["scan"](receiver.home, BASE["secrets_for"](tickets))


def live_loss(binary, fixture):
    with tempfile.TemporaryDirectory(prefix="burncloud-live-loss-owned-") as td:
        root = Path(td)
        daemons = []

        def make(name, mode, cap=0):
            d = Daemon(root / name, mode, binary, fixture, cap)
            daemons.append(d)
            return d

        try:
            a = make("source-a", "direct", 1048576)
            b = make("source-b", "direct", 2097152)
            ta, tb = a.seed(), b.seed()
            ai, bi = a.status()["node_id"], b.status()["node_id"]
            assert ai and bi and ai != bi and ta != tb
            receiver = make("receiver", "receive-direct")
            BASE["verify_status"](receiver.status())
            assert receiver.status()["node_id"] == ""  # lazy endpoint
            assert receiver.api("/api/tags")["models"] == []
            pid = receiver.proc.pid
            done = threading.Event()
            result = {}
            name = "live-loss:latest"

            def fetch():
                try:
                    result["response"] = receiver.api(
                        "/api/p2p/fetch", {"model": name, "tickets": [ta, tb], "stream": False}, 120)
                except (OSError, urllib.error.URLError):
                    result["interrupted"] = True
                finally:
                    done.set()

            worker = threading.Thread(target=fetch, daemon=True)
            worker.start()
            begin = time.monotonic()
            before = None
            while time.monotonic() - begin < 60:
                assert not done.is_set(), "fetch ended before owned source-loss injection"
                s = receiver.status()
                if s["active"]:
                    active = s["active"][0]
                    pre = contributions(active)
                    if set(pre) == {ai, bi} and min(pre.values()) >= PIECE and active["completed"] < SIZE - PIECE:
                        before, rid = active, s["node_id"]
                        assert rid and before["origin_bytes"] == before["reused_bytes"] == 0
                        break
                time.sleep(.1)
            assert before, "did not observe verified contributions from both sources"
            lost_at = round((time.monotonic() - begin) * 1000)
            a.stop(abrupt=True)
            assert a.proc.returncode != 0 and receiver.proc.poll() is None
            assert done.wait(105)
            worker.join(2)
            assert not worker.is_alive() and result.get("response", {}).get("status") == "success"
            last, post = complete(receiver, name, no_restart_pid=pid, node_id=rid)
            assert set(post) == {ai, bi} and post[ai] == pre[ai] and post[bi] > pre[bi]
            # The healthy source may win a hedge before the dead connection reaches
            # its timeout. A retry count of zero is valid if an actual hedge occurred.
            assert last["retries"] > 0 or last["hedges"] > 0
            dimensions = BASE["verify_embedding"](receiver.api(
                "/api/embed", {"model": name, "input": "verified surviving peer"}, 120))
            try:
                receiver.api("/api/p2p/share", {"model": name})
            except urllib.error.HTTPError as exc:
                assert 400 <= exc.code < 500
            else:
                raise AssertionError("receive-only sharing enabled")
            no_persistence(receiver, [ta, tb])
            revoke(b)
            return {"result": "pass", "same_receiver_pid_and_identity": True,
                    "before_loss_bytes": before["completed"], "source_loss_at_ms": lost_at,
                    "before_loss_contributions": sorted(pre.values()), "dead_source_verified_bytes": post[ai],
                    "surviving_source_verified_bytes": post[bi], "total_verified_bytes": SIZE,
                    "retries": last["retries"], "hedges": last["hedges"], "origin_bytes": 0, "reused_bytes": 0,
                    "exact_final_sha": True, "embedding_dimensions": dimensions,
                    "receiver_no_capability_or_identity_persisted": True,
                    "elapsed_ms": round((time.monotonic() - begin) * 1000)}
        finally:
            for d in reversed(daemons):
                d.stop(True)


def slow_tail(binary, fixture):
    with tempfile.TemporaryDirectory(prefix="burncloud-tail-hedge-owned-") as td:
        root = Path(td)
        daemons = []

        def make(name, mode, cap=0):
            d = Daemon(root / name, mode, binary, fixture, cap)
            daemons.append(d)
            return d

        try:
            a = make("slow", "direct", 262144)
            b = make("fast", "direct", 2097152)
            ta, tb = a.seed(), b.seed()
            ai, bi = a.status()["node_id"], b.status()["node_id"]
            assert ai and bi and ai != bi and ta != tb
            receiver = make("receiver", "receive-direct")
            BASE["verify_status"](receiver.status())
            name = "tail-hedge:latest"
            begin = time.monotonic()
            actual = receiver.api("/api/p2p/fetch", {"model": name, "tickets": [ta, tb], "stream": False}, 120)
            assert actual["status"] == "success"
            last, by = complete(receiver, name)
            assert last["hedges"] >= 1 and set(by) == {ai, bi} and min(by.values()) > 0
            # With an 8:1 sender-cap ratio, a stale spare must not keep
            # feeding the slow sender. Bound actual slow contribution.
            assert by[ai] <= 2 * PIECE, "slow source dominated spare streams"
            no_persistence(receiver, [ta, tb])
            revoke(a)
            revoke(b)
            return {"result": "pass", "slow_cap_bps": 262144, "fast_cap_bps": 2097152,
                    "slow_verified_bytes": by[ai], "fast_verified_bytes": by[bi],
                    "total_verified_bytes": SIZE, "hedges": last["hedges"], "retries": last["retries"],
                    "origin_bytes": 0, "reused_bytes": 0, "duplicates_not_counted": True,
                    "exact_final_sha": True, "receiver_no_capability_or_identity_persisted": True,
                    "elapsed_ms": round((time.monotonic() - begin) * 1000)}
        finally:
            for d in reversed(daemons):
                d.stop(True)


def late_source(binary, fixture):
    """Keep first-source progress while a second authorized source is temporarily unavailable."""
    with tempfile.TemporaryDirectory(prefix="burncloud-late-source-owned-") as td:
        root = Path(td)
        daemons = []
        frozen = False

        def make(name, mode, cap=0):
            d = Daemon(root / name, mode, binary, fixture, cap)
            daemons.append(d)
            return d

        try:
            early = make("early", "direct", 2 * 1048576)
            late = make("late", "direct", 4 * 1048576)
            ta, tb = early.seed(), late.seed()
            ai, bi = early.status()["node_id"], late.status()["node_id"]
            assert ai and bi and ai != bi and ta != tb
            receiver = make("receiver", "receive-direct")
            BASE["verify_status"](receiver.status())
            assert receiver.status()["node_id"] == ""
            pid = receiver.proc.pid
            name = "late-peer:latest"
            done, outcome = threading.Event(), {}

            def fetch():
                try:
                    outcome["response"] = receiver.api(
                        "/api/p2p/fetch", {"model": name, "tickets": [tb, ta], "stream": False}, 120)
                except (OSError, urllib.error.URLError):
                    outcome["interrupted"] = True
                finally:
                    done.set()

            # Only suspend the separately owned test source. The granted ticket
            # remains unchanged; no unauthorized discovery or other network.
            late.proc.send_signal(signal.SIGSTOP)
            frozen = True
            start = time.monotonic()
            worker = threading.Thread(target=fetch, daemon=True)
            worker.start()
            first, rid = None, None
            while time.monotonic() - start < 35:
                assert not done.is_set(), "download ended before late source was restored"
                state = receiver.status()
                if state["active"] and state["active"][0]["completed"] >= PIECE:
                    first, rid = state["active"][0], state["node_id"]
                    break
                time.sleep(.05)
            assert first and rid and first["completed"] < SIZE - PIECE
            assert set(contributions(first)) == {ai}
            # Ticket 0 was suspended; ticket 1 won the first verified table.
            # Its dial ordinal must not become scheduler position zero.
            assert first["sources"][0]["attempt"] == 1
            assert 1 in {o["attempt"] for o in first["phases"]["transport_observation"]["peers"]}
            assert first["origin_bytes"] == first["reused_bytes"] == 0
            restore_ms = round((time.monotonic() - start) * 1000)
            assert restore_ms > 750, "late source did not outlast legacy gathering interval"
            late.proc.send_signal(signal.SIGCONT)
            frozen = False
            assert late.status()["shares"]
            assert done.wait(115)
            worker.join(2)
            assert not worker.is_alive() and outcome.get("response", {}).get("status") == "success"
            last, counts = complete(receiver, name, no_restart_pid=pid, node_id=rid)
            assert set(counts) == {ai, bi} and counts[bi] > 0
            assert {row["node_id"]: row["attempt"] for row in last["sources"]} == {ai: 1, bi: 0}
            assert {o["attempt"] for o in last["phases"]["transport_observation"]["peers"]} == {0, 1}
            assert counts[ai] >= first["completed"]
            dimensions = BASE["verify_embedding"](receiver.api(
                "/api/embed", {"model": name, "input": "verified late peer contribution"}, 120))
            no_persistence(receiver, [ta, tb])
            revoke(early)
            revoke(late)
            return {"result": "pass", "same_receiver_pid_and_identity": True,
                    "first_verified_bytes_before_restore": first["completed"], "restore_after_ms": restore_ms,
                    "early_verified_bytes": counts[ai], "late_verified_bytes": counts[bi],
                    "early_transport_attempt": 1, "late_transport_attempt": 0, "stable_attempt_attribution": True,
                    "total_verified_bytes": SIZE, "origin_bytes": 0, "reused_bytes": 0,
                    "retries": last["retries"], "exact_final_sha": True, "embedding_dimensions": dimensions,
                    "receiver_no_capability_or_identity_persisted": True,
                    "elapsed_ms": round((time.monotonic() - start) * 1000)}
        finally:
            if frozen:
                late.proc.send_signal(signal.SIGCONT)
            for d in reversed(daemons):
                d.stop(True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "fixture", "manifest", "report"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--source-sha", required=True)
    cli.add_argument("--late-source-only", action="store_true", help="Target only out-of-order peer admission and attribution")
    args = cli.parse_args()
    assert sys.platform == "linux" and __debug__, "native Linux with assertions required"
    assert not args.report.exists() and not args.report.is_symlink(), "report exists"
    assert args.manifest.stat().st_size <= 16384
    m = json.loads(args.manifest.read_text())
    assert re.fullmatch(r"[0-9a-f]{40}", args.source_sha) and m["source_sha"] == args.source_sha
    assert isinstance(m["ci_run_id"], str) and re.fullmatch(r"[1-9][0-9]*", m["ci_run_id"])
    assert re.fullmatch(r"[0-9a-f]{64}", m["archive_sha256"]) and m["result"] == "bytes-verified"
    binary, fixture = args.binary.resolve(strict=True), args.fixture.resolve(strict=True)
    assert m["binary_sha256"] == digest(binary) and m["packaging_tree"] == "clean"
    assert digest(fixture) == SHA and fixture.stat().st_size == SIZE
    result = {"scope": "same-host independent real GGUF peers; app-level sender caps; not WAN, GPU or speed superiority",
              "candidate": m, "weight_sha256": SHA, "weight_bytes": SIZE}
    if not args.late_source_only:
        result["source_loss"] = live_loss(binary, fixture)
        result["slow_tail"] = slow_tail(binary, fixture)
    result["late_source"] = late_source(binary, fixture)
    result["result"] = "pass"
    with args.report.open("x") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit("live peer failover failed: " + type(exc).__name__) from None
