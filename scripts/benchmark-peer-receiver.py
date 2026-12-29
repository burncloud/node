#!/usr/bin/env python3
"""Measure authorized GGUF P2P delivery on a fresh local receiver (no registry).

The source tickets are read from stdin. Receive-direct adds a real 384-dimensional
embedding and absence-of-persisted-grants check (use the pinned embedding GGUF).
Only SHA-256, timing, verified-byte
counts and sampled route categories appear in the report. The caller owns the
source authorization and network access. Direct is default; relay is opt-in.
"""
import argparse
import benchmark_owned_relay as owned_relay
import base64
import math
import os
import stat
import hashlib
import http.client
import json
from pathlib import Path
import re
import queue
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.error


def request(host, path, data=None, timeout=5):
    encoded = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(host + path, data=encoded,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as response:
        return json.load(response)


def validate_sources(stats, size, minimum, maximum, mode):
    # A successful local import does not by itself establish
    # multi-source delivery. Require observed byte conservation and
    # the caller's requested minimum number of positive contributors.
    sources = stats.get("sources")
    if (stats.get("status") != "success" or stats.get("total") != size
            or stats.get("completed") != size
            or any(type(stats.get(k)) is not int for k in ("total", "completed", "peers"))
            or not isinstance(sources, list)
            or not minimum <= len(sources) <= maximum
            or stats.get("peers") != len(sources)):
        raise RuntimeError("not enough verified sources or invalid final transfer state")
    node_ids = set()
    contributed = 0
    for source in sources:
        if not isinstance(source, dict):
            raise RuntimeError("invalid contributor record")
        node = source.get("node_id")
        amount = source.get("bytes")
        sampled = source.get("sampled_route_bytes")
        if (not isinstance(node, str) or not re.fullmatch(r"[0-9a-f]{64}", node) or node in node_ids
                or type(amount) is not int or amount <= 0
                or not isinstance(sampled, dict) or set(sampled) != {"direct", "relay", "unknown"}
                or any(type(n) is not int or n < 0 for n in sampled.values())
                or sum(sampled.values()) != amount
                or (mode in ("direct", "receive-direct") and sampled["relay"] != 0)):
            raise RuntimeError("invalid contributor or sampled byte accounting")
        if sampled["direct"] and sampled["relay"]:
            observed = "mixed"
        elif sampled["unknown"]:
            observed = "unknown"
        elif sampled["direct"]:
            observed = "direct"
        else:
            observed = "relay"
        last = source.get("last_route")
        if (source.get("route") != observed or not isinstance(last, str)
                or last not in sampled or not sampled[last]):
            raise RuntimeError("route label differs from observed byte samples")
        node_ids.add(node)
        contributed += amount
    if contributed != size:
        raise RuntimeError("verified contributor bytes do not conserve total")
    return sources


def verified_accounting_observation(stats, size, required, maximum, mode):
    # One or more positive contributors establish a structurally valid
    # transfer, not necessarily the requested multi-source acceptance.
    # Keep only aggregate counters in an inconclusive report.
    sources = validate_sources(stats, size, 1, maximum, mode)
    return {"weight_verified": True, "peer_bytes": size, "origin_bytes": 0, "reused_bytes": 0,
            "positive_source_count": len(sources), "required_source_count": required,
            "sampled_route_bytes": {kind: sum(s["sampled_route_bytes"][kind] for s in sources)
                                    for kind in ("direct", "relay", "unknown")},
            "embedding_dimensions": None, "receive_only_verified": False}


def receive_only_secrets(tickets):
    # Decode the existing bounded ticket format without ever logging its grant.
    secrets = []
    for ticket in tickets:
        try:
            encoded = ticket.split("_", 1)[1]
            raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            cap = json.loads(raw)["cap"]
            if not isinstance(cap, str) or not re.fullmatch(r"[0-9a-f]{64}", cap):
                raise ValueError()
        except (ValueError, KeyError, IndexError, TypeError):
            raise RuntimeError("invalid receiver-only capability format") from None
        secrets.extend((ticket.encode("ascii"), cap.encode("ascii"), bytes.fromhex(cap)))
    return secrets


def inspect_receive_only_output(root, secrets):
    # The fresh owned temp directory contains only this isolated candidate.
    # Bound all scans, reject links and persisted capability/identity files.
    total = 0
    for count, path in enumerate(root.rglob("*"), 1):
        meta = path.lstat()
        if count > 4096 or path.name in {"state.json", "identity.key", "identity.port"}:
            raise RuntimeError("unexpected persistent receive-only output")
        if stat.S_ISDIR(meta.st_mode):
            continue
        total += meta.st_size
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
                meta.st_size > 128 * 1024**2 or total > 256 * 1024**2):
            raise RuntimeError("unexpected persistent receive-only output")
        content = path.read_bytes()
        if any(secret in content for secret in secrets):
            raise RuntimeError("receiver-only grant persisted")
    return True


def verify_receive_only_status(status, relay_allowed=False):
    if (status.get("receive_only") is not True or status.get("relay") is not relay_allowed or status.get("shares") != [] or
            status.get("peers") != [] or type(status.get("uploaded")) is not int or
            status["uploaded"] != 0):
        raise RuntimeError("receiver-only capability isolation failed")


def verify_embedding(response):
    data = response.get("embeddings")
    if not isinstance(data, list) or len(data) != 1:
        raise RuntimeError("actual receiver-only embedding missing")
    vector = data[0]
    if (not isinstance(vector, list) or len(vector) != 384 or
            not all(type(v) in (int, float) and math.isfinite(v) for v in vector) or
            not any(v != 0 for v in vector)):
        raise RuntimeError("actual receiver-only embedding invalid")
    return len(vector)


DIAGNOSTIC_PHASES = {"preflight", "startup", "transfer", "weight_verification",
                     "accounting", "embedding", "isolation", "shutdown", "output_scan", "report"}
DIAGNOSTIC_REASONS = {"failure", "http_error", "no_reachable_peer_piece_table",
                      "wrong_ticket_content", "download_cancelled", "too_many_transfers",
                      "request_timeout", "request_error", "transfer_incomplete",
                      "loopback_refused", "loopback_disconnected", "loopback_reset",
                      "loopback_incomplete_response", "invalid_json_response",
                      "loopback_transport_error", "observation_deadline",
                      "invalid_source_accounting", "insufficient_verified_sources",
                      "weight_verification_failed", "not_cold_peer_only", "digest_mismatch"}


# Only exact product status labels may enter the failure receipt. Never retain
# returned node IDs, model names, addresses, raw errors, or capabilities.
DIAGNOSTIC_STAGES = {"none", "unknown", "finding peers", "checking saved pieces",
                     "downloading verified pieces", "retrying piece on another source",
                     "verifying sha256 digest", "using verified local weight"}
DIAGNOSTIC_TERMINAL_STATES = {"none", "success", "interrupted"}
DIAGNOSTIC_SCOPES = {"not_applicable", "fetch_reply", "status_poll", "deadline", "postcondition"}
DIAGNOSTIC_PROCESS_STATES = {"not_started", "running", "exited", "signaled"}


def classify_request_failure(error):
    # urllib wraps socket errors (including timeouts) in URLError in some
    # versions. Classify by exception type, never by its message or URL.
    cause = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(cause, TimeoutError):
        return "request_timeout"
    if isinstance(cause, http.client.RemoteDisconnected):
        return "loopback_disconnected"
    if isinstance(cause, ConnectionRefusedError):
        return "loopback_refused"
    if isinstance(cause, (ConnectionResetError, BrokenPipeError)):
        return "loopback_reset"
    if isinstance(cause, (http.client.IncompleteRead, http.client.BadStatusLine)):
        return "loopback_incomplete_response"
    if isinstance(cause, (json.JSONDecodeError, UnicodeDecodeError)):
        return "invalid_json_response"
    if isinstance(cause, OSError) or isinstance(error, urllib.error.URLError):
        return "loopback_transport_error"
    return "request_error"


class Diagnostic:
    def __init__(self, path, size):
        self.path = path
        self.size = size
        self.phase = "preflight"
        self.reason = "failure"
        self.http_status = None
        self.peer_bytes_observed = 0
        self.scope = "not_applicable"
        self.stage = "none"
        self.terminal_state = "none"
        self.node_initialized = None
        self.poll_samples = 0
        self.receiver_parallelism = None
        self.max_retries = 0
        self.process_state = "not_started"
        self.transfer_elapsed_ms = None
        self.progress_events = 0
        self.first_progress_ms = None
        self.last_progress_ms = None
        self.timed_peer_bytes = 0
        self.accounting = None

    def mark(self, phase):
        assert phase in DIAGNOSTIC_PHASES
        self.phase = phase

    def observe(self, tasks):
        sampled = None
        for task in tasks:
            if not isinstance(task, dict):
                continue
            count = task.get("peer_bytes")
            if type(count) is int and 0 <= count <= self.size:
                self.peer_bytes_observed = max(self.peer_bytes_observed, count)
                sampled = count if sampled is None else max(sampled, count)
            stage = task.get("status")
            if isinstance(stage, str) and stage in ("success", "interrupted"):
                self.terminal_state = stage
            else:
                self.stage = stage if isinstance(stage, str) and stage in DIAGNOSTIC_STAGES else "unknown"
            retries = task.get("retries")
            if type(retries) is int and 0 <= retries <= 2**32-1:
                self.max_retries = max(self.max_retries, retries)
        return sampled

    def observe_status(self, status, elapsed_ms=None):
        if not isinstance(status, dict):
            return
        self.poll_samples = min(self.poll_samples + 1, 65535)
        parallelism = status.get("parallelism")
        if type(parallelism) is int and 1 <= parallelism <= 16:
            self.receiver_parallelism = parallelism
        node = status.get("node_id")
        if self.node_initialized is not True:
            if node == "":
                self.node_initialized = False
            elif isinstance(node, str) and re.fullmatch(r"[0-9a-f]{64}", node):
                self.node_initialized = True
        tasks = status.get("active") or []
        if isinstance(tasks, dict):
            tasks = [tasks]
        sampled = self.observe(tasks) if isinstance(tasks, list) else None
        if not tasks and isinstance(status.get("last"), dict):
            sampled = self.observe([status["last"]])
        # Only timed polling samples during this transfer establish a progress
        # timeline. An untimed final HTTP status can establish bytes, but not
        # when those bytes arrived. Ignore cached/repeated/regressing counts.
        if (elapsed_ms is not None and sampled is not None and sampled > self.timed_peer_bytes):
            assert type(elapsed_ms) is int and 0 <= elapsed_ms <= 86500000
            assert self.last_progress_ms is None or elapsed_ms >= self.last_progress_ms
            if self.progress_events == 0:
                self.first_progress_ms = elapsed_ms
            self.last_progress_ms = elapsed_ms
            self.progress_events = min(self.progress_events + 1, 65535)
            self.timed_peer_bytes = sampled

    def observe_process(self, returncode):
        self.process_state = "running" if returncode is None else "signaled" if returncode < 0 else "exited"

    def elapsed(self, start):
        self.transfer_elapsed_ms = min(max(0, round((time.monotonic()-start)*1000)), 86500000)

    def failure_receipt(self):
        assert self.phase in DIAGNOSTIC_PHASES and self.reason in DIAGNOSTIC_REASONS
        assert self.stage in DIAGNOSTIC_STAGES and self.scope in DIAGNOSTIC_SCOPES
        assert self.terminal_state in DIAGNOSTIC_TERMINAL_STATES
        assert self.process_state in DIAGNOSTIC_PROCESS_STATES
        since_last = (self.transfer_elapsed_ms - self.last_progress_ms
                      if self.transfer_elapsed_ms is not None and self.last_progress_ms is not None else None)
        assert since_last is None or since_last >= 0
        return {"schema":4,"result":"inconclusive","phase":self.phase,"reason":self.reason,
                "http_status":self.http_status,"peer_bytes_observed":self.peer_bytes_observed,
                "accounting":self.accounting,
                "observation":{"scope":self.scope,"last_stage":self.stage,"terminal_state":self.terminal_state,
                    "endpoint_initialized":self.node_initialized,"poll_samples":self.poll_samples,
                    "receiver_parallelism":self.receiver_parallelism,
                    "max_retries":self.max_retries,"process_before_cleanup":self.process_state,
                    "transfer_elapsed_ms":self.transfer_elapsed_ms,
                    "verified_progress_events":self.progress_events,
                    "first_verified_progress_ms":self.first_progress_ms,
                    "last_verified_progress_ms":self.last_progress_ms,
                    "verified_peer_bytes_in_timed_polls":self.timed_peer_bytes,
                    "time_since_last_verified_progress_ms":since_last}}

    def write_failure(self):
        with self.path.open("x", encoding="utf-8") as f:
            json.dump(self.failure_receipt(),f,indent=2);f.write("\n")


def classify_http_failure(error):
    # Only a bounded exact known server error becomes a public reason code.
    # Never retain/print the actual body, URL, exception or tickets.
    known = {"no reachable peer provided the pinned piece table":"no_reachable_peer_piece_table",
             "all tickets must pin the same model and piece table":"wrong_ticket_content",
             "download cancelled":"download_cancelled",
             "too many active transfers":"too_many_transfers"}
    try:
        raw = error.read(4097)
        if len(raw) <= 4096:
            body = json.loads(raw)
            message = body.get("error") if isinstance(body, dict) else None
            if isinstance(message,str):
                return known.get(message,"http_error")
    except (OSError, ValueError, TypeError):
        pass
    return "http_error"


def main():
    import sys
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", required=True, type=Path)
    p.add_argument("--binary-sha256", help="independently verified receiver binary SHA-256")
    p.add_argument("--sha256", required=True)
    p.add_argument("--size", required=True, type=int)
    p.add_argument("--mode", choices=("direct", "relay", "receive-direct", "receive-relay"), default="direct",
                   help="receive-only modes also require a real 384-dimensional embedding; receive-relay explicitly permits public relay metadata")
    p.add_argument("--min-sources", type=int, default=1, help="minimum distinct peers contributing verified bytes")
    p.add_argument("--deadline", type=int, default=1800)
    p.add_argument("--poll-ms", type=int, default=100)
    p.add_argument("--parallelism", type=int, default=6, help="explicit benchmark lane count; does not change product defaults")
    p.add_argument("--report", required=True, type=Path)
    p.add_argument("--diagnostic", type=Path, help="new redacted failure-only receipt")
    owned_relay.add_arguments(p)
    args = p.parse_args()
    if args.diagnostic is not None and (args.diagnostic.resolve() == args.report.resolve() or
            args.diagnostic.exists() or args.diagnostic.is_symlink()):
        p.error("diagnostic must be a separate new output path")
    diag = Diagnostic(args.diagnostic,args.size)
    try:
        run(args,p,diag)
    except Exception:
        if args.diagnostic is None:
            raise
        diag.write_failure()
        print("Receiver benchmark failed: "+diag.phase+"/"+diag.reason,file=sys.stderr)
        raise SystemExit(1) from None


def run(args,p,diag):
    import sys
    config = owned_relay.load(args.owned_relay_config, args.owned_relay_sha256, args.mode)
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256) or args.size <= 0 or not 1 <= args.deadline <= 86400 or not 50 <= args.poll_ms <= 10000 or not 1 <= args.min_sources <= 32 or not 1 <= args.parallelism <= 16:
        p.error("invalid digest, size, deadline, poll interval or lane count")
    binary = args.binary.resolve(strict=True)
    if args.report.exists():
        p.error("refusing to overwrite report")
    with binary.open("rb") as f:
        build_hash = hashlib.file_digest(f, "sha256").hexdigest()
    if args.binary_sha256 is not None and (
            not re.fullmatch(r"[0-9a-f]{64}", args.binary_sha256)
            or build_hash != args.binary_sha256):
        p.error("receiver binary SHA-256 mismatch")
    # Avoid command-line exposure. Do not print exception details carrying tickets.
    raw = sys.stdin.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        p.error("ticket input is too large")
    tickets = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    del raw
    if not args.min_sources <= len(tickets) <= 32 or any(not t.startswith(("burncloud1_", "olama1_")) for t in tickets):
        p.error("expected enough authorized peer tickets on stdin")
    receive_only = args.mode in ("receive-direct", "receive-relay")
    relay_allowed = args.mode == "receive-relay"
    secrets = receive_only_secrets(tickets) if receive_only else []
    diag.mark("startup")
    with tempfile.TemporaryDirectory(prefix="burncloud-wan-receiver-") as temp:
        root = Path(temp)
        env = {"HOME": str(root), "PATH": str(root), "BURNCLOUD_MODELS": str(root / "models"),
               "BURNCLOUD_REGISTRY": "off", "BURNCLOUD_HOST": "127.0.0.1:0", "BURNCLOUD_P2P": args.mode,
               "BURNCLOUD_P2P_PARALLELISM": str(args.parallelism)}
        if os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE"):
            env.update(BURNCLOUD_LLAMA_ENGINE_DIR=os.environ["BURNCLOUD_TEST_OFFICIAL_BUNDLE"], BURNCLOUD_LLAMA_BACKEND="cpu")
        owned_relay.configured_env(env, config)
        with subprocess.Popen([str(binary), "serve"], stderr=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, env=env, text=True) as proc:
            try:
                # Startup prints the randomized loopback URL. Never expose the management API.
                ready = queue.Queue(maxsize=1)
                def drain():
                    found = False
                    for line in proc.stderr:
                        match = re.search(r"http://127\.0\.0\.1:[0-9]+", line)
                        if not found and match:
                            found = True
                            ready.put(match.group(0))
                    if not found:
                        ready.put(None)
                threading.Thread(target=drain, daemon=True).start()
                try:
                    host = ready.get(timeout=15)
                except queue.Empty:
                    raise RuntimeError("receiver startup timed out") from None
                if not host:
                    raise RuntimeError("receiver did not start on a loopback address")
                runtime = request(host, "/api/runtime")
                if runtime.get("product") != "BurnCloud Node":
                    raise RuntimeError("unexpected runtime")
                before = request(host, "/api/p2p")
                owned_relay.verify_policy(before, config)
                diag.observe_status(before)
                if (not isinstance(before, dict) or type(before.get("parallelism")) is not int
                        or before["parallelism"] != args.parallelism):
                    raise RuntimeError("actual receiver lane count differs")
                if receive_only:
                    verify_receive_only_status(before, relay_allowed)
                    if before.get("node_id") != "":
                        raise RuntimeError("unexpected preexisting receive-only identity")
                diag.mark("transfer")
                result = {}
                done = threading.Event()
                start = time.monotonic()
                first_verified = None
                def transfer():
                    try:
                        result["response"] = request(host, "/api/p2p/fetch", {"model":"wan-benchmark", "tickets":tickets,"stream":False}, timeout=args.deadline)
                    except urllib.error.HTTPError as error:
                        result["http_status"] = error.code if type(error.code) is int and 100 <= error.code <= 599 else None
                        result["reason"] = classify_http_failure(error)
                        result["error"] = True
                    except Exception as error:
                        result["reason"] = classify_request_failure(error)
                        result["error"] = True
                    finally:
                        done.set()
                worker = threading.Thread(target=transfer, daemon=True)
                worker.start()
                while not done.wait(args.poll_ms / 1000):
                    # The observer owns diagnostics. The fetch thread only
                    # records its result; cleanup cannot race/overwrite a
                    # deadline or a failed local management poll.
                    remaining = args.deadline - (time.monotonic() - start)
                    if remaining <= 0:
                        diag.scope = "deadline"
                        diag.reason = "observation_deadline"
                        diag.elapsed(start)
                        raise RuntimeError("deadline exceeded")
                    try:
                        stats = request(host, "/api/p2p", timeout=min(5, remaining))
                    except urllib.error.HTTPError as error:
                        diag.scope = "status_poll"
                        diag.reason = classify_http_failure(error)
                        diag.http_status = error.code if type(error.code) is int and 100 <= error.code <= 599 else None
                        diag.elapsed(start)
                        raise RuntimeError("local management HTTP observation failed") from None
                    except Exception as error:
                        diag.scope = "status_poll"
                        diag.reason = classify_request_failure(error)
                        diag.elapsed(start)
                        raise RuntimeError("local management observation failed") from None
                    observed_ms = min(max(0, round((time.monotonic() - start) * 1000)), 86500000)
                    diag.observe_status(stats, elapsed_ms=observed_ms)
                    if diag.first_progress_ms is not None and first_verified is None:
                        first_verified = diag.first_progress_ms
                worker.join()
                elapsed = time.monotonic() - start
                diag.elapsed(start)
                if result.get("error") or result.get("response", {}).get("status") != "success":
                    diag.scope = "fetch_reply" if result.get("error") else "postcondition"
                    diag.reason = result.get("reason", "transfer_incomplete")
                    diag.http_status = result.get("http_status")
                    try:
                        final = request(host, "/api/p2p")
                        diag.observe_status(final)
                    except Exception:
                        pass
                    raise RuntimeError("transfer did not report success")
                status = request(host, "/api/p2p")
                stats = status["last"]
                diag.observe_status(status)
                if type(status.get("parallelism")) is not int or status["parallelism"] != args.parallelism:
                    raise RuntimeError("actual receiver lane count changed")
                diag.mark("weight_verification")
                env["BURNCLOUD_HOST"] = host
                verify = json.loads(subprocess.check_output([str(binary), "deploy", "wan-benchmark", "--offline", "--verify-only", "--json"], env=env, text=True, timeout=120, stderr=subprocess.DEVNULL))
                if (verify.get("digest") != "sha256:" + args.sha256
                        or type(verify.get("size")) is not int or verify["size"] != args.size
                        or verify.get("verified") is not True):
                    diag.reason = "weight_verification_failed"
                    diag.scope = "postcondition"
                    raise RuntimeError("final weight pin mismatch")
                diag.mark("accounting")
                if (any(type(stats.get(k)) is not int for k in ("peer_bytes", "origin_bytes", "reused_bytes"))
                        or stats["peer_bytes"] != args.size or stats["origin_bytes"] != 0 or stats["reused_bytes"] != 0):
                    diag.reason = "not_cold_peer_only"
                    diag.scope = "postcondition"
                    raise RuntimeError("not a cold peer-only transfer")
                if stats.get("digest") != "sha256:" + args.sha256:
                    diag.reason = "digest_mismatch"
                    diag.scope = "postcondition"
                    raise RuntimeError("transfer stats weight digest mismatch")
                try:
                    diag.accounting = verified_accounting_observation(stats, args.size, args.min_sources,
                                                                      len(tickets), args.mode)
                except (RuntimeError, ValueError, TypeError, KeyError):
                    diag.scope = "postcondition"
                    diag.reason = "invalid_source_accounting"
                    raise RuntimeError("invalid verified-source accounting") from None
                owned_relay.verify_policy(status, config)
                data = {"version":runtime.get("version"),"binary_sha256":build_hash,
                        "binary_pin_verified":args.binary_sha256 is not None,"mode":args.mode,"weight_sha256":args.sha256,"size":args.size,
                        "receiver_parallelism":diag.receiver_parallelism,
                        "elapsed_seconds":round(elapsed,3),"application_goodput_mib_s":round(args.size / (1024**2) / elapsed,3),
                        "first_verified_piece_observed_ms":first_verified,"poll_ms":args.poll_ms,
                        "peer_bytes":stats["peer_bytes"],"origin_bytes":stats["origin_bytes"],"reused_bytes":stats["reused_bytes"],"min_sources":args.min_sources,
                        "sources":stats.get("sources"),"retries":stats.get("retries"),"hedges":stats.get("hedges"),
                        "route_note":"completion-time route samples are not path-level wire byte accounting; first verified observation is not TTFB", "verified":True}
                if receive_only:
                    diag.mark("isolation")
                    verify_receive_only_status(status, relay_allowed)
                    if any(secret in json.dumps(status).encode() for secret in secrets):
                        raise RuntimeError("receive-only status exposed a capability")
                    diag.mark("embedding")
                    data["embedding_dimensions"] = verify_embedding(request(
                        host, "/api/embed", {"model":"wan-benchmark", "input":"receiver-only actual GGUF"},
                        timeout=120))
                    diag.accounting["embedding_dimensions"] = data["embedding_dimensions"]
                    diag.mark("isolation")
                    try:
                        request(host, "/api/p2p/share", {"model":"wan-benchmark"})
                    except urllib.error.HTTPError as error:
                        if not 400 <= error.code < 500:
                            raise RuntimeError("unexpected sharing rejection") from None
                    else:
                        raise RuntimeError("receive-only sharing unexpectedly allowed")
                    final_status = request(host, "/api/p2p")
                    owned_relay.verify_policy(final_status, config)
                    verify_receive_only_status(final_status, relay_allowed)
                    if any(secret in json.dumps(final_status).encode() for secret in secrets):
                        raise RuntimeError("receive-only final status exposed a capability")
                diag.mark("shutdown")
            finally:
                diag.observe_process(proc.poll())
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill();proc.wait()
                        if receive_only:
                            raise RuntimeError("receiver-only shutdown exceeded bound") from None
        if receive_only:
            diag.mark("output_scan")
            data["receive_only_verified"] = inspect_receive_only_output(root, secrets)
            data["receive_only_relay_allowed"] = relay_allowed
            diag.accounting["receive_only_verified"] = True
        # Do not punish functional verified delivery by skipping usable model
        # checks. But a single-source success cannot become a multi-source
        # passing receipt, even if every other condition was satisfied.
        if diag.accounting["positive_source_count"] < args.min_sources:
            diag.mark("accounting")
            diag.scope = "postcondition"
            diag.reason = "insufficient_verified_sources"
            raise RuntimeError("requested distinct verified contributors not observed")
        diag.mark("report")
        if config is not None:
            data.update(owned_relay_config_sha256=args.owned_relay_sha256, relay_policy="custom")
        with args.report.open("x", encoding="utf-8") as f:
            json.dump(data,f,indent=2);f.write("\n")
        print(f"Verified cold peer-only transfer: {args.size} bytes, {elapsed:.2f}s; report {args.report}")


if __name__ == "__main__":
    main()
