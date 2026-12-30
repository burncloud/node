#!/usr/bin/env python3
"""Test-only bounded continuation of an incomplete 4 MiB piece over synthetic mTLS.

This is not Node's wire protocol. Previously verified piece/cache identity is
unchanged. No partial read is verified or persisted. Only loopback fixtures.
"""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import runpy
import secrets
import socket
import ssl
import struct
import tempfile
import threading
import time

from hostile_network_profiles import AGGREGATE_CAP, DURATION, PIECE, gate

BASE = runpy.run_path(str(Path(__file__).with_name("test-tls-peer-transport.py")))
need, sha, exact, write_exact, contexts = (BASE[k] for k in
    ("need", "sha", "exact", "write_exact", "contexts"))
COUNT = BASE["COUNT"]
PORT = BASE["PORT"]
MAGIC = b"BC-TLS-RANGE-LAB1"
CHUNK = 65536
CUT = 1024 * 1024
SLOW_CAP = 32768


def decode(request, allow_offset):
    need(len(request) == 8, "wrong request length")
    index, offset = struct.unpack(">II", request)
    need(index < COUNT and offset < PIECE and offset % CHUNK == 0,
         "out of range or unaligned request")
    need(allow_offset or offset == 0, "restart comparator cannot request suffix")
    return index, offset


def body_for(index):
    return bytes([index + 1]) * PIECE


def verify_complete(body, expected):
    need(len(body) == PIECE and hmac.compare_digest(sha(body), expected),
         "complete piece length or independent SHA mismatch")


def serve(listener, ctx, client_pin, grant, pin, expiry, revoked, stats, errors, resume):
    cut_once = set()
    try:
        while time.monotonic() < expiry and not revoked.is_set():
            try:
                raw, address = listener.accept()
            except TimeoutError:
                continue
            with raw:
                need(address[0] == "127.0.0.1", "non-loopback fixture")
                raw.settimeout(4)
                try:
                    with ctx.wrap_socket(raw, server_side=True) as sock:
                        sock.setblocking(False)
                        need(hmac.compare_digest(sha(sock.getpeercert(binary_form=True)), client_pin),
                             "wrong client certificate pin")
                        header = exact(sock, len(MAGIC) + 64, min(expiry, time.monotonic() + 10))
                        need(not revoked.is_set() and time.monotonic() < expiry
                             and hmac.compare_digest(header, MAGIC + grant + pin), "invalid grant")
                        stats["authenticated_connections"] += 1
                        while time.monotonic() < expiry and not revoked.is_set():
                            request = exact(sock, 8, min(expiry, time.monotonic() + 180))
                            index, offset = decode(request, resume)
                            data = body_for(index)
                            end = min(expiry, time.monotonic() + 180)
                            write_exact(sock, struct.pack(">I", PIECE - offset), end, revoked)
                            if index not in cut_once and offset < CUT:
                                # Identical cut boundary for both modes. After an
                                # incidental early fault a valid aligned prefix
                                # may already exist; keep the absolute cut point.
                                write_exact(sock, data[offset:CUT], end, revoked)
                                cut_once.add(index)
                                stats["forced_interruptions"] += 1
                                stats["submitted_body_bytes"] += CUT-offset
                                break
                            write_exact(sock, data[offset:], end, revoked)
                            stats["submitted_body_bytes"] += PIECE - offset
                            stats["complete_responses"] += 1
                except ValueError as e:
                    errors.append(type(e).__name__)
                except (ssl.SSLError, OSError, EOFError, TimeoutError):
                    if not revoked.is_set():
                        stats["connection_interruptions"] += 1
    except Exception as e:
        errors.append(type(e).__name__)


def run(report, mode, rate, port):
    resume = mode == "resume"
    with tempfile.TemporaryDirectory(prefix="bc-range-lab-") as td:
        root = Path(td)
        dst = root / "receiver.bin"
        # Independently commit every whole piece and the full fixture.
        hashes = []
        file_hash = hashlib.sha256()
        for i in range(COUNT):
            b = bytes([i + 1]) * PIECE
            hashes.append(sha(b))
            file_hash.update(b)
        pin = file_hash.digest()
        server_ctx, client_ctx, server_pin, client_pin = contexts(root)
        grant = secrets.token_bytes(32)
        revoked, stop = threading.Event(), threading.Event()
        errors = []
        sender = {"authenticated_connections": 0, "forced_interruptions": 0,
                  "submitted_body_bytes": 0, "complete_responses": 0, "connection_interruptions": 0}
        lock = threading.Lock()
        progress = {"peer_bytes": 0, "raw_body_bytes": 0, "verified_pieces": 0,
                    "first_verified_ms": None, "retries": 0, "resume_requests": 0,
                    "discarded_prefix_bytes": 0, "unverified_tail_bytes": 0, "connect_ms": []}
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(2)
        listener.settimeout(.2)
        start = time.monotonic()
        deadline = start + DURATION
        thread = threading.Thread(target=serve, args=(listener, server_ctx, client_pin, grant,
            pin, deadline+5, revoked, sender, errors, resume), daemon=True)
        thread.start()

        def receive():
            index = 0
            body = bytearray()
            try:
                with dst.open("xb") as f:
                    while index < COUNT and time.monotonic() < deadline and not stop.is_set():
                        try:
                            began = time.monotonic()
                            with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
                                with lock:
                                    progress["connect_ms"].append(round((time.monotonic()-began)*1000, 2))
                                with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as sock:
                                    need(hmac.compare_digest(sha(sock.getpeercert(binary_form=True)), server_pin),
                                         "wrong server certificate pin")
                                    sock.setblocking(False)
                                    write_exact(sock, MAGIC+grant+pin, min(deadline, time.monotonic()+10), stop)
                                    while index < COUNT and time.monotonic() < deadline and not stop.is_set():
                                        offset = len(body)
                                        need(offset < PIECE and offset % CHUNK == 0, "invalid retained prefix")
                                        if offset:
                                            need(resume, "restart retained prefix")
                                            with lock:
                                                progress["resume_requests"] += 1
                                        end = min(deadline, time.monotonic()+180)
                                        write_exact(sock, struct.pack(">II", index, offset), end, stop)
                                        length = struct.unpack(">I", exact(sock, 4, end))[0]
                                        need(length == PIECE-offset, "wrong suffix length")
                                        while len(body) < PIECE:
                                            data = exact(sock, min(CHUNK, PIECE-len(body)), end)
                                            body.extend(data)
                                            with lock:
                                                progress["raw_body_bytes"] += len(data)
                                                raw_total = progress["raw_body_bytes"]
                                            wait = start + raw_total/rate - time.monotonic()
                                            if wait > 0:
                                                stop.wait(wait)
                                            if stop.is_set() or time.monotonic() >= deadline:
                                                raise TimeoutError("fixture budget")
                                        verify_complete(body, hashes[index])
                                        f.write(body)
                                        f.flush()
                                        import os
                                        os.fsync(f.fileno())
                                        with lock:
                                            progress["peer_bytes"] += len(body)
                                            progress["verified_pieces"] += 1
                                            if progress["first_verified_ms"] is None:
                                                progress["first_verified_ms"] = int((time.monotonic()-start)*1000)
                                        index += 1
                                        body.clear()
                        except ValueError as e:
                            errors.append(type(e).__name__)
                            return
                        except (OSError, EOFError, TimeoutError, ssl.SSLError):
                            if time.monotonic() >= deadline or stop.is_set():
                                break
                            with lock:
                                progress["retries"] += 1
                                if not resume:
                                    progress["discarded_prefix_bytes"] += len(body)
                            if not resume:
                                body.clear()
                            # If all bytes were read but the commit deadline
                            # elapsed, leave the full piece unverified in RAM.
                            if len(body) == PIECE:
                                break
                            stop.wait(1)
            finally:
                with lock:
                    progress["unverified_tail_bytes"] = len(body)

        worker = threading.Thread(target=receive, daemon=True)
        worker.start()
        samples = []
        while time.monotonic() < deadline:
            with lock:
                samples.append({"elapsed_ms": int((time.monotonic()-start)*1000),
                                "peer_bytes": progress["peer_bytes"], "origin_bytes": 0})
            time.sleep(min(1, max(0, deadline-time.monotonic())))
        elapsed = int((time.monotonic()-start)*1000)
        with lock:
            peer = progress["peer_bytes"]
            first = progress["first_verified_ms"]
        stop.set()
        revoked.set()
        worker.join(6)
        thread.join(6)
        listener.close()
        need(not worker.is_alive() and not thread.is_alive(), "fixture did not stop")
        samples.append({"elapsed_ms": elapsed, "peer_bytes": peer, "origin_bytes": 0})
        disk = 0
        with dst.open("rb") as f:
            for idx in range(dst.stat().st_size // PIECE):
                data = f.read(PIECE)
                verify_complete(data, hashes[idx])
                disk += len(data)
            need(f.read(1) == b"", "unverified tail persisted")
        full = disk == COUNT * PIECE
        if full:
            need(sha(dst.read_bytes()) == pin, "full fixture hash mismatch")
        need(progress["raw_body_bytes"] == progress["peer_bytes"] + progress["discarded_prefix_bytes"]
             + progress["unverified_tail_bytes"], "application accounting mismatch")
        evidence = sender["authenticated_connections"] > 0 and sender["forced_interruptions"] > 0 and not errors and disk == progress["peer_bytes"] and disk >= peer and peer > 0
        result = {"scope": "standalone synthetic TLS 4MiB suffix continuation, not Node or WAN",
                  "mode": mode, "elapsed_ms": elapsed, "piece_bytes": PIECE, "cut_prefix_bytes": CUT,
                  "fixture_sha256": pin.hex(), "aggregate_receive_cap_bps": rate,
                  "peer_bytes": peer, "origin_bytes": 0, "disk_verified_bytes": disk,
                  "first_verified_ms": first, "full_hash_verified": full,
                  "no_partial_persisted": True, "grant_revoked": True, "evidence": evidence,
                  "post_cutoff_verified_bytes": disk-peer,
                  "gate": gate(samples,peer,elapsed,first,0,disk,evidence,full),
                  "sender": sender, "receiver": progress, "errors": errors,"samples": samples}
        with report.open("x") as f:
            json.dump(result,f,indent=2)
        print(json.dumps({k:v for k,v in result.items() if k != "samples"}),flush=True)
        need(evidence, "invalid comparator evidence")


def self_test():
    need(decode(struct.pack(">II",0,0),False)==(0,0),"restart request")
    need(decode(struct.pack(">II",COUNT-1,CUT),True)==(COUNT-1,CUT),"resume request")
    for index,offset,resume in ((COUNT,0,True),(1,PIECE,True),(0,1,True),(1,CUT,False)):
        try:
            decode(struct.pack(">II",index,offset),resume)
        except ValueError:
            pass
        else:
            raise ValueError("unsafe request accepted")
    data = body_for(0)
    pin = sha(data)
    verify_complete(data[:CUT]+data[CUT:],pin)
    for wrong in (data[:CUT],data[:CUT]+body_for(1)[CUT:]):
        try:
            verify_complete(wrong,pin)
        except ValueError:
            pass
        else:
            raise ValueError("incomplete or mixed piece accepted")
    print("9 suffix request and whole-piece integrity controls passed")


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--mode",choices=("restart","resume"))
    p.add_argument("--rate",type=int,choices=(SLOW_CAP,AGGREGATE_CAP))
    p.add_argument("--port",type=int,default=PORT)
    p.add_argument("--report",type=Path)
    a=p.parse_args()
    try:
        if a.self_test:
            self_test()
        else:
            need(a.report is not None and a.mode and a.rate and 1024<=a.port<=65535,"invalid fixture options")
            run(a.report,a.mode,a.rate,a.port)
    except Exception as e:
        raise SystemExit("suffix comparator failed: "+type(e).__name__) from None
