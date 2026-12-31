#!/usr/bin/env python3
"""Actual resident official CUDA pair over isolated native Linux loopback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time

PINS = {
    "llama-b13799-bin-win-cuda-13.5-x64.zip": (
        230873930, "571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08"
    ),
    "cudart-llama-bin-win-cuda-13.5-x64.zip": (
        426314199, "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba"
    ),
}


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--archive-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    archive_dir = args.archive_dir.resolve(strict=True)
    manifest = json.loads(args.manifest.read_text())
    assert manifest["binary_sha256"] == sha(binary)
    assert not args.report.exists() and os.getuid() != 0
    for name, (size, pin) in PINS.items():
        assert (archive_dir / name).stat().st_size == size and sha(archive_dir / name) == pin
    with tempfile.TemporaryDirectory(prefix="resident-cuda-pair-") as tmp:
        root = Path(tmp)
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": tmp,
               "TOKIO_WORKER_THREADS": "2", "BURNCLOUD_P2P_SENDER_CC": "cubic"}
        state = root / "source"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        args0 = [str(binary), "engine", "seed-resident", "--backend", "cuda13",
                 "--target-os", "windows", "--archive-dir", str(archive_dir),
                 "--root", str(state), "--bind-ip", "127.0.0.1", "--port", str(port),
                 "--upload-bps", str(64 * 1024 * 1024)]
        procs = []
        logs = []
        secrets = []

        def check_output(result):
            assert all(secret not in result.stdout + result.stderr for secret in secrets)

        def control(*cmd, expected=True):
            result = subprocess.run([str(binary), "seed-control", "--root", str(state), *cmd],
                                    env=env, capture_output=True, text=True, timeout=12)
            check_output(result)
            if expected:
                assert result.returncode == 0
                reply = json.loads(result.stdout)
                assert reply["result"] == "ok" and "ticket" not in reply
                return reply
            assert result.returncode != 0
            return result

        def observe(pid, expected, expect_empty=True):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                reply = control("observe")
                assert reply["schema"] == 1 and reply["source_pid"] == pid
                assert reply["source_uptime_ms"] >= 0 and reply["snapshot_utc_unix_ms"] > 0
                assert reply["sender_congestion_control"] == "cubic"
                assert reply["upload_limit_bps"] == 64 * 1024 * 1024
                assert reply["active_omitted"] == reply["recent_closed_omitted"] == 0
                assert "grants" not in reply and "node_id" not in reply and "ticket" not in reply
                rows = reply["active"] + reply["recent_closed"]
                assert all(row["state"] in ("active", "closed") for row in rows)
                acknowledged = sum(row["transport_acked_body_bytes"] for row in rows)
                submitted = sum(row["quic_submitted_body_bytes"] for row in rows)
                prepared = sum(row["prepared_bytes"] for row in rows)
                if acknowledged == expected:
                    assert submitted == prepared == reply["prepared_lifetime_bytes"] == expected
                    assert all("transport" in row for row in rows)
                    if expected:
                        assert any(row["authorized_tables"] > 0 for row in rows)
                    elif expect_empty:
                        assert not rows
                    return {"transport_acked_body_bytes":acknowledged,
                            "prepared_body_bytes":prepared,"quic_submitted_body_bytes":submitted,
                            "sender_congestion_control":reply["sender_congestion_control"],
                            "source_uptime_ms":reply["source_uptime_ms"]}
                time.sleep(0.1)
            raise AssertionError("resident sender ACK did not match independently verified receiver")

        def start(name):
            log = root / (name + ".log")
            logs.append(log)
            with log.open("wb") as out:
                proc = subprocess.Popen(args0, env=env, stdout=out, stderr=out, stdin=subprocess.DEVNULL)
            procs.append(proc)
            end = time.monotonic() + 60
            while time.monotonic() < end:
                assert proc.poll() is None, "archive resident source exited before readiness"
                result = subprocess.run([str(binary), "seed-control", "--root", str(state), "status"],
                                        env=env, capture_output=True, text=True, timeout=12)
                check_output(result)
                if result.returncode == 0:
                    status = json.loads(result.stdout)
                    assert status["grants"] == []
                    assert {a["name"]: (a["bytes"], a["digest"]) for a in status["archives"]} == {
                        name: (size, "sha256:" + pin) for name, (size, pin) in PINS.items()}
                    return proc, status
                time.sleep(0.2)
            raise AssertionError("archive resident readiness timeout")

        def issue(name):
            path = root / (name + ".ticket")
            reply = control("issue", "--seconds", "300", "--ticket-file", str(path))
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            ids = reply["grant_ids"]
            tickets = path.read_text().splitlines()
            assert len(ids) == len(set(ids)) == len(tickets) == len(set(tickets)) == 2
            assert all(t.startswith("burncloud1_") and t not in secrets for t in tickets)
            secrets.extend(tickets)
            return path, ids

        def make_recipient(name, ec=False):
            cert, key = root / (name + ".pem"), root / (name + ".key")
            command = ["openssl","req","-x509","-nodes","-days","1",
                       "-subj","/CN=BurnCloud synthetic archive test"]
            command += (["-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256"] if ec else
                        ["-newkey","rsa:2048"])
            subprocess.run(command + ["-keyout",str(key),"-out",str(cert)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            return cert, key

        def cms_issue(name, cert, success=True, pins=None):
            path = root / (name + ".cms")
            words = ["issue-cms","--seconds","300","--recipient-public",str(cert),
                     "--recipient-sha256",sha(cert),"--cms-file",str(path)]
            for digest in pins or [pin for _,pin in PINS.values()]:
                words += ["--expected-digest",digest]
            result = control(*words,expected=success)
            if success:
                assert stat.S_IMODE(path.stat().st_mode) == 0o600
                assert result["cipher_bytes"] == path.stat().st_size and result["cipher_sha256"] == sha(path)
                assert result["recipient_sha256"] == sha(cert)
                assert set(result["resource_digests"]) == {"sha256:"+pin for _,pin in PINS.values()}
                assert len(result["grant_ids"]) == len(set(result["grant_ids"])) == 2
            return path,result

        def decrypt_synthetic(cipher, cert, key):
            destination = root / "synthetic-decrypted-a.ticket"
            result = subprocess.run(["openssl","cms","-decrypt","-inform","DER","-in",str(cipher),
                                     "-recip",str(cert),"-inkey",str(key)], check=True, capture_output=True, timeout=20)
            values = result.stdout.decode().splitlines()
            assert len(values) == len(set(values)) == 2
            assert all(v.startswith("burncloud1_") and v not in secrets and
                       v.encode() not in cipher.read_bytes() for v in values)
            secrets.extend(values)
            with destination.open("xb") as out:
                destination.chmod(0o600)
                out.write(result.stdout)
            return destination

        def fetch(label, ticket, cache, expected=True, reused=False):
            result = subprocess.run(
                [str(binary), "engine", "peer-fetch", "--target-os", "windows", "--backend", "cuda13",
                 "--ticket-file", str(ticket), "--cache-dir", str(cache)],
                env=env, capture_output=True, text=True, timeout=120 if expected else 40,
            )
            check_output(result)
            if not expected:
                assert result.returncode != 0, "cold fetch succeeded with revoked or stale grant"
                return
            assert result.returncode == 0, label + " fetch failed"
            reply = json.loads(result.stdout)
            assert reply["verified"] is True and reply["source"] == "p2p"
            rows = {row["digest"]: row for row in reply["transfers"]}
            assert set(rows) == {"sha256:" + pin for _, pin in PINS.values()}
            for name, (size, pin) in PINS.items():
                row = rows["sha256:" + pin]
                assert row["status"] == "success" and row["completed"] == row["total"] == size
                assert row["origin_bytes"] == 0
                assert row["peer_bytes"] == (0 if reused else size)
                assert row["reused_bytes"] == (size if reused else 0)
                target = Path(reply["archive_dir"]) / name
                assert target.stat().st_size == size and sha(target) == pin

        try:
            bad = root / "bad-originals"
            bad.mkdir(mode=0o700)
            first_name = next(iter(PINS))
            with (bad / first_name).open("wb") as f:
                f.truncate(PINS[first_name][0])  # correct length, wrong hash; sparse
            wrong = args0.copy()
            wrong[wrong.index("--archive-dir") + 1] = str(bad)
            fail = subprocess.run(wrong, env=env, capture_output=True, text=True, timeout=30)
            assert fail.returncode != 0 and not state.exists()
            proc, first = start("first")
            observe(proc.pid, 0)
            cert, key = make_recipient("rsa")
            ec, _ = make_recipient("ec", ec=True)
            cipher, cms = cms_issue("a", cert)
            ids_a = cms["grant_ids"]
            ticket_a = decrypt_synthetic(cipher, cert, key)
            assert not (root / "a.ticket").exists()
            assert {g["grant_id"] for g in control("status")["grants"]} == set(ids_a)
            missing, _ = cms_issue("partial-catalog", cert, False, pins=[next(iter(PINS.values()))[1]])
            assert not missing.exists()
            failed_path, failed = cms_issue("failed-encryption", ec, False)
            assert not failed_path.exists() and "newly issued grants revoked" in failed.stderr
            assert {g["grant_id"] for g in control("status")["grants"]} == set(ids_a)
            cache = root / "cache"
            fetch("whole-pair", ticket_a, cache)
            first_observation = observe(proc.pid, sum(s for s, _ in PINS.values()))
            assert control("revoke", ids_a[0])["revoked"] is True
            assert {g["grant_id"] for g in control("status")["grants"]} == {ids_a[1]}
            fetch("revoked-pair", ticket_a, root / "revoked", expected=False)
            ticket_b, ids_b = issue("b")
            assert not set(ids_a).intersection(ids_b)
            proc.kill()
            assert proc.wait(timeout=10) != 0
            restarted, second = start("restart")
            observe(restarted.pid, 0)
            assert first["node_id"] == second["node_id"]
            fetch("old-after-restart", ticket_b, root / "stale", expected=False)
            ticket_c, _ = issue("c")
            fetch("verified-offline-reuse", ticket_c, cache, reused=True)
            observe(restarted.pid, 0, expect_empty=False)
            restarted.terminate()
            assert restarted.wait(timeout=15) == 0
            assert not (state / "control.sock").exists()
            assert not (state / "p2p" / "state.json").exists()
            assert all(not (state / "blobs" / ("sha256-" + pin)).exists() for _, pin in PINS.values())
            for name, (size, pin) in PINS.items():
                assert (archive_dir / name).stat().st_size == size and sha(archive_dir / name) == pin
            for log in logs:
                content = log.read_text()
                assert all(secret not in content for secret in secrets)
            proof = {
                "result": "pass", "scope": "actual owner resident native Linux direct loopback; official Windows CUDA archive identity only, no install or GPU",
                "source_sha": manifest["source_sha"], "binary_sha256": manifest["binary_sha256"],
                "archives": [{"name": n, "bytes": s, "sha256": h} for n, (s, h) in PINS.items()],
                "peer_bytes": sum(s for s, _ in PINS.values()), "origin_bytes": 0,
                "whole_pair_sha": True, "two_independent_grants": True, "wrong_hash_refused": True,
                "revoked_pair_refused": True, "old_grants_refused_after_restart": True,
                "stable_identity": True, "verified_cache_reuse": True, "no_extra_source_copy": True,
                "explicit_stop": True, "private_outputs_and_redacted_logs": True, "no_persisted_grants": True,
                "sender_observe_matches_receiver": True, "observe_reset_and_offline_reuse_zero": True,
                "cms_sealed_pair_full_sha": True, "cms_no_plaintext_file": True,
                "cms_partial_catalog_refused": True, "cms_failed_bundle_revoked_only_new_grants": True,
                "first_observation": first_observation,
            }
            with args.report.open("x") as out:
                json.dump(proof, out, sort_keys=True)
                out.write("\n")
            print("Official CUDA pair resident download full SHA, independent grants, restart and reuse PASS")
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)


if __name__ == "__main__":
    main()
