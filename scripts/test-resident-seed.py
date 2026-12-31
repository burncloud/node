#!/usr/bin/env python3
"""Exercise the actual Linux resident CLI in an isolated loopback namespace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    manifest = json.loads(args.manifest.read_text())
    assert manifest["binary_sha256"] == sha(binary)
    assert sha(fixture) == args.sha256
    size = fixture.stat().st_size
    assert os.getuid() != 0
    assert not args.report.exists()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BURNCLOUD_", "OLAMA_"))}
    env["BURNCLOUD_P2P_SENDER_CC"] = "cubic"
    receiver = Path(__file__).resolve().with_name("benchmark-peer-receiver.py")
    handoff = receiver.with_name("resident-cms-handoff.py")
    subprocess.run([sys.executable, str(receiver.with_name("test-resident-cms-handoff.py"))],
                   check=True, timeout=20)

    with tempfile.TemporaryDirectory(prefix="resident-seed-loopback-") as temporary:
        parent = Path(temporary)
        root = parent / "state"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = [
            str(binary), "seed-resident", "--root", str(root), "--file", str(fixture),
            "--sha256", args.sha256, "--bytes", str(size), "--bind-ip", "127.0.0.1",
            "--port", str(port), "--upload-bps", str(10 * 1024 * 1024),
        ]
        secrets = []
        logs = []
        processes = []

        def clean_output(result):
            combined = result.stdout + result.stderr
            assert all(ticket not in combined for ticket in secrets)
            return combined

        def control(*words, success=True):
            result = subprocess.run(
                [str(binary), "seed-control", "--root", str(root), *words],
                env=env, capture_output=True, text=True, timeout=12,
            )
            clean_output(result)
            if success:
                assert result.returncode == 0
                reply = json.loads(result.stdout)
                assert reply["result"] == "ok" and "ticket" not in reply
                return reply
            assert result.returncode != 0
            return result

        def observe(pid, expected):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                reply = control("observe")
                assert reply["schema"] == 1 and reply["source_pid"] == pid
                assert reply["source_uptime_ms"] >= 0 and reply["snapshot_utc_unix_ms"] > 0
                assert reply["sender_congestion_control"] == "cubic"
                assert reply["upload_limit_bps"] == 10 * 1024 * 1024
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
                    else:
                        assert not rows
                    return {"transport_acked_body_bytes":acknowledged,
                            "prepared_body_bytes":prepared,"quic_submitted_body_bytes":submitted,
                            "sender_congestion_control":reply["sender_congestion_control"],
                            "source_uptime_ms":reply["source_uptime_ms"]}
                time.sleep(0.1)
            raise AssertionError("resident sender ACK did not match independently verified receiver")

        def start(name):
            log = parent / (name + ".log")
            logs.append(log)
            with log.open("wb") as out:
                proc = subprocess.Popen(
                    command, env=env, stdout=out, stderr=out, stdin=subprocess.DEVNULL,
                )
            processes.append(proc)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert proc.poll() is None, "resident source exited while starting"
                result = subprocess.run(
                    [str(binary), "seed-control", "--root", str(root), "status"],
                    env=env, capture_output=True, text=True, timeout=12,
                )
                clean_output(result)
                if result.returncode == 0:
                    state = json.loads(result.stdout)
                    assert state["result"] == "ok" and state["grants"] == []
                    assert state["digest"] == "sha256:" + args.sha256
                    assert state["bytes"] == size
                    return proc, state
                time.sleep(0.1)
            raise AssertionError("resident source readiness timed out")

        def issue(name, seconds):
            destination = parent / (name + ".ticket")
            state = control("issue", "--seconds", str(seconds), "--ticket-file", str(destination))
            assert stat.S_IMODE(destination.stat().st_mode) == 0o600
            ticket = destination.read_text().strip()
            assert ticket.startswith("burncloud1_") and ticket not in secrets
            secrets.append(ticket)
            return state["grant_id"], ticket

        def make_recipient(name, ec=False):
            # Synthetic fixture keys only; never use an operator private key.
            cert, key = parent / (name + ".pem"), parent / (name + ".key")
            args = ["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-subj", "/CN=BurnCloud synthetic resident test"]
            args += (["-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256"] if ec else
                     ["-newkey","rsa:2048"])
            subprocess.run(args + ["-keyout",str(key),"-out",str(cert)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            return cert, key

        def cms_issue(name, cert, seconds, success=True, pin=None, digest=None):
            dest = parent / (name + ".cms")
            reply = control("issue-cms", "--seconds", str(seconds), "--recipient-public", str(cert),
                            "--recipient-sha256", pin or sha(cert),
                            "--expected-digest", digest or args.sha256,
                            "--cms-file", str(dest), success=success)
            if not success:
                return dest, reply
            assert stat.S_IMODE(dest.stat().st_mode) == 0o600
            assert reply["cipher_sha256"] == sha(dest) and reply["cipher_bytes"] == dest.stat().st_size
            assert reply["recipient_sha256"] == sha(cert)
            assert reply["resource_digests"] == ["sha256:" + args.sha256]
            assert len(reply["grant_ids"]) == 1
            return dest, reply

        def decrypt_synthetic(cipher, cert, key):
            # Test-generated CMS only, no live or user-owned ticket contents.
            result = subprocess.run(["openssl","cms","-decrypt","-inform","DER","-in",str(cipher),
                                     "-recip",str(cert),"-inkey",str(key)], capture_output=True, check=True, timeout=20)
            value = result.stdout.decode().strip()
            assert value.startswith("burncloud1_") and value not in secrets
            assert value.encode() not in cipher.read_bytes()
            secrets.append(value)
            return value

        def fetch(name, ticket, success):
            report = parent / (name + ".json")
            result = subprocess.run(
                [sys.executable, str(receiver), "--binary", str(binary),
                 "--binary-sha256", sha(binary), "--sha256", args.sha256,
                 "--size", str(size), "--mode", "direct", "--min-sources", "1",
                 "--deadline", "30" if success else "8", "--report", str(report)],
                input=ticket + "\n", text=True, capture_output=True, env=env, timeout=45,
            )
            clean_output(result)
            if success:
                assert result.returncode == 0 and report.is_file()
                data = json.loads(report.read_text())
                assert all(secret not in report.read_text() for secret in secrets)
                assert data["verified"] and data["binary_pin_verified"]
                assert data["peer_bytes"] == size and data["reused_bytes"] == data["origin_bytes"] == 0
                assert len(data["sources"]) == 1
                source = data["sources"][0]
                assert source["sampled_route_bytes"]["direct"] == size
                assert source["sampled_route_bytes"]["relay"] == 0
            else:
                assert result.returncode != 0 and not report.exists()

        try:
            wrong = command.copy()
            wrong[wrong.index("--sha256") + 1] = "0" * 64
            bad = subprocess.run(wrong, env=env, capture_output=True, text=True, timeout=20)
            assert bad.returncode != 0 and not root.exists()
            proc, first = start("first")
            observe(proc.pid, 0)
            existing = parent / "existing.ticket"
            existing.write_text("preserve existing file")
            control("issue", "--seconds", "60", "--ticket-file", str(existing), success=False)
            assert existing.read_text() == "preserve existing file"
            a, ticket_a = issue("a", 60)
            cert, key = make_recipient("rsa")
            ec, _ = make_recipient("ec", ec=True)
            def grant_ids():
                return {g["grant_id"] for g in control("status")["grants"]}
            dest, _ = cms_issue("bad-pin", cert, 120, False, pin="0"*64)
            assert not dest.exists() and grant_ids() == {a}
            dest, _ = cms_issue("bad-resource", cert, 120, False, digest="0"*64)
            assert not dest.exists() and grant_ids() == {a}
            dest, failed = cms_issue("failed-encryption", ec, 120, False)
            assert not dest.exists() and grant_ids() == {a}
            assert "newly issued grants revoked" in failed.stderr
            cipher, cms = cms_issue("b", cert, 180)
            b = cms["grant_ids"][0]
            owner_receipt = parent / "b-owner-private.json"
            with owner_receipt.open("x") as out:
                owner_receipt.chmod(0o600)
                json.dump(cms, out)
            ready = parent / "b-ready.json"
            exported = subprocess.run([sys.executable,str(handoff),"--owner-receipt",str(owner_receipt),
                                       "--cipher",str(cipher),"--output",str(ready),
                                       "--expected-recipient-sha256",sha(cert),
                                       "--expected-digest",args.sha256,
                                       "--minimum-remaining-seconds","120"],
                                      capture_output=True,text=True,check=True,timeout=15)
            public = json.loads(ready.read_text())
            assert json.loads(exported.stdout) == public and public["result"] == "ready"
            assert public["cipher_sha256"] == sha(cipher) and public["cipher_bytes"] == cipher.stat().st_size
            assert public["recipient_public_sha256"] == sha(cert)
            assert public["resource_digests"] == ["sha256:" + args.sha256]
            assert public["expires_at_utc"] == cms["expires_at_utc"]
            assert "grant_ids" not in public and b not in exported.stdout
            assert stat.S_IMODE(ready.stat().st_mode) == 0o600
            ticket_b = decrypt_synthetic(cipher, cert, key)
            assert a != b
            original_cipher = sha(cipher)
            cms_issue("b", cert, 120, False)
            assert sha(cipher) == original_cipher and grant_ids() == {a,b}
            assert not (parent / "b.ticket").exists()
            assert {g["grant_id"] for g in control("status")["grants"]} == {a, b}
            assert control("revoke", a)["revoked"] is True
            fetch("revoked-a", ticket_a, False)
            fetch("granted-b", ticket_b, True)
            first_observation = observe(proc.pid, size)
            assert proc.poll() is None
            # Abrupt death, not a normal grant-revoke/cleanup path. Restart
            # the same dedicated root/port; old access must not resurrect.
            proc.kill()
            assert proc.wait(timeout=10) != 0
            restarted, second = start("restart")
            observe(restarted.pid, 0)
            assert first["node_id"] == second["node_id"]
            fetch("old-b-after-restart", ticket_b, False)
            c, ticket_c = issue("c", 60)
            d, ticket_d = issue("d", 120)
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline:
                active = {grant["grant_id"] for grant in control("status")["grants"]}
                assert d in active
                if c not in active:
                    break
                time.sleep(1)
            else:
                raise AssertionError("resident grant did not expire")
            fetch("expired-c", ticket_c, False)
            fetch("still-authorized-d", ticket_d, True)
            second_observation = observe(restarted.pid, size)
            restarted.terminate()
            assert restarted.wait(timeout=15) == 0
            assert not (root / "control.sock").exists()
            assert sha(fixture) == args.sha256 and not (root / "p2p" / "state.json").exists()
            for log in logs:
                content = log.read_text()
                assert all(ticket not in content for ticket in secrets)
            record = {
                "result": "pass", "scope": "isolated actual native Linux direct loopback, not WAN",
                "source_sha": manifest["source_sha"], "binary_sha256": sha(binary),
                "weight_sha256": args.sha256, "bytes": size, "two_independent_grants": True,
                "revoked_denied": True, "expired_denied": True, "other_grant_verified": True,
                "crash_restart_same_identity": True, "old_grant_denied_after_restart": True,
                "explicit_stop": True, "original_file_unchanged": True, "no_persisted_grant_state": True,
                "private_ticket_output_and_redacted_logs": True, "origin_bytes": 0,
                "cms_recipient_pin_and_resource_pin_refused": True,
                "cms_encryption_failure_revoked_only_new_grant": True,
                "cms_no_clobber": True, "cms_sealed_grant_full_sha": True,
                "cms_no_plaintext_file": True, "cms_redacted_handoff_verified": True,
                "sender_observe_matches_receiver": True, "observe_reset_after_restart": True,
                "first_observation": first_observation, "second_observation": second_observation,
            }
            with args.report.open("x") as out:
                json.dump(record, out, sort_keys=True)
                out.write("\n")
            print("Actual resident source CLI: two independent grants, complete SHA, revoke, expiry, restart and stop PASS")
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)


if __name__ == "__main__":
    main()
