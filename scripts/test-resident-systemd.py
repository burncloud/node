#!/usr/bin/env python3
"""Exercise the exact resident systemd unit on a disposable hosted Linux VM."""
import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(*args, success=True, timeout=30, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if success:
        assert result.returncode == 0, f"command failed: {args[0]} (exit {result.returncode})"
    return result



def cutover_fixture(template, binary, model, digest, size, manifest, receiver, tmp, unique):
    """One approved bind, two roots, actual stop/switch/rollback; hosted CI only."""
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.environ.get("RUNNER_OS") == "Linux"
    assert os.getuid() != 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
    owner = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    rate = 10 * 1024 * 1024
    port = 45831
    anchor = unique + "-cutover-net.service"
    records = []
    installed = []
    created = []
    tickets = []

    def sudo(*words, **kw):
        return run("sudo", "-n", *(str(w) for w in words), **kw)

    def ctl(*words, **kw):
        return sudo("systemctl", *words, **kw)

    def show(unit, name):
        return ctl("show", unit, "--property=" + name, "--value").stdout.strip()

    def absent(path):
        assert sudo("test", "!", "-e", path, success=False).returncode == 0
        assert sudo("test", "!", "-L", path, success=False).returncode == 0

    def put_unit(unit, content):
        path = Path("/run/systemd/system") / unit
        absent(path)
        assert ctl("show", unit, "--property=LoadState", "--value", success=False).stdout.strip() in ("not-found", "")
        local = tmp / unit
        local.write_text(content)
        sudo("install", "-m", "0644", local, path)
        installed.append(unit)
        created.append(path)

    def control(record, *words, success=True):
        result = run(str(binary), "seed-control", "--root", str(record["root"]), *words,
                     success=success, timeout=12)
        assert all(t not in result.stdout + result.stderr for t in tickets)
        if not success:
            return result
        data = json.loads(result.stdout)
        assert data["result"] == "ok" and "ticket" not in data
        return data

    def stop(record):
        ctl("stop", record["unit"])
        assert show(record["unit"], "MainPID") == "0"
        assert show(record["unit"], "ActiveState") == "inactive"
        assert not (record["root"] / "control.sock").exists()

    def start(record, other, namespace):
        assert show(other["unit"], "MainPID") == "0"
        anchor_pid = int(show(anchor, "MainPID"))
        assert anchor_pid > 0 and sudo("readlink", f"/proc/{anchor_pid}/ns/net").stdout.strip() == namespace
        before = sudo("nsenter", "--target", str(anchor_pid), "--net", "ss", "-H", "-u", "-l", "-n").stdout
        assert not any(field.endswith(f":{port}") for field in before.split())
        ctl("start", record["unit"])
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            pid = int(show(record["unit"], "MainPID"))
            if pid and control(record, "status", success=False).returncode == 0:
                state = control(record, "status")
                assert state["digest"] == "sha256:" + digest and state["bytes"] == size
                assert state["grants"] == []
                assert sudo("readlink", f"/proc/{pid}/ns/net").stdout.strip() == namespace
                assert sudo("sha256sum", f"/proc/{pid}/exe").stdout.split()[0] == manifest["binary_sha256"]
                assert show(record["unit"], "User") == owner
                observe = control(record, "observe")
                assert observe["source_pid"] == pid
                assert observe["sender_congestion_control"] == record["cc"]
                assert observe["upload_limit_bps"] == rate
                assert observe["prepared_lifetime_bytes"] == 0
                sockets = sudo("nsenter", "--target", str(pid), "--net", "ss", "-H", "-u", "-l", "-n").stdout
                assert sum(field.endswith(f":{port}") for field in sockets.split()) == 1
                return pid, state["node_id"]
            time.sleep(0.15)
        raise AssertionError("cutover resident startup timed out")

    def issue(record, label):
        path = tmp / (unique + "-" + label + ".ticket")
        control(record, "issue", "--seconds", "120", "--ticket-file", str(path))
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        value = path.read_text().strip()
        assert value.startswith("burncloud1_") and value not in tickets
        tickets.append(value)
        return value

    def fetch(pid, label, value, success):
        report = tmp / (unique + "-" + label + ".json")
        result = sudo(
            "nsenter", "--target", str(pid), "--net", "runuser", "-u", owner, "--",
            sys.executable, receiver, "--binary", binary, "--binary-sha256",
            manifest["binary_sha256"], "--sha256", digest, "--size", str(size),
            "--mode", "direct", "--parallelism", "1", "--min-sources", "1",
            "--deadline", "35" if success else "8", "--report", report,
            input=value + "\n", success=False, timeout=50,
        )
        assert all(t not in result.stdout + result.stderr for t in tickets)
        if success:
            assert result.returncode == 0 and report.is_file()
            data = json.loads(report.read_text())
            assert data["verified"] and data["binary_pin_verified"]
            assert data["weight_sha256"] == digest and data["size"] == size
            assert data["peer_bytes"] == size and data["origin_bytes"] == data["reused_bytes"] == 0
            assert len(data["sources"]) == 1
            assert data["sources"][0]["sampled_route_bytes"]["direct"] == size
            assert all(t not in report.read_text() for t in tickets)
        else:
            assert result.returncode != 0 and not report.exists()

    def observe_full(record, pid):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            row = control(record, "observe")
            assert row["source_pid"] == pid and row["sender_congestion_control"] == record["cc"]
            assert row["active_omitted"] == row["recent_closed_omitted"] == 0
            rows = row["active"] + row["recent_closed"]
            ack = sum(r["transport_acked_body_bytes"] for r in rows)
            prepared = sum(r["prepared_bytes"] for r in rows)
            submitted = sum(r["quic_submitted_body_bytes"] for r in rows)
            if ack == size:
                assert prepared == submitted == row["prepared_lifetime_bytes"] == size
                return {"sender_cc":record["cc"], "acked":ack, "prepared":prepared,
                        "submitted":submitted, "uptime_ms":row["source_uptime_ms"]}
            time.sleep(0.1)
        raise AssertionError("cutover sender ACK did not match full receiver SHA")

    original_stat = model.stat()
    assert sha(model) == digest and original_stat.st_size == size
    try:
        # Anchor keeps the same isolated network namespace alive across all
        # three source processes. No host listener or production port changes.
        put_unit(anchor, f"[Unit]\nDescription=Disposable private cutover namespace\n"
                 f"[Service]\nType=exec\nUser={owner}\nGroup={group}\n"
                 "PrivateNetwork=true\nNoNewPrivileges=true\n"
                 "ExecStart=/usr/bin/sleep infinity\n")
        for cc in ("cubic", "bbr3"):
            name = unique + "-cutover-" + cc
            unit = name + ".service"
            base = Path("/var/lib") / name
            state = base / "state"
            env_file = Path("/run") / (name + ".env")
            for path in (base, env_file):
                absent(path)
            # Both units deliberately read one immutable model and exact ELF.
            # Only their isolated state roots and selected policy differ.
            text = template.read_text()
            replacements = {
                "User=burncloud-resident": "User=" + owner,
                "Group=burncloud-resident": "Group=" + group,
                "StateDirectory=burncloud-resident-seed": "StateDirectory=" + name,
                "/etc/burncloud-resident-seed.env": str(env_file),
                "/opt/burncloud-resident/burncloud": str(binary),
                "/var/lib/burncloud-resident-seed/state": str(state),
                "PrivateDevices=true": "PrivateDevices=true\nPrivateNetwork=true",
                "[Unit]\n": "[Unit]\nJoinsNamespaceOf=" + anchor + "\n",
            }
            for old, new in replacements.items():
                assert text.count(old) == 1
                text = text.replace(old, new)
            local = tmp / (name + ".env")
            local.write_text(
                f"BURNCLOUD_RESIDENT_FILE={model}\n"
                f"BURNCLOUD_RESIDENT_SHA256={digest}\n"
                f"BURNCLOUD_RESIDENT_BYTES={size}\n"
                "BURNCLOUD_RESIDENT_IPV4=127.0.0.1\n"
                f"BURNCLOUD_RESIDENT_PORT={port}\n"
                f"BURNCLOUD_RESIDENT_UPLOAD_BPS={rate}\n"
                f"BURNCLOUD_P2P_SENDER_CC={cc}\n"
            )
            sudo("install", "-m", "0600", local, env_file)
            created.append(env_file)
            put_unit(unit, text)
            created.append(base)
            records.append({"unit":unit, "root":state, "cc":cc})
        ctl("daemon-reload")
        for unit in installed:
            sudo("systemd-analyze", "verify", Path("/run/systemd/system") / unit)
        ctl("start", anchor)
        anchor_pid = int(show(anchor, "MainPID"))
        assert anchor_pid > 0
        namespace = sudo("readlink", f"/proc/{anchor_pid}/ns/net").stdout.strip()
        assert namespace != os.readlink("/proc/self/ns/net")
        assert len(sudo("nsenter", "--target", str(anchor_pid), "--net", "ip", "-o", "link", "show").stdout.splitlines()) == 1
        cubic, bbr = records
        first_pid, first_id = start(cubic, bbr, namespace)
        old = issue(cubic, "original-cubic")
        fetch(first_pid, "original-cubic", old, True)
        first = observe_full(cubic, first_pid)
        stop(cubic)
        bbr_pid, bbr_id = start(bbr, cubic, namespace)
        assert bbr_id != first_id and bbr_pid != first_pid
        fetch(bbr_pid, "old-cubic-on-bbr", old, False)
        fresh_bbr = issue(bbr, "fresh-bbr")
        fetch(bbr_pid, "fresh-bbr", fresh_bbr, True)
        middle = observe_full(bbr, bbr_pid)
        stop(bbr)
        restored_pid, restored_id = start(cubic, bbr, namespace)
        assert restored_id == first_id and restored_pid != first_pid
        fetch(restored_pid, "stale-cubic-on-restore", old, False)
        fetch(restored_pid, "stale-bbr-on-restore", fresh_bbr, False)
        restored = issue(cubic, "new-cubic")
        fetch(restored_pid, "restored-cubic", restored, True)
        final = observe_full(cubic, restored_pid)
        stop(cubic)
        assert show(bbr["unit"], "MainPID") == "0"
        after = sudo("nsenter", "--target", str(anchor_pid), "--net", "ss", "-H", "-u", "-l", "-n").stdout
        assert not any(field.endswith(f":{port}") for field in after.split())
        assert sha(model) == digest and model.stat().st_ino == original_stat.st_ino
        assert model.stat().st_size == size and model.stat().st_mode == original_stat.st_mode
        assert all(not (r["root"] / "p2p" / "state.json").exists() for r in records)
        for record in records:
            journal = sudo("journalctl", "-u", record["unit"], "--no-pager", "-o", "cat").stdout
            assert all(t not in journal for t in tickets)
        return {"result":"pass", "scope":"hosted private loopback only", "same_bind":True,
                "distinct_roots":True, "sequential_stops":True, "new_bbr_identity":True,
                "restored_cubic_identity":True, "stale_grants_denied":True,
                "same_immutable_model":True, "model_sha256":digest, "bytes":size,
                "full_sha_each_phase":True, "origin_bytes":0, "boot_enable_performed":False,
                "cubic_before":first, "bbr3":middle, "cubic_after":final}
    finally:
        # Stop exact unique source units first, then the private anchor. Do not
        # delete any source state if a stop is uncertain.
        stopped = True
        for unit in reversed(installed):
            result = ctl("stop", unit, success=False)
            stopped = stopped and result.returncode == 0 and show(unit, "MainPID") == "0"
        if stopped:
            for path in reversed(created):
                assert unique in path.name
                sudo("rm", "-rf", "--", path)
            if installed:
                ctl("daemon-reload")
        else:
            raise AssertionError("cutover owned unit not confirmed stopped; preserve files")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--unit", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.environ.get("RUNNER_OS") == "Linux"
    assert os.getuid() != 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
    binary = args.binary.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    manifest = json.loads(args.manifest.read_text())
    assert manifest["binary_sha256"] == sha(binary)
    assert sha(fixture) == args.sha256
    assert not args.report.exists()
    owner = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    unique = "burncloud-resident-ci-" + secrets.token_hex(6)
    unit = unique + ".service"
    opt_dir = Path("/opt") / unique
    model_dir = Path("/srv") / unique
    base = Path("/var/lib") / unique
    state = base / "state"
    env_file = Path("/run") / (unique + ".env")
    unit_file = Path("/run/systemd/system") / unit
    installed_binary = opt_dir / "burncloud"
    model = model_dir / "model.gguf"
    receiver = Path(__file__).resolve().with_name("benchmark-peer-receiver.py")
    created = []
    tickets = []
    installed = False
    size = fixture.stat().st_size
    port = 45831  # private per-unit network namespace, no host socket
    rate = 10 * 1024 * 1024

    def sudo(*words, **kw):
        return run("sudo", "-n", *(str(w) for w in words), **kw)

    def systemctl(*words, **kw):
        return sudo("systemctl", *words, **kw)

    def assert_redacted(result):
        assert all(ticket not in result.stdout + result.stderr for ticket in tickets)

    def show(prop):
        return systemctl("show", unit, "--property=" + prop, "--value").stdout.strip()

    def control(*words, success=True):
        result = run(str(installed_binary), "seed-control", "--root", str(state), *words,
                     success=success, timeout=12)
        assert_redacted(result)
        if not success:
            return result
        data = json.loads(result.stdout)
        assert data["result"] == "ok" and "ticket" not in data
        return data

    def ready(previous=None):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            main_pid = int(show("MainPID"))
            if main_pid > 0 and main_pid != previous:
                probe = control("status", success=False)
                if probe.returncode == 0:
                    status = json.loads(probe.stdout)
                    assert status["result"] == "ok"
                    assert status["digest"] == "sha256:" + args.sha256
                    assert status["bytes"] == size
                    assert status["grants"] == []
                    assert control("observe")["sender_congestion_control"] == "bbr3"
                    exe_hash = sudo("sha256sum", f"/proc/{main_pid}/exe").stdout.split()[0]
                    assert exe_hash == manifest["binary_sha256"]
                    assert show("User") == owner
                    assert show("Restart") == "on-failure"
                    assert show("PrivateNetwork") == "yes"
                    assert show("ProtectSystem") == "strict"
                    assert show("NoNewPrivileges") == "yes"
                    assert stat.S_IMODE(state.stat().st_mode) == 0o700
                    return main_pid, status
            time.sleep(0.1)
        raise AssertionError("resident unit failed readiness")

    with tempfile.TemporaryDirectory(prefix="resident-systemd-proof-") as work:
        tmp = Path(work)
        try:
            # Never overwrite any existing service, state, or model path.
            for path in (opt_dir, model_dir, base, env_file, unit_file):
                assert sudo("test", "!", "-e", path, success=False).returncode == 0
                assert sudo("test", "!", "-L", path, success=False).returncode == 0
            absent = systemctl("show", unit, "--property=LoadState", "--value", success=False)
            assert absent.stdout.strip() in ("not-found", "")
            for path in (opt_dir, model_dir):
                sudo("mkdir", "-m", "0755", path)
                created.append(path)
            sudo("install", "-m", "0755", binary, installed_binary)
            sudo("install", "-m", "0444", fixture, model)
            assert sha(installed_binary) == manifest["binary_sha256"] and sha(model) == args.sha256

            # Render only documented instance-specific paths and owner names.
            # No change to supervision/hardening except test-only loopback namespace.
            text = args.unit.read_text()
            replacements = {
                "User=burncloud-resident": "User=" + owner,
                "Group=burncloud-resident": "Group=" + group,
                "StateDirectory=burncloud-resident-seed": "StateDirectory=" + unique,
                "/etc/burncloud-resident-seed.env": str(env_file),
                "/opt/burncloud-resident/burncloud": str(installed_binary),
                "/var/lib/burncloud-resident-seed/state": str(state),
                "PrivateDevices=true": "PrivateDevices=true\nPrivateNetwork=true",
            }
            for old, new in replacements.items():
                assert text.count(old) == 1
                text = text.replace(old, new)
            rendered = tmp / unit
            rendered.write_text(text)
            env = tmp / "seed.env"
            env.write_text(
                f"BURNCLOUD_RESIDENT_FILE={model}\n"
                f"BURNCLOUD_RESIDENT_SHA256={args.sha256}\n"
                f"BURNCLOUD_RESIDENT_BYTES={size}\n"
                "BURNCLOUD_RESIDENT_IPV4=127.0.0.1\n"
                f"BURNCLOUD_RESIDENT_PORT={port}\n"
                f"BURNCLOUD_RESIDENT_UPLOAD_BPS={rate}\n"
                "BURNCLOUD_P2P_SENDER_CC=bbr3\n"
            )
            sudo("install", "-m", "0600", env, env_file)
            created.append(env_file)
            verification = sudo("systemd-analyze", "verify", rendered, success=False)
            if verification.returncode != 0:
                print(verification.stderr[:4000], file=sys.stderr)
                raise AssertionError("resident service template verification failed")
            sudo("install", "-m", "0644", rendered, unit_file)
            created.append(unit_file)
            installed = True
            systemctl("daemon-reload")
            # StateDirectory is only created by this unique disposable unit.
            created.append(base)
            first_started = time.monotonic()
            systemctl("start", unit)
            first_pid, first = ready()
            first_readiness_ms = round((time.monotonic() - first_started) * 1000)
            first_path = tmp / "first.ticket"
            control("issue", "--seconds", "120", "--ticket-file", str(first_path))
            first_ticket = first_path.read_text().strip()
            assert first_ticket.startswith("burncloud1_")
            tickets.append(first_ticket)
            assert len(control("status")["grants"]) == 1

            # Kill only the exact test unit's main process and let actual
            # systemd Restart=on-failure, not this script, restart it.
            restart_started = time.monotonic()
            systemctl("kill", "--kill-whom=main", "--signal=SIGKILL", unit)
            second_pid, second = ready(previous=first_pid)
            restart_readiness_ms = round((time.monotonic() - restart_started) * 1000)
            assert first["node_id"] == second["node_id"]
            assert int(show("NRestarts")) >= 1

            def fetch(name, ticket, success, pid=second_pid):
                report = tmp / (name + ".json")
                capture = sudo(
                    "nsenter", "--target", str(pid), "--net",
                    "runuser", "-u", owner, "--", sys.executable, receiver,
                    "--binary", installed_binary, "--binary-sha256", manifest["binary_sha256"],
                    "--sha256", args.sha256, "--size", str(size), "--mode", "direct",
                    "--min-sources", "1", "--deadline", "30" if success else "8",
                    "--report", report, input=ticket + "\n", success=False, timeout=50,
                )
                assert_redacted(capture)
                if success:
                    assert capture.returncode == 0 and report.is_file()
                    data = json.loads(report.read_text())
                    assert data["verified"] and data["binary_pin_verified"]
                    assert data["peer_bytes"] == size and data["origin_bytes"] == data["reused_bytes"] == 0
                    assert len(data["sources"]) == 1
                    assert data["sources"][0]["sampled_route_bytes"]["direct"] == size
                    assert all(t not in report.read_text() for t in tickets)
                else:
                    assert capture.returncode != 0 and not report.exists()

            fetch("old-denied", first_ticket, False)
            next_path = tmp / "next.ticket"
            control("issue", "--seconds", "120", "--ticket-file", str(next_path))
            next_ticket = next_path.read_text().strip()
            assert next_ticket.startswith("burncloud1_") and next_ticket != first_ticket
            tickets.append(next_ticket)
            fetch("new-grant", next_ticket, True)

            # Explicit operator stop must stay stopped despite restart policy.
            systemctl("stop", unit)
            time.sleep(7)  # beyond RestartSec=5
            assert show("MainPID") == "0" and show("ActiveState") == "inactive"
            assert not (state / "control.sock").exists()

            # A changed bound configuration must fail closed against the same
            # root, not silently replace the identity or resume access.
            original_env = env.read_text()
            changed = original_env.replace(f"BURNCLOUD_RESIDENT_UPLOAD_BPS={rate}\n",
                                           f"BURNCLOUD_RESIDENT_UPLOAD_BPS={rate + 1}\n")
            assert changed != original_env
            env.write_text(changed)
            sudo("install", "-m", "0600", env, env_file)
            systemctl("start", unit, success=False)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                journal = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat")
                assert_redacted(journal)
                if "resident source configuration differs" in journal.stdout:
                    assert control("status", success=False).returncode != 0
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("changed configuration did not fail against existing marker")
            systemctl("stop", unit)
            assert show("MainPID") == "0"
            # Even though both are valid direct algorithms, a bound root
            # must not silently change its congestion-control policy.
            changed_cc = original_env.replace("BURNCLOUD_P2P_SENDER_CC=bbr3\n",
                                              "BURNCLOUD_P2P_SENDER_CC=cubic\n")
            assert changed_cc != original_env
            env.write_text(changed_cc)
            sudo("install", "-m", "0600", env, env_file)
            systemctl("reset-failed", unit, success=False)
            before_cc_errors = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat").stdout.count("resident source configuration differs")
            systemctl("start", unit, success=False)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                journal = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat")
                assert_redacted(journal)
                if journal.stdout.count("resident source configuration differs") > before_cc_errors:
                    assert control("status", success=False).returncode != 0
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("changed sender policy unexpectedly opened a control socket")
            systemctl("stop", unit)
            assert show("MainPID") == "0"
            env.write_text(original_env)
            sudo("install", "-m", "0600", env, env_file)
            systemctl("reset-failed", unit, success=False)
            restored_started = time.monotonic()
            systemctl("start", unit)
            restored_pid, restored = ready()
            restored_readiness_ms = round((time.monotonic() - restored_started) * 1000)
            assert restored["node_id"] == first["node_id"]
            fetch("old-after-config-restore", next_ticket, False, pid=restored_pid)
            restored_path = tmp / "restored.ticket"
            control("issue", "--seconds", "120", "--ticket-file", str(restored_path))
            restored_ticket = restored_path.read_text().strip()
            assert restored_ticket.startswith("burncloud1_") and restored_ticket not in tickets
            tickets.append(restored_ticket)
            fetch("restored-config-grant", restored_ticket, True, pid=restored_pid)
            systemctl("stop", unit)
            assert show("MainPID") == "0"
            assert not (state / "control.sock").exists()
            assert not (state / "p2p" / "state.json").exists()
            assert sha(model) == args.sha256 and sha(fixture) == args.sha256
            journal = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat")
            assert_redacted(journal)
            cutover = cutover_fixture(args.unit, installed_binary, model, args.sha256, size,
                                       manifest, receiver, tmp, unique)
            proof = {
                "cutover": cutover,
                "result": "pass", "scope": "actual systemd on disposable hosted Linux, private loopback only",
                "source_sha": manifest["source_sha"], "binary_sha256": manifest["binary_sha256"],
                "weight_sha256": args.sha256, "bytes": size,
                "automatic_restart": True, "pid_changed": True, "stable_identity": True,
                "startup_ready_ms": first_readiness_ms, "restart_ready_ms": restart_readiness_ms,
                "restored_ready_ms": restored_readiness_ms,
                "changed_config_refused": True, "changed_sender_policy_refused": True,
                "sender_congestion_control": "bbr3", "restored_config_same_identity": True,
                "restored_config_new_grant_full_sha": True,
                "old_grant_denied": True, "new_grant_full_sha": True, "origin_bytes": 0,
                "explicit_stop_stayed_stopped": True, "unit_hardening_verified": True,
                "model_unchanged": True, "no_grants_persisted": True, "secret_free_journal": True,
                "boot_enable_performed": False,
            }
            with args.report.open("x") as out:
                json.dump(proof, out, sort_keys=True)
                out.write("\n")
            print("Actual systemd resident source: crash restart, stable identity, old grant denied, full SHA, explicit stop PASS")
        finally:
            stopped = not installed
            if installed:
                if sys.exc_info()[0] is not None:
                    try:
                        diagnostic = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat", "-n", "30", success=False)
                        safe = re.sub(r"burncloud1_[A-Za-z0-9_\-]+", "<redacted>", diagnostic.stdout)
                        for secret in tickets:
                            safe = safe.replace(secret, "<redacted>")
                        print(safe, file=sys.stderr)
                    except subprocess.TimeoutExpired:
                        print("resident journal diagnostic timed out", file=sys.stderr)
                try:
                    stop = systemctl("stop", unit, success=False)
                    stopped = stop.returncode == 0 and show("MainPID") == "0"
                except (subprocess.TimeoutExpired, AssertionError):
                    stopped = False
            # Explicit list of unique test-owned paths, disposable VM only.
            # Never remove the files of a still-running unit.
            if stopped:
                for path in reversed(created):
                    assert unique in path.name
                    sudo("rm", "-rf", "--", path, success=False)
                if installed:
                    systemctl("daemon-reload", success=False)
            else:
                raise AssertionError("test unit could not be confirmed stopped; leaving its files intact")


if __name__ == "__main__":
    main()
