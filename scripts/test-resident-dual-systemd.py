#!/usr/bin/env python3
"""Exercise two exact resident units on a disposable hosted Linux VM only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import runpy
import secrets
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PINS = runpy.run_path(str(HERE / "test-resident-cuda-pair.py"))["PINS"]
plan = runpy.run_path(str(HERE / "plan-resident-host.py"))["plan"]
MIB = 1024 ** 2
MODEL_CAP = 2 * MIB
ARCHIVE_CAP = 8 * MIB
HOST_CAP = MODEL_CAP + ARCHIVE_CAP


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(*args, success=True, timeout=30, **kw):
    result = subprocess.run([str(s) for s in args], capture_output=True, text=True,
                            timeout=timeout, **kw)
    if success:
        assert result.returncode == 0, f"{args[0]} failed ({result.returncode})"
    return result


def sudo(*args, **kw):
    return run("sudo", "-n", *args, **kw)


def sysctl(*args, **kw):
    return sudo("systemctl", *args, **kw)


def fixture(path):
    # Valid GGUF container identity, not an inference fixture.
    def text(s):
        b = s.encode()
        return struct.pack("<Q", len(b)) + b
    n = 256 * MIB
    header = b"GGUF" + struct.pack("<IQQ", 3, 1, 1)
    header += text("general.architecture") + struct.pack("<I", 8) + text("llama")
    header += text("test.weight") + struct.pack("<IQIQ", 1, n // 4, 0, 0)
    header += b"\0" * ((-len(header)) % 32)
    with path.open("xb") as out:
        out.write(header)
        for i in range(64):
            out.write(bytes([i + 1]) * (4 * MIB))
    return path.stat().st_size, sha(path)


class Resident:
    def __init__(self, ident, template, cap, port, binary, work, model=None,
                 originals=None, leader=None):
        self.ident, self.cap, self.port = ident, cap, port
        self.unit = ident + ".service"
        self.opt = Path("/opt") / ident
        self.srv = Path("/srv") / ident
        self.base = Path("/var/lib") / ident
        self.state = self.base / "state"
        self.env_file = Path("/run") / (ident + ".env")
        self.unit_file = Path("/run/systemd/system") / self.unit
        self.bin = self.opt / "burncloud"
        self.created = []
        self.user_created = False
        self.installed = False
        self.work = work
        self.template, self.binary = template, binary
        self.model, self.originals, self.leader = model, originals, leader
        self.pid = None

    def install(self):
        for p in (self.opt, self.srv, self.base, self.env_file, self.unit_file):
            assert sudo("test", "!", "-e", p, success=False).returncode == 0
            assert sudo("test", "!", "-L", p, success=False).returncode == 0
        assert self.show("LoadState", success=False) in ("", "not-found")
        try:
            pwd.getpwnam(self.ident)
        except KeyError:
            pass
        else:
            raise AssertionError("test owner exists")
        try:
            grp.getgrnam(self.ident)
        except KeyError:
            pass
        else:
            raise AssertionError("test group exists")
        sudo("useradd", "--system", "--user-group", "--no-create-home",
             "--shell", "/usr/sbin/nologin", self.ident)
        self.user_created = True
        for p in (self.opt, self.srv):
            sudo("mkdir", "-m", "0755", p)
            self.created.append(p)
        sudo("install", "-m", "0755", self.binary, self.bin)
        assert sha(self.bin) == sha(self.binary)
        if self.model:
            source, size, digest = self.model
            model = self.srv / "model.gguf"
            sudo("install", "-m", "0444", source, model)
            assert sha(model) == digest and model.stat().st_size == size
            prefix = "BURNCLOUD_RESIDENT"
            original_id = "burncloud-resident"
            original_state = "burncloud-resident-seed"
            env = {prefix + "_FILE": model, prefix + "_SHA256": digest,
                   prefix + "_BYTES": size}
        else:
            for name, (size, digest) in PINS.items():
                dst = self.srv / name
                sudo("install", "-m", "0444", self.originals / name, dst)
                assert dst.stat().st_size == size and sha(dst) == digest
            prefix = "BURNCLOUD_ARCHIVES"
            original_id = original_state = "burncloud-resident-archives"
            env = {prefix + "_BACKEND": "cuda13", prefix + "_TARGET_OS": "windows",
                   prefix + "_ORIGINALS": self.srv, "BURNCLOUD_P2P_SENDER_CC": "bbr3"}
        env.update({prefix + "_IPV4": "127.0.0.1", prefix + "_PORT": self.port,
                    prefix + "_UPLOAD_BPS": self.cap})
        env_local = self.work / (self.ident + ".env")
        env_local.write_text("".join(f"{k}={v}\n" for k, v in env.items()))
        sudo("install", "-m", "0600", env_local, self.env_file)
        self.created.append(self.env_file)
        text = self.template.read_text()
        replacements = {
            "User=" + original_id: "User=" + self.ident,
            "Group=" + original_id: "Group=" + self.ident,
            "StateDirectory=" + original_state: "StateDirectory=" + self.ident,
            "/etc/" + original_state + ".env": str(self.env_file),
            "/opt/" + original_id + "/burncloud": str(self.bin),
            "/var/lib/" + original_state + "/state": str(self.state),
            "PrivateDevices=true": "PrivateDevices=true\nPrivateNetwork=true",
        }
        for old, new in replacements.items():
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        if self.leader:
            text = text.replace("[Unit]\n", "[Unit]\nJoinsNamespaceOf=" + self.leader.unit + "\n")
        rendered = self.work / self.unit
        rendered.write_text(text)
        sudo("install", "-m", "0644", rendered, self.unit_file)
        self.created.append(self.unit_file)
        self.installed = True
        self.created.append(self.base)
        sysctl("daemon-reload")
        sudo("systemd-analyze", "verify", self.unit_file)

    def show(self, prop, **kw):
        return sysctl("show", self.unit, "--property=" + prop, "--value", **kw).stdout.strip()

    def control(self, *args, actor=None, success=True):
        r = sudo("-u", actor or self.ident, "--", self.bin, "seed-control",
                 "--root", self.state, *args, success=success, timeout=12)
        if not success:
            return r
        data = json.loads(r.stdout)
        assert data["result"] == "ok" and "ticket" not in data
        return data

    def start(self):
        sysctl("start", self.unit)
        end = time.monotonic() + 80
        while time.monotonic() < end:
            pid = int(self.show("MainPID"))
            if pid and self.control("status", success=False).returncode == 0:
                self.pid = pid
                assert self.show("User") == self.ident
                assert self.show("PrivateNetwork") == self.show("NoNewPrivileges") == "yes"
                assert self.show("ProtectSystem") == "strict"
                assert self.show("Restart") == "on-failure"
                assert sudo("stat", "-c", "%a", self.state).stdout.strip() == "700"
                assert sudo("sha256sum", f"/proc/{pid}/exe").stdout.split()[0] == sha(self.binary)
                status = self.control("status")
                assert status["grants"] == []
                if self.model:
                    _, size, digest = self.model
                    assert status["bytes"] == size and status["digest"] == "sha256:" + digest
                else:
                    assert {a["name"]: (a["bytes"], a["digest"]) for a in status["archives"]} == {
                        n: (s, "sha256:" + h) for n, (s, h) in PINS.items()}
                return
            time.sleep(0.2)
        raise AssertionError("resident readiness exceeded bound")

    def observe(self):
        data = self.control("observe")
        assert data["schema"] == 1 and data["source_pid"] == self.pid
        assert data["upload_limit_bps"] == self.cap
        assert data["sender_congestion_control"] == ("cubic" if self.model else "bbr3")
        assert data["active_omitted"] == data["recent_closed_omitted"] == 0
        assert "node_id" not in data and "grants" not in data
        rows = data["active"] + data["recent_closed"]
        return {"acked": sum(r["transport_acked_body_bytes"] for r in rows),
                "submitted": sum(r["quic_submitted_body_bytes"] for r in rows),
                "prepared": data["prepared_lifetime_bytes"],
                "uptime_ms": data["source_uptime_ms"]}

    def ticket(self):
        path = self.state / "test.ticket"
        self.control("issue", "--seconds", "300", "--ticket-file", str(path))
        assert sudo("stat", "-c", "%a", path).stdout.strip() == "600"
        # Test-generated synthetic capability only; no operator records.
        value = sudo("-u", self.ident, "--", "cat", path).stdout
        assert all(t.startswith("burncloud1_") for t in value.splitlines())
        assert len(value.splitlines()) == (1 if self.model else 2)
        return value

    def stop(self):
        if self.installed:
            sysctl("stop", self.unit)
            assert self.show("MainPID") == "0" and self.show("ActiveState") == "inactive"

    def cleanup(self):
        self.stop()
        for path in reversed(self.created):
            assert self.ident in path.name
            sudo("rm", "-rf", "--", path)
        if self.installed:
            sysctl("daemon-reload")
        if self.user_created:
            sudo("userdel", self.ident)
            if run("getent", "group", self.ident, success=False).returncode == 0:
                sudo("groupdel", self.ident)

    def unchanged(self):
        if self.model:
            _, size, digest = self.model
            p = self.srv / "model.gguf"
            assert p.stat().st_size == size and sha(p) == digest
        else:
            for n, (size, digest) in PINS.items():
                p = self.srv / n
                assert p.stat().st_size == size and sha(p) == digest
                assert (self.originals / n).stat().st_size == size and sha(self.originals / n) == digest


def main():
    p = argparse.ArgumentParser()
    for name in ("binary", "manifest", "archive-dir", "model-unit", "archive-unit", "report"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.environ.get("RUNNER_OS") == "Linux"
    assert os.getuid() != 0 and Path("/proc/1/comm").read_text().strip() == "systemd"
    binary = a.binary.resolve(strict=True)
    originals = a.archive_dir.resolve(strict=True)
    manifest = json.loads(a.manifest.read_text())
    assert manifest["binary_sha256"] == sha(binary) and not a.report.exists()
    for name, (size, digest) in PINS.items():
        assert (originals / name).stat().st_size == size and sha(originals / name) == digest
    receiver_user = pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="resident-dual-proof-") as tmp:
        work = Path(tmp)
        source = work / "synthetic.gguf"
        size, digest = fixture(source)
        uid = "bc-dual-" + secrets.token_hex(5)
        model = Resident(uid + "-m", a.model_unit, MODEL_CAP, 45831, binary, work,
                         model=(source, size, digest))
        archives = Resident(uid + "-a", a.archive_unit, ARCHIVE_CAP, 45832, binary, work,
                            originals=originals, leader=model)
        allocation = plan(HOST_CAP, MODEL_CAP, ARCHIVE_CAP, model.port, archives.port)
        procs = []
        try:
            model.install()
            model.start()
            archives.install()
            archives.start()
            assert pwd.getpwnam(model.ident).pw_uid != pwd.getpwnam(archives.ident).pw_uid
            assert model.control("status", actor=archives.ident, success=False).returncode != 0
            assert archives.control("status", actor=model.ident, success=False).returncode != 0
            mns = sudo("readlink", f"/proc/{model.pid}/ns/net").stdout.strip()
            ans = sudo("readlink", f"/proc/{archives.pid}/ns/net").stdout.strip()
            assert mns == ans and mns != os.readlink("/proc/self/ns/net")
            ns = ["sudo", "-n", "nsenter", "--target", str(model.pid), "--net"]
            assert len(run(*ns, "ip", "-o", "link", "show").stdout.splitlines()) == 1
            sockets = run(*ns, "ss", "-H", "-u", "-l", "-n").stdout
            assert all(any(field.endswith(f":{port}") for field in sockets.split())
                       for port in (model.port, archives.port))
            mt = model.ticket()
            at = archives.ticket()
            assert model.observe()["acked"] == archives.observe()["acked"] == 0
            model_report = work / "model.json"
            archive_report = work / "archives.json"
            ticket_file = work / "archives.ticket"
            ticket_file.write_text(at)
            ticket_file.chmod(0o600)
            prefix = ns + ["runuser", "-u", receiver_user, "--", "timeout", "250"]
            model_cmd = prefix + [sys.executable, str(HERE / "benchmark-peer-receiver.py"),
                "--binary", str(binary), "--binary-sha256", manifest["binary_sha256"],
                "--sha256", digest, "--size", str(size), "--mode", "direct",
                "--parallelism", "1", "--min-sources", "1", "--deadline", "235",
                "--report", str(model_report)]
            archive_cmd = prefix + ["env", "-i", "PATH=/usr/bin:/bin", f"HOME={work}",
                f"TMPDIR={work}", "TOKIO_WORKER_THREADS=2", "BURNCLOUD_REGISTRY=off", str(binary), "engine", "peer-fetch",
                "--backend", "cuda13", "--target-os", "windows",
                "--ticket-file", str(ticket_file), "--cache-dir", str(work / "cache")]
            with (work / "model.log").open("wb") as out:
                pm = subprocess.Popen(model_cmd, stdin=subprocess.PIPE, stdout=out,
                                      stderr=out, start_new_session=True)
                procs.append(pm)
                pm.stdin.write(mt.encode())
                pm.stdin.close()
            with archive_report.open("wb") as out, (work / "archive.log").open("wb") as err:
                pa = subprocess.Popen(archive_cmd, stdin=subprocess.DEVNULL, stdout=out,
                                      stderr=err, start_new_session=True)
                procs.append(pa)
            start = time.monotonic()
            samples = []
            first_overlap = None
            last_overlap = None
            last_m = last_a = 0
            archive_final = None
            while time.monotonic() - start < 245:
                now = time.monotonic()
                m = model.observe()
                if archive_final is None:
                    arc = archives.observe()
                    if m["acked"] > last_m and arc["acked"] > last_a:
                        if first_overlap is None:
                            first_overlap = now
                        last_overlap = now
                    last_a = arc["acked"]
                else:
                    arc = archive_final
                last_m = m["acked"]
                samples.append({"ms": round((now-start)*1000), "model": m, "archives": arc})
                if pa.poll() is not None and archive_final is None:
                    assert pa.returncode == 0, "archive receiver failed"
                    total = sum(s for s, _ in PINS.values())
                    if arc["acked"] == arc["submitted"] == arc["prepared"] == total:
                        assert pm.poll() is None, "model finished before independent archive stop"
                        assert first_overlap is not None and last_overlap-first_overlap >= 30
                        archive_final = arc
                        model_grants = {g["grant_id"] for g in model.control("status")["grants"]}
                        assert len(model_grants) == 1
                        archives.stop()
                        assert int(model.show("MainPID")) == model.pid
                        assert {g["grant_id"] for g in model.control("status")["grants"]} == model_grants
                if pm.poll() is not None and archive_final is not None:
                    assert pm.returncode == 0, "model receiver failed"
                    if m["acked"] == m["submitted"] == m["prepared"] == size:
                        break
                time.sleep(2)
            else:
                raise AssertionError("dual transfer did not finish in time")
            assert archive_final is not None
            mr = json.loads(model_report.read_text())
            ar = json.loads(archive_report.read_text())
            assert mr["verified"] and mr["weight_sha256"] == digest and mr["size"] == size
            assert mr["peer_bytes"] == size and mr["origin_bytes"] == mr["reused_bytes"] == 0
            assert len(mr["sources"]) == 1 and mr["sources"][0]["sampled_route_bytes"]["direct"] == size
            assert ar["verified"] and ar["source"] == "p2p" and len(ar["transfers"]) == 2
            rows = {r["digest"]: r for r in ar["transfers"]}
            for name, (length, pin) in PINS.items():
                r = rows["sha256:" + pin]
                assert r["status"] == "success" and r["completed"] == r["total"] == length
                assert r["peer_bytes"] == length and r["origin_bytes"] == r["reused_bytes"] == 0
                assert sum(s["sampled_route_bytes"]["direct"] for s in r["sources"]) == length
                path = Path(ar["archive_dir"]) / name
                assert path.stat().st_size == length and sha(path) == pin
            # Cap is an application payload limit, not a wire bandwidth guarantee.
            # Allow six pieces of in-flight burst + sampling margin per service.
            for sample in samples:
                for label, cap in (("model", MODEL_CAP), ("archives", ARCHIVE_CAP)):
                    assert sample[label]["prepared"] <= cap * (sample["ms"] / 1000 + 3) + 24 * MIB
            model.stop()
            model.unchanged()
            archives.unchanged()
            assert sha(source) == digest
            proof = {"result": "pass", "scope": "two actual private-loopback hosted Linux systemd units; no live deployment, WAN, install or GPU",
                     "source_sha": manifest["source_sha"], "binary_sha256": manifest["binary_sha256"],
                     "allocation": allocation, "separate_owners": True, "cross_owner_control_denied": True,
                     "model_sender_cc": "cubic", "archives_sender_cc": "bbr3",
                     "same_private_network": True, "independent_stop_preserved_model_grant": True,
                     "overlap_ms": round((last_overlap-first_overlap)*1000), "model_sha256": digest,
                     "model_peer_bytes": size, "archive_peer_bytes": sum(s for s, _ in PINS.values()),
                     "whole_sha_verified": True, "origin_bytes": 0, "originals_unchanged": True,
                     "boot_enable_performed": False, "samples": samples}
            for value in (mt, at):
                for token in value.splitlines():
                    assert token not in json.dumps(proof)
            with a.report.open("x") as out:
                json.dump(proof, out, sort_keys=True)
                out.write("\n")
            print("Dual resident actual isolated systemd transfer, owner isolation and independent stop PASS")
        finally:
            for proc in procs:
                if proc.poll() is None:
                    sudo("kill", "-TERM", "--", "-" + str(proc.pid), success=False)
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        sudo("kill", "-KILL", "--", "-" + str(proc.pid), success=False)
                        proc.wait(timeout=10)
            # Stop both before removing only their unique files and users.
            try:
                archives.cleanup()
            finally:
                model.cleanup()


if __name__ == "__main__":
    main()
