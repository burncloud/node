#!/usr/bin/env python3
"""Exact native Windows local ACL/configuration proof, synthetic only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

PIN = "aa97bdffc3e3853d9b2a023be2f93b89296b10b75a84ea6477ec1841fe35c282"
MARKER = b"SYNTHETIC-ONLY-BURNCloud-LOCAL-00000000"
URL = "http://127.0.0.1:1/"


def need(ok, label):
    if not ok:
        raise ValueError(label)


def env_for(root, auth, relay=True, mode="receive-relay"):
    root.mkdir()
    for name in ("roaming", "local"):
        (root / name).mkdir()
    keys = ("SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "COMSPEC",
            "PATHEXT", "ProgramFiles", "ProgramFiles(x86)", "OS", "SystemDrive",
            "PROGRAMDATA", "ALLUSERSPROFILE", "USERNAME", "USERDOMAIN",
            "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH")
    env = {k: os.environ[k] for k in keys if k in os.environ}
    env.update(HOME=str(root), USERPROFILE=str(root), APPDATA=str(root / "roaming"),
               LOCALAPPDATA=str(root / "local"), BURNCLOUD_MODELS=str(root / "models"),
               BURNCLOUD_REGISTRY="off", BURNCLOUD_LLAMA_ENGINE_DIR="off",
               BURNCLOUD_P2P=mode, BURNCLOUD_HOST="127.0.0.1:0",
               TOKIO_WORKER_THREADS="2")
    if relay:
        env["BURNCLOUD_P2P_RELAY_URLS"] = URL
    if mode == "receive-relay" and relay:
        env["BURNCLOUD_P2P_RELAY_ONLY"] = "1"
    if auth is not None:
        env["BURNCLOUD_P2P_RELAY_AUTH_FILE"] = str(auth)
    return env


def run_ok(binary, root, auth, expect_auth):
    env = env_for(root, auth)
    log = root / "node.log"
    state = None
    with log.open("wb") as output:
        p = subprocess.Popen([str(binary), "serve"], env=env, cwd=root,
                             stdin=subprocess.DEVNULL, stdout=output, stderr=output)
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if p.poll() is not None:
                observed=log.read_bytes()
                # Fixed synthetic reason labels only, never raw logs or file paths.
                for marker,label in ((b"relay authorization directory must be owner-private","directory-acl"),
                                     (b"relay authorization file must be owner-private","file-acl"),
                                     (b"private relay authorization","auth-config"),
                                     (b"protected owner relay authorization files","unsupported-build")):
                    if marker in observed:
                        print("Positive fixture refusal category:",label,flush=True)
                        break
                raise ValueError("positive local node startup refused")
            try:
                found = re.search(rb"http://127\.0\.0\.1:[0-9]+", log.read_bytes())
                if found:
                    endpoint = found.group().decode("ascii")
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                            endpoint + "/api/p2p", timeout=2) as response:
                        state = json.load(response)
                    break
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(.2)
        need(isinstance(state, dict), "positive local node status not available")
        need(state.get("relay_auth_configured") is expect_auth and
             state.get("receive_only") is True and state.get("relay") is True and
             state.get("relay_only") is True and state.get("relay_policy") == "custom",
             "positive relay configuration mismatch")
        need(not state.get("node_id") and not state.get("network_observation") and
             not state.get("peers") and not state.get("shares") and
             not state.get("active") and state.get("last") is None and
             state.get("downloaded") == 0 and state.get("uploaded") == 0,
             "positive startup unexpectedly started peer transfer")
        need(MARKER not in json.dumps(state).encode(), "synthetic marker escaped into status")
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=10)
        need(MARKER not in log.read_bytes(), "synthetic marker escaped into local logs")
    return True


def run_bad(binary, root, auth, message, relay=True, mode="receive-relay"):
    env = env_for(root, auth, relay=relay, mode=mode)
    p = subprocess.run([str(binary), "serve"], cwd=root, env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=15)
    combined = p.stdout + p.stderr
    need(p.returncode != 0 and message.encode() in combined
         and b"http://127.0.0.1:" not in combined,
         "negative configuration failed to refuse before service startup: " + root.name)
    need(MARKER not in combined, "synthetic marker escaped into refusal logs")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--broad-parent-file", type=Path, required=True)
    parser.add_argument("--sealed-auth-file", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    a = parser.parse_args()
    binary = a.binary.resolve(strict=True)
    need(os.name == "nt" and hashlib.sha256(binary.read_bytes()).hexdigest() == PIN,
         "exact native candidate required")
    fixture = a.fixture
    with tempfile.TemporaryDirectory(prefix="bc-owner-relay-acl-") as tmp:
        root = Path(tmp)
        cases = {}
        cases["private_file_accepted"] = run_ok(binary, root/"private", fixture/"good.json", True)
        cases["sealed_private_auth_accepted"] = run_ok(binary, root/"sealed", a.sealed_auth_file, True)
        cases["no_auth_backward_compatible"] = run_ok(binary, root/"no-auth", None, False)
        for name, auth, message, relay, mode in (
            ("broad_file_refused", fixture/"broad.json", "relay authorization file must be owner-private", True, "receive-relay"),
            ("broad_parent_refused", a.broad_parent_file, "relay authorization directory must be owner-private", True, "receive-relay"),
            ("missing_file_refused", fixture/"absent.json", "relay authorization file must be owner-private", True, "receive-relay"),
            ("wrong_mapping_refused", fixture/"wrong.json", "private relay authorization URL is outside the owner allowlist", True, "receive-relay"),
            ("relative_file_refused", Path("good.json"), "relay authorization requires an absolute owner-private file", True, "receive-relay"),
            ("default_relay_refused", fixture/"good.json", "private relay authorization requires explicit owner relay URLs", False, "receive-relay"),
            ("direct_mode_refused", fixture/"good.json", "private relay authorization requires explicit owner relay URLs", False, "receive-direct"),
        ):
            cases[name] = run_bad(binary, root/name, auth, message, relay, mode)
        report = {"result": "pass", "scope": "exact native Windows local synthetic ACL and startup proof, no actual relay admission or WAN",
                  "binary_sha256": PIN, "cases": cases, "no_peer_transfer": True,
                  "synthetic_marker_absent_from_status_and_process_logs": True}
    a.report.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print("Exact native relay ACL and configuration: all ten synthetic controls passed")


if __name__ == "__main__":
    main()
