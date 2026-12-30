#!/usr/bin/env python3
"""Actual isolated exact-candidate verified model cache A->B->C; synthetic only."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fixture(path):
    piece = 4 * 1024**2
    def txt(value):
        b = value.encode()
        return struct.pack("<Q", len(b)) + b
    header = b"GGUF" + struct.pack("<IQQ", 3, 1, 1)
    header += txt("general.architecture") + struct.pack("<I", 8) + txt("llama")
    header += txt("test.weight") + struct.pack("<IQIQ", 1, 2*piece//4, 0, 0)
    header += b"\0" * ((-len(header)) % 32)
    with path.open("xb") as f:
        f.write(header)
        f.write(bytes([19])*piece)
        f.write(bytes([23])*piece)
    return sha(path), path.stat().st_size


class Node:
    def __init__(self, root, binary, opt_in=None, reopen=False):
        self.root = root
        self.binary = binary
        root.mkdir(mode=0o700, exist_ok=reopen)
        self.env = {"PATH": os.environ["PATH"], "HOME": str(root),
                    "BURNCLOUD_MODELS": str(root/"models"),
                    "BURNCLOUD_REGISTRY": "off", "BURNCLOUD_LLAMA_ENGINE_DIR": "off",
                    "BURNCLOUD_P2P": "direct", "BURNCLOUD_P2P_UPLOAD_BPS": str(16*1024**2),
                    "BURNCLOUD_HOST": "127.0.0.1:0", "TOKIO_WORKER_THREADS": "2"}
        if opt_in:
            self.env["BURNCLOUD_P2P_AUTO_SEED_DIGESTS"] = "sha256:"+opt_in
        self.log = root / ("node-restart.log" if reopen else "node.log")
        with self.log.open("xb") as output:
            self.proc = subprocess.Popen([str(binary), "serve"], env=self.env, cwd=root,
                                         stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        try:
            end = time.monotonic()+35
            while time.monotonic() < end:
                need(self.proc.poll() is None, "isolated node startup failed")
                match = re.search(r"http://127\.0\.0\.1:[0-9]+", self.log.read_text(errors="replace"))
                if match:
                    self.host = match.group()
                    self.env["BURNCLOUD_HOST"] = self.host
                    try:
                        ready = self.api("/api/runtime")
                        if ready.get("inference") is False:
                            return
                    except OSError:
                        pass
                time.sleep(.1)
            raise ValueError("isolated node readiness timeout")
        except BaseException:
            self.stop()
            raise

    def api(self, path, body=None, timeout=45):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.host+path, data=data,
                                    headers={"Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
            return json.load(r)

    def cli(self, *args):
        p = subprocess.run([str(self.binary), *args], cwd=self.root, env=self.env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=60, text=True)
        need(p.returncode == 0, "isolated CLI failed")
        return p.stdout.strip()

    def state(self):
        return self.api("/api/p2p")

    def fetch(self, name, ticket, pin=None, size=None):
        request = {"model": name, "tickets": [ticket], "stream": False}
        if pin is not None:
            request.update(expected_digest="sha256:"+pin, expected_bytes=size)
        return self.api("/api/p2p/fetch", request)

    def refused(self, name, ticket, pin, size):
        try:
            self.fetch(name, ticket, pin, size)
        except urllib.error.HTTPError as exc:
            need(400 <= exc.code < 500, "unexpected rejection status")
            exc.close()
            return
        raise ValueError("negative fetch unexpectedly succeeded")

    def blob(self, pin):
        return self.root/"models"/"blobs"/("sha256-"+pin)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)


def exact_transfer(node, reply, pin, size, expected_seed, pinned=True):
    need(reply.get("status") == "success" and reply.get("digest") == "sha256:"+pin
         and reply.get("bytes") == size and reply.get("independent_pin_verified") is pinned
         and reply.get("auto_seed") == expected_seed, "verified fetch outcome mismatch")
    state = node.state()
    last = state.get("last") or {}
    need(last.get("peer_bytes") == size and last.get("origin_bytes") == last.get("reused_bytes") == 0,
         "unexpected non-peer or cache bytes")
    need(node.blob(pin).stat().st_size == size and sha(node.blob(pin)) == pin, "whole file SHA mismatch")
    return state


def run(binary, manifest, report):
    receipt = json.loads(manifest.read_text())
    binary_pin = sha(binary)
    need(binary_pin == receipt.get("binary_sha256"), "exact CI candidate mismatch")
    with tempfile.TemporaryDirectory(prefix="bc-verified-autoseed-") as temp:
        root = Path(temp)
        model = root/"synthetic.gguf"
        pin, size = fixture(model)
        nodes = []
        def start(name, opt_in=None, reopen=False):
            n = Node(root/name, binary, opt_in, reopen)
            nodes.append(n)
            return n
        try:
            a = start("original")
            mf = root/"Modelfile"
            mf.write_text("FROM "+str(model)+"\n")
            a.cli("create", "seed", "-f", str(mf))
            proof = a.api("/api/verify", {"model":"seed"})
            need(proof.get("verified") is True and proof.get("digest") == "sha256:"+pin and proof.get("size") == size,
                 "source independent pin mismatch")
            upstream = a.cli("p2p","share","seed")
            need(upstream.startswith("burncloud1_"), "synthetic upstream ticket format")
            b = start("auto", pin)
            need(b.state().get("auto_seed_enabled") is True and b.state().get("shares") == [], "auto initial state")
            b.refused("wrong", upstream, "0"*64, size)
            need(b.state().get("shares") == [] and not b.blob(pin).exists(), "wrong independent pin published data")
            state = exact_transfer(b, b.fetch("auto", upstream, pin, size), pin, size, "ready")
            shares = state["shares"]
            need(len(shares) == 1 and shares[0].get("automatic") is True and
                 shares[0].get("digest") == "sha256:"+pin, "completed cache did not automatically seed")
            downstream = b.cli("p2p","share","auto")
            need(downstream.startswith("burncloud1_"), "synthetic automatic ticket retrieval")
            statefile = b.root/"models"/"p2p"/"state.json"
            if statefile.exists():
                saved = json.loads(statefile.read_text())
                need(saved.get("shares") == {}, "automatic grant persisted during local manual retrieval")
            need(b.state()["shares"][0].get("automatic") is True, "manual retrieval changed auto scope")
            # Origin A stops; C can only obtain the file from newly minted B.
            a.stop()
            c = start("no-opt-in")
            cs = exact_transfer(c, c.fetch("copy", downstream, pin, size), pin, size, "not-authorized")
            need(cs.get("shares") == [] and cs.get("auto_seed_enabled") is False, "default unauthorized node seeded")
            need(b.state().get("uploaded", 0) >= size, "automatic source did not actually contribute data")
            unpinned = start("unpinned", pin)
            us = exact_transfer(unpinned, unpinned.fetch("copy", downstream), pin, size, "not-independently-pinned", False)
            need(us.get("shares") == [], "unpinned model became seed")
            # Corrupt only the freshly created test blob (never real data).
            with b.blob(pin).open("r+b") as f:
                old = f.read(1)
                f.seek(0)
                f.write(bytes([old[0]^1]))
                f.flush()
                os.fsync(f.fileno())
            damaged = start("damaged-source", pin)
            damaged.refused("copy", downstream, pin, size)
            need(damaged.state().get("shares") == [] and not damaged.blob(pin).exists(),
                 "damaged source became a usable seed")
            b.api("/api/p2p/unshare", {"model":"auto"})
            need(b.state().get("shares") == [], "automatic grant not revoked")
            revoked = start("revoked", pin)
            revoked.refused("copy", downstream, pin, size)
            need(revoked.state().get("shares") == [] and not revoked.blob(pin).exists(), "revoked grant usable")
            # Existing B fixture is restarted, never restores automatic grants.
            b.stop()
            restart = start("auto", pin, reopen=True)
            need(restart.state().get("shares") == [], "automatic seed restored from process-local state")
            data = {"result":"pass", "scope":"isolated synthetic loopback auto-seeding; no real credentials, WAN, or GPU",
                    "binary_sha256":binary_pin, "source_sha":receipt["source_sha"],
                    "fixture_sha256":pin, "fixture_bytes":size, "first_peer_bytes":size,
                    "second_peer_bytes":size, "origin_bytes":0, "whole_file_sha256_both":True,
                    "origin_source_stopped_before_second_transfer":True,
                    "owner_opt_in_auto_grant":True, "automatic_grant_not_persisted":True,
                    "wrong_pin_refused":True, "default_no_opt_in_refused_to_seed":True,
                    "unpinned_refused_to_seed":True, "damaged_source_refused":True,
                    "grant_revoked":True, "restart_no_automatic_grant":True}
            with report.open("x") as out:
                json.dump(data,out,indent=2)
            print("Actual isolated A->B auto seed->C verified; wrong pin, no opt-in, unpinned, damaged, revoke and restart controls passed")
        finally:
            for node in reversed(nodes):
                node.stop()


if __name__ == "__main__":
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("binary","manifest","report"):
        p.add_argument("--"+arg,type=Path,required=True)
    a = p.parse_args()
    try:
        run(a.binary.resolve(strict=True), a.manifest.resolve(strict=True), a.report)
    except Exception as exc:
        # Our invariant errors contain only fixture labels; never dump a
        # native/HTTP error or a private ticket into CI.
        label = str(exc) if type(exc) is ValueError and len(str(exc)) < 120 else type(exc).__name__
        raise SystemExit("Auto-seed fixture failed: "+label) from None
