#!/usr/bin/env python3
"""Catalog-pinned original archive -> explicit mirror cache -> A->B->C seed chain."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import threading
import time

NAME = "llama-b13799-bin-win-vulkan-x64.zip"
PIN = "beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b"
SIZE = 31_226_193


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Mirror:
    def __init__(self, data):
        self.data = data
        self.requests = 0
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                owner.requests += 1
                if self.path == "/bad":
                    data = bytes([owner.data[0]^1]) + owner.data[1:]
                elif self.path == "/good":
                    data = owner.data
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length",str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        self.server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
    def stop(self):
        if self.thread.is_alive():
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(5)


def wait_ready(proc, logfile, ticket, pin):
    deadline = time.monotonic()+70
    while time.monotonic()<deadline:
        need(proc.poll() is None,"automatic archive seed exited prematurely")
        lines=logfile.read_text().splitlines()
        if len(lines)>=2:
            receipt=json.loads(lines[0])
            state=json.loads(lines[1])
            need(receipt["verified"] and state.get("seed_ready") is True
                 and state.get("ticket_count")==1,"automatic archive receipt missing")
            need(ticket.is_file() and stat.S_IMODE(ticket.stat().st_mode)==0o600,
                 "private ticket output absent or not owner-only")
            need("burncloud1_" not in logfile.read_text(),"automatic capability leaked to stdout")
            need(sha(Path(receipt["archive_dir"])/NAME)==pin,"cache archive independent SHA")
            return receipt
        time.sleep(.1)
    raise ValueError("automatic archive seed readiness timeout")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


def run(binary, archive, manifest, report):
    cand=json.loads(manifest.read_text())
    need(sha(binary)==cand["binary_sha256"],"exact candidate SHA mismatch")
    need(archive.stat().st_size==SIZE and sha(archive)==PIN,"official archive pin mismatch")
    with tempfile.TemporaryDirectory(prefix="bc-engine-mirror-auto-") as tmp:
        root=Path(tmp)
        env={"PATH":os.environ["PATH"],"HOME":str(root),"TMPDIR":str(root),
             "BURNCLOUD_P2P_UPLOAD_BPS":str(16*1024**2),"TOKIO_WORKER_THREADS":"2"}
        mirror=Mirror(archive.read_bytes())
        procs=[]
        try:
            good=root/"good.json"
            bad=root/"bad.json"
            for path,url in ((good,mirror.url+"/good"),(bad,mirror.url+"/bad")):
                with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:
                    json.dump([{"name":NAME,"url":url}],f)
            command=[str(binary),"engine","mirror-fetch","--target-os","windows","--backend","vulkan"]
            badcache=root/"bad-cache"
            badticket=root/"bad-seed.ticket"
            badrun=subprocess.run(command+["--mirror-map",str(bad),"--cache-dir",str(badcache),
                    "--seed-ticket-output",str(badticket)],env=env,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,timeout=60)
            need(badrun.returncode!=0 and not badticket.exists()
                 and not (badcache/"archives"/NAME).exists()
                 and not (badcache/"blobs"/("sha256-"+PIN)).exists(),"corrupt mirror published or seeded")
            a=root/"a";t1=root/"a.ticket";log1=root/"a.stdout"
            with log1.open("xb") as out:
                p1=subprocess.Popen(command+["--mirror-map",str(good),"--cache-dir",str(a),
                       "--seed-ticket-output",str(t1)],env=env,stdout=out,stderr=subprocess.DEVNULL)
                procs.append(p1)
            ar=wait_ready(p1,log1,t1,PIN)
            at=ar["transfers"][0]
            need(ar["source"]=="explicit-mirror" and at["origin_bytes"]==SIZE
                 and at["peer_bytes"]==at["reused_bytes"]==0,"first mirror receipt mismatch")
            count=mirror.requests
            mirror.stop()
            b=root/"b";t2=root/"b.ticket";log2=root/"b.stdout"
            fetch=[str(binary),"engine","peer-fetch","--target-os","windows","--backend","vulkan"]
            with log2.open("xb") as out:
                p2=subprocess.Popen(fetch+["--ticket-file",str(t1),"--cache-dir",str(b),
                      "--seed-ticket-output",str(t2)],env=env,stdout=out,stderr=subprocess.DEVNULL)
                procs.append(p2)
            br=wait_ready(p2,log2,t2,PIN)
            bt=br["transfers"][0]
            need(bt["origin_bytes"]==0 and bt["peer_bytes"]==SIZE and bt["reused_bytes"]==0,
                 "B did not fetch exact archive peer-only")
            stop(p1)
            need(p1.returncode==0,"first automatic seed did not cleanly stop")
            c=root/"c"
            cr=subprocess.run(fetch+["--ticket-file",str(t2),"--cache-dir",str(c)],
                              env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=70)
            need(cr.returncode==0,"downstream peer transfer failed")
            result=json.loads(cr.stdout);ct=result["transfers"][0]
            need(result["verified"] and ct["origin_bytes"]==0 and ct["peer_bytes"]==SIZE
                 and ct["reused_bytes"]==0 and sha(c/"archives"/NAME)==PIN,
                 "downstream archive SHA or origin mismatch")
            need(mirror.requests==count,"HTTP origin used downstream")
            stop(p2)
            need(p2.returncode==0 and not list(root.glob("burncloud-engine-seed-*")),
                 "owned automatic seed did not stop and clean scratch")
            need(all(not (r/"p2p/state.json").exists() and not (r/"manifests").exists()
                     for r in (a,b,c)),"capability or model state persisted in archive cache")
            # Cache is reusable with no network and no automatic opt-in.
            reused=subprocess.run(command+["--mirror-map",str(good),"--cache-dir",str(a)],
                               env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
            need(reused.returncode==0,"offline verified mirror cache reuse failed")
            rr=json.loads(reused.stdout)["transfers"][0]
            need(rr["origin_bytes"]==rr["peer_bytes"]==0 and rr["reused_bytes"]==SIZE,
                 "offline cache accounting invalid")
            rec={"result":"pass","scope":"isolated original official Windows Vulkan archive mirror and automatic direct archive seed chain; no GPU/WAN or external mirror",
                 "source_sha":cand["source_sha"],"binary_sha256":cand["binary_sha256"],
                 "archive_sha256":PIN,"archive_bytes":SIZE,
                 "mirror_origin_bytes":SIZE,"first_peer_bytes":SIZE,"second_peer_bytes":SIZE,
                 "peer_origin_bytes":0,"whole_archive_sha_both":True,"corrupt_mirror_refused":True,
                 "mirror_stopped_before_peer":True,"first_seed_stopped_before_second_peer":True,
                 "owner_private_outputs":True,"no_plaintext_cap_stdout":True,
                 "own_seed_stopped_cleanup":True,"no_persisted_capability_or_model_manifest":True,
                 "offline_verified_cache_reuse":True}
            with report.open("x") as out:json.dump(rec,out,indent=2)
            print("Catalog-pinned mirror and automatic archive A->B->C verified; zero downstream origin")
        finally:
            for proc in reversed(procs):stop(proc)
            mirror.stop()


if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("binary","archive","manifest","report"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:
        run(a.binary.resolve(strict=True),a.archive.resolve(strict=True),a.manifest.resolve(strict=True),a.report)
    except Exception as exc:
        label=str(exc) if type(exc) is ValueError and len(str(exc))<120 else type(exc).__name__
        raise SystemExit("Engine mirror auto seed failed: "+label) from None

