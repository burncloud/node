#!/usr/bin/env python3
"""Actual synthetic mirror import -> auto seed -> peer-only full hash."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import threading
import urllib.error

M = runpy.run_path(str(Path(__file__).with_name("test-verified-cache-auto-seed.py")))
Node, need, sha, fixture, exact_transfer = (M[k] for k in
    ("Node", "need", "sha", "fixture", "exact_transfer"))


class Mirror:
    def __init__(self, good):
        self.good = good
        self.bad = bytes([good[0]^1]) + good[1:]
        self.body_bytes = 0
        self.requests = 0
        lock = threading.Lock()
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_HEAD(self):
                self.respond(False)
            def do_GET(self):
                self.respond(True)
            def respond(self, body):
                with lock:
                    owner.requests += 1
                if self.path not in ("/good", "/bad"):
                    self.send_error(404)
                    return
                data = owner.good if self.path == "/good" else owner.bad
                interval = self.headers.get("Range")
                begin, end = 0, len(data)-1
                if interval:
                    match = re.fullmatch(r"bytes=([0-9]+)-([0-9]*)", interval)
                    if not match:
                        self.send_error(416)
                        return
                    begin = int(match.group(1))
                    end = int(match.group(2)) if match.group(2) else end
                    if not 0 <= begin <= end < len(data):
                        self.send_error(416)
                        return
                self.send_response(206 if interval else 200)
                self.send_header("Content-Length",str(end-begin+1))
                self.send_header("Content-Type","application/octet-stream")
                self.send_header("Accept-Ranges","bytes")
                if interval:
                    self.send_header("Content-Range",f"bytes {begin}-{end}/{len(data)}")
                self.end_headers()
                if body:
                    part = data[begin:end+1]
                    self.wfile.write(part)
                    with lock:
                        owner.body_bytes += len(part)
        self.server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def pull(node, url, name, pin, size=None):
    body={"model":name,"url":url,"digest":"sha256:"+pin,"stream":False}
    if size is not None:
        body["expected_bytes"]=size
    return node.api("/api/pull",body,timeout=60)


def refuse(node,url,name,pin,size):
    try:
        pull(node,url,name,pin,size)
    except urllib.error.HTTPError as err:
        need(400<=err.code<500,"unexpected mirror refusal status")
        err.close()
        return
    raise ValueError("invalid mirror response accepted")


def run(binary, manifest, report):
    receipt = json.loads(manifest.read_text())
    need(sha(binary)==receipt["binary_sha256"],"exact CI candidate mismatch")
    with tempfile.TemporaryDirectory(prefix="bc-verified-mirror-") as temp:
        root=Path(temp)
        model=root/"synthetic.gguf"
        pin,size=fixture(model)
        mirror=Mirror(model.read_bytes())
        nodes=[]
        def start(name, opt=None):
            node=Node(root/name,binary,opt)
            nodes.append(node)
            return node
        try:
            bad=start("bad",pin)
            refuse(bad,mirror.url+"/good","wrong-size",pin,size+1)
            need(bad.state().get("shares")==[] and not bad.blob(pin).exists(),"wrong length published")
            refuse(bad,mirror.url+"/bad","wrong-content",pin,size)
            need(bad.state().get("shares")==[] and not bad.blob(pin).exists(),"wrong content published")
            # An ordinary SHA-only URL stays intentionally non-seeding.
            legacy=start("legacy",pin)
            ordinary=pull(legacy,mirror.url+"/good","legacy",pin)
            need(ordinary.get("status")=="success" and ordinary.get("auto_seed")=="not-independently-sized"
                 and legacy.state().get("shares")==[],"SHA-only mirror unexpectedly seeded")
            first=start("mirror",pin)
            blob=first.blob(pin)
            blob.parent.mkdir(parents=True,exist_ok=True)
            prefix=4*1024*1024
            data=model.read_bytes()
            blob.with_suffix(".partial").write_bytes(data[:prefix])
            before=mirror.body_bytes
            result=pull(first,mirror.url+"/good","cache",pin,size)
            need(result.get("status")=="success" and result.get("source")=="direct-http"
                 and result.get("digest")=="sha256:"+pin and result.get("bytes")==size
                 and result.get("origin_bytes")==size-prefix and result.get("reused_bytes")==prefix
                 and result.get("peer_bytes")==0 and result.get("auto_seed")=="ready"
                 and result.get("independent_size_verified") is True
                 and result.get("independent_pin_verified") is True,"mirror accounting or seed outcome mismatch")
            need(mirror.body_bytes-before==size-prefix,"mirror retained payload mismatch")
            need(sha(blob)==pin and len(first.state()["shares"])==1
                 and first.state()["shares"][0].get("automatic") is True,"mirror did not become a verified seed")
            ticket=first.cli("p2p","share","cache")
            # The source mirror is shut down before a completely new node
            # even starts. No HTTP fallback or local origin request possible.
            count=mirror.requests
            mirror.stop()
            second=start("second")
            exact_transfer(second,second.fetch("copy",ticket,pin,size),pin,size,"not-authorized")
            need(mirror.requests==count,"unexpected mirror reuse on downstream peer")
            first.api("/api/p2p/unshare",{"model":"cache"})
            need(first.state().get("shares")==[],"mirror grant not revoked")
            data={"result":"pass","scope":"isolated exact-candidate synthetic mirror, not real WAN/GPU",
                  "binary_sha256":receipt["binary_sha256"],"source_sha":receipt["source_sha"],
                  "fixture_sha256":pin,"fixture_bytes":size,"mirror_origin_bytes":size-prefix,
                  "mirror_reused_bytes":prefix,"mirror_peer_bytes":0,"downstream_peer_bytes":size,
                  "downstream_origin_bytes":0,"downstream_full_sha256":True,"mirror_stopped_before_peer":True,
                  "actual_mirror_accepted_payload_bytes":size-prefix,"wrong_size_rejected":True,
                  "wrong_digest_rejected":True,"no_independent_length_no_auto_seed":True,"revoked":True}
            with report.open("x") as out:json.dump(data,out,indent=2)
            print("Actual pinned mirror resume -> auto seed -> independent peer full SHA, zero downstream origin")
        finally:
            for node in reversed(nodes):node.stop()
            if mirror.thread.is_alive():mirror.stop()


if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("binary","manifest","report"):
        p.add_argument("--"+arg,type=Path,required=True)
    a=p.parse_args()
    try:
        run(a.binary.resolve(strict=True),a.manifest.resolve(strict=True),a.report)
    except Exception as exc:
        label=str(exc) if type(exc) is ValueError and len(str(exc))<120 else type(exc).__name__
        raise SystemExit("Verified mirror fixture failed: "+label) from None

