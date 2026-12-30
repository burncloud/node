#!/usr/bin/env python3
"""Actual exact native one-shot sender to independent loopback receiver."""
import argparse
import base64
import hashlib
import http.server
import json
import os
import shutil
import ssl
import threading
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time
import urllib.request


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def fixture(path):
    piece=4*1024**2
    def text(s):
        b=s.encode()
        return struct.pack("<Q",len(b))+b
    h=b"GGUF"+struct.pack("<IQQ",3,1,1)+text("general.architecture")+struct.pack("<I",8)+text("llama")
    h+=text("test.weight")+struct.pack("<IQIQ",1,2*piece//4,0,0)
    h+=b"\0"*((-len(h))%32)
    with path.open("xb") as f:
        f.write(h)
        f.write(bytes([29])*piece)
        f.write(bytes([31])*piece)
    return sha(path),path.stat().st_size


def env(root):
    keys=("SystemRoot","WINDIR","PATH","TEMP","TMP","COMSPEC","PATHEXT",
          "ProgramFiles","ProgramFiles(x86)","OS","SystemDrive","PROGRAMDATA",
          "ALLUSERSPROFILE","USERNAME","USERDOMAIN","COMPUTERNAME","HOMEDRIVE","HOMEPATH")
    e={k:os.environ[k] for k in keys if k in os.environ}
    e.update(HOME=str(root),USERPROFILE=str(root),APPDATA=str(root/"roaming"),
             LOCALAPPDATA=str(root/"local"),BURNCLOUD_MODELS=str(root/"models"),
             BURNCLOUD_REGISTRY="off",BURNCLOUD_LLAMA_ENGINE_DIR="off",
             BURNCLOUD_P2P="receive-direct",BURNCLOUD_HOST="127.0.0.1:0",
             BURNCLOUD_P2P_UPLOAD_BPS=str(16*1024**2),TOKIO_WORKER_THREADS="2")
    return e


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)


def receiver(root,binary,ticket,pin,size,expect,follow_work=None):
    root.mkdir()
    e=env(root)
    log=root/"receiver.log"
    with log.open("wb") as out:
        p=subprocess.Popen([str(binary),"serve"],cwd=root,env=e,
                           stdin=subprocess.DEVNULL,stdout=out,stderr=out)
    follow_proc=None;handoff=False
    try:
        deadline=time.monotonic()+30;host=None
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while time.monotonic()<deadline:
            need(p.poll() is None,"receiver failed to start")
            try:
                match=re.search(rb"http://127\.0\.0\.1:[0-9]+",log.read_bytes())
                if match:
                    host=match.group().decode()
                    with opener.open(host+"/api/runtime",timeout=2) as result:
                        if json.load(result).get("inference") is False:break
            except OSError:pass
            time.sleep(.15)
        else:raise ValueError("receiver readiness timeout")
        e["BURNCLOUD_HOST"]=host
        base=[str(binary),"p2p","fetch","one-shot-copy","--sha256",pin,"--bytes",str(size)]
        blob=root/"models"/"blobs"/("sha256-"+pin)
        if follow_work is None:
            with ticket.open("rb") as input:
                q=subprocess.run(base+["-"],env=e,cwd=root,stdin=input,
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=35)
        else:
            # The actual receiver daemon stays receive-only. A separate
            # explicitly requested foreground CLI starts the bounded source.
            def options(work):return ["--seed-once-work-dir",str(work),"--seed-model-root",str(root/"models"),"--seed-bind-ip","127.0.0.1","--seed-seconds","100","--seed-min-ready-seconds","20"]
            for badcmd in (
                [str(binary),"p2p","fetch","no-pin",*options(root/"bad-work"),"-"],
                base+options(root/"models"/"not-outside")+["-"],
                base+["--seed-bind-ip","127.0.0.1","-"],
                [str(binary),"pull","no-length","--url","https://example.invalid/model.gguf","--sha256",pin,*options(root/"bad-work")],
            ):
                with ticket.open("rb") as input:
                    refused=subprocess.run(badcmd,env=e,cwd=root,stdin=input,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
                need(refused.returncode!=0 and not blob.exists() and not follow_work.exists() and not (root/"bad-work").exists() and not (root/"models"/"not-outside").exists(),"invalid source opt-in performed acquisition or created work")
            out=root/"follow.stdout";err=root/"follow.stderr";follow_ticket=follow_work/"ticket.private"
            with ticket.open("rb") as input,out.open("wb") as stdout,err.open("wb") as stderr:
                follow_proc=subprocess.Popen(base+options(follow_work)+["-"],env=e,cwd=root,stdin=input,stdout=stdout,stderr=stderr)
            deadline=time.monotonic()+40;ready=None
            while time.monotonic()<deadline:
                need(follow_proc.poll() is None,"follow-on acquisition source exited ("+str(follow_proc.poll())+")")
                try:
                    records=[json.loads(line) for line in out.read_text().splitlines()]
                    ready=next((record for record in records if record.get("seed_ready") is True),None)
                    if ready is not None and follow_ticket.is_file():break
                except (OSError,json.JSONDecodeError):pass
                time.sleep(.15)
            need(ready is not None and follow_ticket.is_file() and ready.get("sha256")=="sha256:"+pin and ready.get("bytes")==size and ready.get("relay_only") is False and ready.get("remaining_lease_ms",0)>=20000,"model follow-on grant not ready")
            need("model cache space checked (cold-caller-space:" in err.read_text(errors="replace"),"native cold P2P model capacity receipt absent")
        with opener.open(host+"/api/p2p",timeout=4) as result:s=json.load(result)
        need(s.get("receive_only") is True and not s.get("shares"),"receiver-only policy failure")
        if expect:
            last=s.get("last") or {}
            need((follow_proc is not None or q.returncode==0) and blob.is_file() and blob.stat().st_size==size and sha(blob)==pin,
                 "actual source did not send independently verified full file")
            need(last.get("peer_bytes")==size and last.get("origin_bytes")==last.get("reused_bytes")==0,
                 "unexpected source transfer accounting")
        else:
            need(q.returncode!=0 and not blob.exists() and (s.get("last") or {}).get("peer_bytes",0)==0,
                 "expired source remained usable")
        if follow_proc is not None:
            handoff=True
            return follow_proc,out,err,follow_ticket,ready
    finally:
        stop(p)
        if follow_proc is not None and not handoff:stop(follow_proc)


def mirror_follow_source(root,binary,model,pin,size,follow_work):
    """Real CLI HTTPS pull with per-child synthetic CA, never system trust changes."""
    root.mkdir();tls=root/"synthetic-tls";tls.mkdir()
    openssl=shutil.which("openssl")
    if openssl is None and os.name=="nt":
        candidate=Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Git"/"usr"/"bin"/"openssl.exe"
        if candidate.is_file():openssl=str(candidate)
    need(openssl is not None,"openssl not available for isolated TLS fixture")
    def mint(*args):
        q=subprocess.run([openssl,*args],cwd=tls,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        need(q.returncode==0,"synthetic TLS fixture generation failed")
    mint("req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca.key","-out","ca.pem","-days","1","-subj","/CN=BurnCloud Synthetic CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    mint("req","-newkey","rsa:2048","-nodes","-keyout","leaf.key","-out","leaf.csr","-subj","/CN=127.0.0.1")
    (tls/"leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    mint("x509","-req","-in","leaf.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-out","leaf.pem","-days","1","-extfile","leaf.ext")
    data=model.read_bytes();counter={"body":0,"requests":0};lock=threading.Lock()
    class Mirror(http.server.BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_HEAD(self):self.respond(False)
        def do_GET(self):self.respond(True)
        def respond(self,body):
            if self.path=="/wrong-size.gguf":
                with lock:counter["requests"]+=1
                if body:
                    with lock:counter["body"]+=1
                    self.send_error(405);return
                self.send_response(200);self.send_header("Content-Length",str(len(data)+1));self.end_headers();return
            if self.path!="/model.gguf":self.send_error(404);return
            with lock:counter["requests"]+=1
            begin,end=0,len(data)-1;interval=self.headers.get("Range")
            if interval:
                match=re.fullmatch(r"bytes=([0-9]+)-([0-9]*)",interval)
                if not match:self.send_error(416);return
                begin=int(match.group(1));end=int(match.group(2)) if match.group(2) else end
                if not 0<=begin<=end<len(data):self.send_error(416);return
            self.send_response(206 if interval else 200);self.send_header("Content-Length",str(end-begin+1));self.send_header("Content-Type","application/octet-stream");self.send_header("Accept-Ranges","bytes")
            if interval:self.send_header("Content-Range",f"bytes {begin}-{end}/{len(data)}")
            self.end_headers()
            if body:
                part=data[begin:end+1];self.wfile.write(part)
                with lock:counter["body"]+=len(part)
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Mirror)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(tls/"leaf.pem",tls/"leaf.key");server.socket=context.wrap_socket(server.socket,server_side=True)
    mirror_thread=threading.Thread(target=server.serve_forever,daemon=True);mirror_thread.start()
    e=env(root);e["SSL_CERT_FILE"]=str(tls/"ca.pem")
    log=root/"receiver.log";daemon=None;follow=None;handoff=False
    try:
        # Real HTTPS HEAD-only selection before starting any receiving daemon.
        base_url=f"https://127.0.0.1:{server.server_port}"
        probed=subprocess.run([str(binary),"model-mirror-probe","--url",base_url+"/model.gguf","--url",base_url+"/wrong-size.gguf","--sha256",pin,"--bytes",str(size)],cwd=root,env=e,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=25)
        need(probed.returncode==0,"HTTPS mirror metadata CLI did not succeed")
        probe=json.loads(probed.stdout);candidates=probe.get("candidates",[])
        need(probe.get("verified") is False and probe.get("payload_bytes")==0 and probe.get("origin_bytes")==0 and len(candidates)==2 and candidates[0].get("candidate_index")==1 and candidates[0].get("metadata_eligible") is True and candidates[1].get("candidate_index")==2 and candidates[1].get("metadata_eligible") is False and counter["requests"]==2 and counter["body"]==0 and not (root/"models").exists() and b"https://" not in probed.stdout,"metadata probe transferred a body, leaked URL or wrote cache")
        # An explicitly requested origin sample is separate from the HEAD
        # preflight and from all peer acquisition accounting.
        sample=65536
        sampled=subprocess.run([str(binary),"model-mirror-range-probe","--url",base_url+"/model.gguf","--sha256",pin,"--bytes",str(size),"--sample-bytes",str(sample)],cwd=root,env=e,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=35)
        need(sampled.returncode==0,"HTTPS bounded origin sample CLI did not succeed")
        sample_report=json.loads(sampled.stdout);rows=sample_report.get("candidates",[])
        need(sample_report.get("sample_complete") is True and sample_report.get("verified") is False and sample_report.get("origin_bytes")==sample and sample_report.get("payload_bytes")==sample and sample_report.get("peer_bytes")==0 and len(rows)==1 and rows[0].get("sample_complete") is True and rows[0].get("http_status")==206 and type(rows[0].get("first_payload_ms")) is int and counter["requests"]==3 and counter["body"]==sample and not (root/"models").exists() and b"https://" not in sampled.stdout,"bounded origin sample size/accounting/cache/URL policy failed")
        with log.open("wb") as out:
            daemon=subprocess.Popen([str(binary),"serve"],cwd=root,env=e,stdin=subprocess.DEVNULL,stdout=out,stderr=out)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));deadline=time.monotonic()+25;host=None
        while time.monotonic()<deadline:
            need(daemon.poll() is None,"mirror receiver exited before readiness")
            try:
                match=re.search(rb"http://127\.0\.0\.1:[0-9]+",log.read_bytes())
                if match:
                    host=match.group().decode()
                    with opener.open(host+"/api/runtime",timeout=2) as result:
                        if json.load(result).get("inference") is False:break
            except OSError:pass
            time.sleep(.15)
        else:raise ValueError("mirror receiver readiness timeout")
        e["BURNCLOUD_HOST"]=host;out=root/"follow.stdout";err=root/"follow.stderr";ticket=follow_work/"ticket.private"
        url=f"https://127.0.0.1:{server.server_port}/model.gguf"
        with out.open("wb") as stdout,err.open("wb") as stderr:
            follow=subprocess.Popen([str(binary),"pull","mirror-copy","--url",url,"--sha256",pin,"--bytes",str(size),"--seed-once-work-dir",str(follow_work),"--seed-model-root",str(root/"models"),"--seed-bind-ip","127.0.0.1","--seed-seconds","100","--seed-min-ready-seconds","20"],cwd=root,env=e,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
        deadline=time.monotonic()+45;ready=None
        while time.monotonic()<deadline:
            if follow.poll() is not None:
                # Pure synthetic fixture only: emit a bounded, redacted child
                # diagnostic to distinguish HTTPS, publication and lease errors.
                # Never print a grant, a URL, certificate/key or an owner path.
                import re as _re
                try:
                    lines=err.read_text(errors="replace").splitlines()
                    relevant=[line for line in lines if line.startswith(("Error:","Caused by:")) or "os error" in line]
                    diagnostic=" | ".join(relevant[-4:])
                    diagnostic=_re.sub(r"burncloud1_[A-Za-z0-9_-]+", "[grant redacted]",diagnostic)
                    diagnostic=_re.sub(r"https?://[^\s]+","[URL redacted]",diagnostic)
                    diagnostic=_re.sub(r"[A-Za-z]:[\\/][^\s]+","[path redacted]",diagnostic)
                    print("Synthetic HTTPS child diagnostic:",diagnostic[:500] or "no error line",flush=True)
                except OSError:pass
                need(False,"HTTPS mirror follow-on source exited ("+str(follow.poll())+")")
            try:
                ready=next((r for r in (json.loads(line) for line in out.read_text().splitlines()) if r.get("seed_ready") is True),None)
                if ready and ticket.is_file():break
            except (OSError,json.JSONDecodeError):pass
            time.sleep(.15)
        need(ready and ticket.is_file() and ready.get("sha256")=="sha256:"+pin and ready.get("bytes")==size and ready.get("remaining_lease_ms",0)>=20000,"HTTPS mirror seed not ready")
        need("model cache space checked (cold-caller-space:" in err.read_text(errors="replace"),"native cold HTTPS model capacity receipt absent")
        blob=root/"models"/"blobs"/("sha256-"+pin)
        with opener.open(host+"/api/p2p",timeout=4) as result:state=json.load(result)
        need(state.get("receive_only") is True and not state.get("shares") and blob.stat().st_size==size and sha(blob)==pin and counter["body"]==size+sample,"HTTPS mirror acquisition or isolated source mismatch")
        handoff=True
        return follow,out,err,ticket,ready,counter
    finally:
        server.shutdown();server.server_close();mirror_thread.join(timeout=5)
        if daemon is not None:stop(daemon)
        if follow is not None and not handoff:stop(follow)

def run(binary,receipt,report,follow_on=False):
    manifest=json.loads(receipt.read_text())
    need(sha(binary)==manifest["binary_sha256"],"exact candidate pin mismatch")
    with tempfile.TemporaryDirectory(prefix="bc-native-one-shot-") as tmp:
        root=Path(tmp).resolve()
        model=root/"synthetic.gguf";pin,size=fixture(model)
        e=env(root)
        cmd=[str(binary),"seed-once","--file",str(model),"--sha256",pin,
             "--bytes",str(size),"--seconds","60"]
        impossible=root/"refused-window"
        denied=subprocess.run(cmd+["--min-ready-seconds","60","--bind-ip","127.0.0.1","--work-dir",str(impossible)],env=e,cwd=root,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        need(denied.returncode!=0 and not impossible.exists(),"infeasible readiness window was not refused")
        public=root/"refused-public"
        denied=subprocess.run(cmd+["--bind-ip","8.8.8.8","--work-dir",str(public)],env=e,cwd=root,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        need(denied.returncode!=0 and not public.exists(),"nonprivate bind was not refused before scratch")
        wrong=root/"refused-pin"
        bad=cmd.copy();bad[bad.index("--sha256")+1]="0"*64
        denied=subprocess.run(bad+["--bind-ip","127.0.0.1","--work-dir",str(wrong)],env=e,cwd=root,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        need(denied.returncode!=0 and not (wrong/"ticket.private").exists() and
             not list(wrong.glob("seed-scratch-*")),"wrong independent pin exported or retained scratch")
        owner=root/"owner-work"
        out=root/"source.stdout";err=root/"source.stderr"
        with out.open("wb") as stdout,err.open("wb") as stderr:
            proc=subprocess.Popen(cmd+["--bind-ip","127.0.0.1","--work-dir",str(owner)],env=e,cwd=root,
                                  stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
        follow=None;mirror_follow=None
        try:
            ticket=owner/"ticket.private";deadline=time.monotonic()+30;ready=None
            while time.monotonic()<deadline:
                need(proc.poll() is None,"source exited before readiness")
                try:
                    lines=out.read_text().splitlines()
                    if lines and ticket.exists():
                        ready=json.loads(lines[0]);break
                except (OSError,json.JSONDecodeError):pass
                time.sleep(.15)
            need(ready is not None and ready.get("seed_ready") and ready.get("relay_only") is False,
                 "source readiness missing")
            remaining=ready.get("remaining_lease_ms")
            need(type(remaining) is int and 15000<=remaining<=60000 and
                 ready.get("minimum_ready_seconds")==15,"remaining lease readiness floor missing")
            synthetic=ticket.read_text().strip()
            need(synthetic.startswith("burncloud1_"),"synthetic capability format invalid")
            raw=synthetic.split("_",1)[1]
            cap=json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
            contacts=cap["addr"]["addrs"]
            need(len(contacts)==1 and "Ip" in contacts[0] and
                 re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}",contacts[0]["Ip"]),
                 "source advertised non-loopback address or relay")
            # Inspect only synthetic new roots; no real owner state.
            need(not list(owner.rglob("identity.key")) and not list(owner.rglob("identity.port")) and
                 not list(owner.rglob("state.json")),"source persisted identity or peer state")
            if follow_on:
                follow_work=root/"follow-work"
                follow=receiver(root/"first",binary,ticket,pin,size,True,follow_work)
                mirror_work=root/"mirror-follow-work"
                mirror_follow=mirror_follow_source(root/"mirror-first",binary,model,pin,size,mirror_work)
                mp,mo,me,mt,mr,mc=mirror_follow;mirror_count=mc["requests"]
                # TLS mirror and its receiver daemon are now both offline.
                receiver(root/"mirror-downstream",binary,mt,pin,size,True)
                need(mc["requests"]==mirror_count,"mirror downstream contacted original source")
            else:receiver(root/"first",binary,ticket,pin,size,True)
            proc.wait(timeout=75)
            need(proc.returncode==0,"source hard lease did not end cleanly")
            lines=out.read_text().splitlines()
            need(json.loads(lines[-1]).get("seed_stopped") is True,"source stop receipt missing")
            need(not list(owner.glob("seed-scratch-*")),"source scratch remained after lease expiry")
            need("burncloud1_" not in (out.read_text()+err.read_text()),"synthetic ticket leaked to process logs")
            # A is expired, B's receiver daemon is already stopped, and C
            # receives only from B's explicit independent foreground lease.
            if follow_on:
                fp,fo,fe,ft,fr=follow
                need(fp.poll() is None,"follow-on lease expired before downstream receiver")
                receiver(root/"downstream",binary,ft,pin,size,True)
                fp.wait(timeout=110)
                need(fp.returncode==0 and json.loads(fo.read_text().splitlines()[-1]).get("seed_stopped") is True,"follow-on source did not stop cleanly")
                need(not list(follow_work.glob("seed-scratch-*")) and not list(follow_work.rglob("identity.key")) and not list(follow_work.rglob("state.json")) and "burncloud1_" not in fo.read_text()+fe.read_text(),"follow-on source persisted transient state or logged grant")
                receiver(root/"follow-expired",binary,ft,pin,size,False)
                mp.wait(timeout=110)
                need(mp.returncode==0 and json.loads(mo.read_text().splitlines()[-1]).get("seed_stopped") is True and not list(mirror_work.glob("seed-scratch-*")) and "burncloud1_" not in mo.read_text()+me.read_text(),"mirror leased source did not cleanly stop")
                receiver(root/"mirror-expired",binary,mt,pin,size,False)
            receiver(root/"after-expiry",binary,ticket,pin,size,False)
            report.write_text(json.dumps({
                "result":"pass","scope":"exact native loopback one-shot sender, synthetic GGUF, no WAN/GPU",
                "source_sha":manifest["source_sha"],"binary_sha256":manifest["binary_sha256"],
                "fixture_sha256":pin,"fixture_bytes":size,"peer_bytes":size,"origin_bytes":0,
                "independent_full_sha256":True,"only_explicit_loopback_advertised":True,
                "public_bind_refused":True,"wrong_independent_pin_refused":True,
                "no_persisted_identity_or_peer_state":True,"no_ticket_in_logs":True,
                "minimum_ready_window_refused":True,"remaining_lease_ms":remaining,"minimum_ready_seconds":15,
                "lease_expired":True,"owned_scratch_removed":True,"expired_ticket_refused":True,
                "native_model_follow_on":True if follow_on else None,
                "follow_on_receiver_daemon_stopped":True if follow_on else None,
                "follow_on_invalid_opt_in_refused":True if follow_on else None,
                "follow_on_downstream_peer_bytes":size if follow_on else None,
                "follow_on_downstream_origin_bytes":0 if follow_on else None,
                "follow_on_after_original_expiry":True if follow_on else None,
                "follow_on_expired_ticket_refused":True if follow_on else None,
                "mirror_follow_on_https":True if follow_on else None,
                "model_p2p_cold_capacity_observed":True if follow_on else None,
                "model_mirror_cold_capacity_observed":True if follow_on else None,
                "mirror_head_only_probe":True if follow_on else None,
                "mirror_head_payload_bytes":0 if follow_on else None,
                "mirror_head_mismatch_refused":True if follow_on else None,
                "mirror_sample_range_proven":True if follow_on else None,
                "mirror_sample_origin_bytes":65536 if follow_on else None,
                "mirror_sample_peer_bytes":0 if follow_on else None,
                "mirror_follow_on_origin_bytes":size if follow_on else None,
                "mirror_follow_on_downstream_peer_bytes":size if follow_on else None,
                "mirror_follow_on_downstream_origin_bytes":0 if follow_on else None,
                "mirror_follow_on_origin_stopped":True if follow_on else None,
                "mirror_follow_on_expired_ticket_refused":True if follow_on else None
            },indent=2))
            print("Exact native one-shot loopback sender: full SHA, zero origin, expiry and cleanup passed")
        finally:
            if mirror_follow is not None:stop(mirror_follow[0])
            if follow is not None:stop(follow[0])
            stop(proc)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("binary","receipt","report"):p.add_argument("--"+x,type=Path,required=True)
    p.add_argument("--follow-on",action="store_true")
    args=p.parse_args()
    try:run(args.binary.resolve(strict=True),args.receipt.resolve(strict=True),args.report.resolve(),args.follow_on)
    except Exception as exc:
        label=str(exc) if type(exc) is ValueError and len(str(exc))<120 else type(exc).__name__
        raise SystemExit("One-shot synthetic fixture failed: "+label) from None

