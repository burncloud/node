#!/usr/bin/env python3
"""Actual exact native one-shot sender to independent loopback receiver."""
import argparse
import base64
import hashlib
import json
import os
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


def receiver(root,binary,ticket,pin,size,expect):
    root.mkdir()
    e=env(root)
    log=root/"receiver.log"
    with log.open("wb") as out:
        p=subprocess.Popen([str(binary),"serve"],cwd=root,env=e,
                           stdin=subprocess.DEVNULL,stdout=out,stderr=out)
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
        with ticket.open("rb") as input:
            q=subprocess.run([str(binary),"p2p","fetch","one-shot-copy","--sha256",pin,
                              "--bytes",str(size),"-"],env=e,cwd=root,stdin=input,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=35)
        with opener.open(host+"/api/p2p",timeout=4) as result:s=json.load(result)
        blob=root/"models"/"blobs"/("sha256-"+pin)
        need(s.get("receive_only") is True and not s.get("shares"),"receiver-only policy failure")
        if expect:
            last=s.get("last") or {}
            need(q.returncode==0 and blob.is_file() and blob.stat().st_size==size and sha(blob)==pin,
                 "actual source did not send independently verified full file")
            need(last.get("peer_bytes")==size and last.get("origin_bytes")==last.get("reused_bytes")==0,
                 "unexpected source transfer accounting")
        else:
            need(q.returncode!=0 and not blob.exists() and (s.get("last") or {}).get("peer_bytes",0)==0,
                 "expired source remained usable")
    finally:stop(p)


def run(binary,receipt,report):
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
            receiver(root/"first",binary,ticket,pin,size,True)
            proc.wait(timeout=75)
            need(proc.returncode==0,"source hard lease did not end cleanly")
            lines=out.read_text().splitlines()
            need(json.loads(lines[-1]).get("seed_stopped") is True,"source stop receipt missing")
            need(not list(owner.glob("seed-scratch-*")),"source scratch remained after lease expiry")
            need("burncloud1_" not in (out.read_text()+err.read_text()),"synthetic ticket leaked to process logs")
            receiver(root/"after-expiry",binary,ticket,pin,size,False)
            report.write_text(json.dumps({
                "result":"pass","scope":"exact native loopback one-shot sender, synthetic GGUF, no WAN/GPU",
                "source_sha":manifest["source_sha"],"binary_sha256":manifest["binary_sha256"],
                "fixture_sha256":pin,"fixture_bytes":size,"peer_bytes":size,"origin_bytes":0,
                "independent_full_sha256":True,"only_explicit_loopback_advertised":True,
                "public_bind_refused":True,"wrong_independent_pin_refused":True,
                "no_persisted_identity_or_peer_state":True,"no_ticket_in_logs":True,
                "minimum_ready_window_refused":True,"remaining_lease_ms":remaining,"minimum_ready_seconds":15,
                "lease_expired":True,"owned_scratch_removed":True,"expired_ticket_refused":True
            },indent=2))
            print("Exact native one-shot loopback sender: full SHA, zero origin, expiry and cleanup passed")
        finally:stop(proc)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("binary","receipt","report"):p.add_argument("--"+x,type=Path,required=True)
    args=p.parse_args()
    try:run(args.binary.resolve(strict=True),args.receipt.resolve(strict=True),args.report.resolve())
    except Exception as exc:
        label=str(exc) if type(exc) is ValueError and len(str(exc))<120 else type(exc).__name__
        raise SystemExit("One-shot synthetic fixture failed: "+label) from None

