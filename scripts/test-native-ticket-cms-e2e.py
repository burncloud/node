#!/usr/bin/env python3
"""Native Windows actual sealed local ticket -> fixed stdin -> actual GGUF P2P.
Only disposable synthetic sources, no user ticket, external relay, model or fee.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import time
import urllib.request

M=runpy.run_path(str(Path(__file__).with_name("test-wan-congestion-ab.py")))
PIN="7bf98eb00bf94b8df64cdd3d41f1f6037c42ed46fa070644fc9d7dec75b89ab7"


class FixtureError(ValueError):
    pass


def need(ok,reason):
    if not ok:
        raise FixtureError(reason)


class Node:
    def __init__(self,root,binary,mode):
        root.mkdir()
        self.root=root
        self.binary=binary
        self.env={k:os.environ[k] for k in ("SystemRoot","WINDIR","PATH","TEMP","TMP","COMSPEC","PATHEXT","ProgramFiles","ProgramFiles(x86)") if k in os.environ}
        self.env.update(HOME=str(root),USERPROFILE=str(root),APPDATA=str(root/"roaming"),
                        LOCALAPPDATA=str(root/"local"),BURNCLOUD_MODELS=str(root/"models"),
                        BURNCLOUD_REGISTRY="off",BURNCLOUD_LLAMA_ENGINE_DIR="off",
                        BURNCLOUD_P2P=mode,BURNCLOUD_P2P_PARALLELISM="1",
                        BURNCLOUD_HOST="127.0.0.1:0",TOKIO_WORKER_THREADS="2")
        for n in ("roaming","local"):
            (root/n).mkdir()
        self.host=None
        log=root/"node.log"
        with log.open("wb") as out:
            self.proc=subprocess.Popen([str(binary),"serve"],env=self.env,cwd=root,
                                       stdin=subprocess.DEVNULL,stdout=out,stderr=out)
        try:
            end=time.monotonic()+35
            while time.monotonic()<end:
                need(self.proc.poll() is None,"isolated node failed")
                x=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if x:
                    self.host=x.group()
                    self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:
                        return
                time.sleep(.1)
            raise ValueError("isolated node readiness timeout")
        except BaseException:
            self.stop()
            raise
    def api(self,path,body=None,timeout=20):
        data=None if body is None else json.dumps(body).encode()
        req=urllib.request.Request(self.host+path,data=data,
                    headers={"Content-Type":"application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=timeout) as res:
            return json.load(res)
    def cli(self,*args,stdout=subprocess.DEVNULL):
        p=subprocess.run([str(self.binary),*args],cwd=self.root,env=self.env,stdin=subprocess.DEVNULL,
                         stdout=stdout,stderr=subprocess.DEVNULL,timeout=60)
        need(p.returncode==0,"isolated CLI failed")
    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=10)


def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def run(binary,ps,report):
    need(os.name=="nt" and sha(binary)==PIN,"exact native Windows candidate required")
    name="synthetic-cms-pilot:latest"
    src=rx=None
    with tempfile.TemporaryDirectory(prefix="bc-native-cms-owned-") as temp:
        d=Path(temp);model=d/"synthetic.gguf"
        pin,size=M["fixture"](model)
        try:
            src=Node(d/"source",binary,"direct")
            mf=d/"Modelfile";mf.write_text("FROM "+str(model)+"\n",encoding="utf-8")
            src.cli("create","seed","-f",str(mf))
            proof=src.api("/api/verify",{"model":"seed"})
            need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin
                 and proof.get("size")==size,"source pinned model verification failed")
            ticket=d/"owned-synthetic.private"
            with ticket.open("xb") as out:src.cli("p2p","share","seed",stdout=out)
            need(ticket.stat().st_size>0 and ticket.stat().st_size<=8192,"unexpected synthetic ticket length")
            rx=Node(d/"receiver",binary,"receive-direct")
            state=rx.api("/api/p2p")
            need(state.get("receive_only") is True and state.get("relay") is False
                 and state.get("source_file") is False and not state.get("shares"),"unexpected receiver policy")
            # The PS helper locally encrypts and decrypts this synthetic ticket,
            # then uses the actual fixed stdin functions and exact Node CLI.
            helper=Path(__file__).with_name("test-native-ticket-cms-transfer.ps1").resolve()
            args=[str(ps),"-NoProfile","-NonInteractive","-File",str(helper),"-Binary",str(binary),
                  "-OpaqueTicket",str(ticket),"-Model",name,"-Pin",pin,"-Bytes",str(size)]
            child=subprocess.run(args,env=rx.env,cwd=d,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,timeout=150,text=True)
            if child.returncode!=0 or "SYNTHETIC_CMS_EXACT_STDIN_PASS" not in child.stdout:
                stage=re.search(r"^SYNTHETIC_CMS_FIXTURE_PHASE=(prepare|encrypt|decrypt|framing|child-launch|child-transfer|cleanup)$",child.stdout,re.M)
                if stage:print("Synthetic local PS phase:",stage.group(1),flush=True)
                raise FixtureError("native CMS transfer fixture failed")
            proof=rx.api("/api/verify",{"model":name})
            last=rx.api("/api/p2p").get("last")or{}
            need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin
                 and proof.get("size")==size,"receiver model did not verify")
            need(last.get("status")=="success" and last.get("peer_bytes")==size
                 and last.get("origin_bytes")==last.get("reused_bytes")==0,"not a fresh peer-only transfer")
            sources=last.get("sources",[])
            need(len(sources)==1 and sources[0]["bytes"]==size
                 and sources[0]["sampled_route_bytes"]=={"direct":size,"relay":0,"unknown":0},
                 "unexpected source route accounting")
            blob=rx.root/"models"/"blobs"/("sha256-"+pin)
            need(blob.stat().st_size==size and sha(blob)==pin,"independent disk hash mismatch")
            src.api("/api/p2p/unshare",{"model":"seed"})
            need(src.api("/api/p2p")["shares"]==[],"grant revocation absent")
            result={"scope":"native Windows exact candidate; local synthetic sealed ticket, no WAN/GPU",
                    "binary_sha256":PIN,"fixture_sha256":pin,"verified_peer_bytes":size,
                    "origin_bytes":0,"reused_bytes":0,"direct_bytes":size,
                    "helper_exact_decrypt":True,"forced_bom_console":True,"exact_disk_sha":True,
                    "grant_revoked":True,"result":"pass"}
            report.write_text(json.dumps(result,indent=2))
            print("Actual native Windows synthetic sealed ticket -> no-BOM stdin -> peer-only digest PASS")
        finally:
            if rx:
                rx.stop()
            if src:
                if src.proc.poll() is None:
                    try:src.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                src.stop()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True);p.add_argument("--powershell",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True);a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.powershell.resolve(strict=True),a.report)
    except FixtureError as e:raise SystemExit("Native CMS fixed fixture check: "+str(e)) from None
    except Exception as e:raise SystemExit("Native CMS proof stopped: "+type(e).__name__) from None
