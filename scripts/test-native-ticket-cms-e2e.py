#!/usr/bin/env python3
"""Exact native Windows sealed inert ticket -> fixed stdin -> strict pin rejection.
Windows source-sharing restriction is preserved. No actual grant or network fetch.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.request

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
        self.env={k:os.environ[k] for k in ("SystemRoot","WINDIR","PATH","TEMP","TMP","COMSPEC","PATHEXT","ProgramFiles","ProgramFiles(x86)","OS","SystemDrive","PROGRAMDATA","ALLUSERSPROFILE","USERNAME","USERDOMAIN","COMPUTERNAME","HOMEDRIVE","HOMEPATH") if k in os.environ}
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
    rx=None
    with tempfile.TemporaryDirectory(prefix="bc-native-cms-owned-") as temp:
        d=Path(temp)
        try:
            rx=Node(d/"receiver",binary,"receive-direct")
            state=rx.api("/api/p2p")
            need(state.get("receive_only") is True and state.get("relay") is False
                 and state.get("source_file") is False and not state.get("shares"),"unexpected receiver policy")
            # The actual exact Windows runtime intentionally refuses source
            # sharing. Prove that guard without opening a peer connection.
            rejected=subprocess.run([str(binary),"serve"],env={**rx.env,"BURNCLOUD_P2P":"direct",
                                      "BURNCLOUD_MODELS":str(d/"forbidden-models"),"BURNCLOUD_HOST":"127.0.0.1:0"},
                                      cwd=d,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            need(rejected.returncode!=0 and b"Windows private P2P identity ACL and lifecycle are not yet verified" in rejected.stderr,
                 "Windows source-sharing guard not observed")
            # A public RFC 8032 test public key, inert all-zero capability,
            # loopback port 1, fixed dummy content. No actual source/grant.
            inert={"addr":{"id":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                           "addrs":[{"Ip":"127.0.0.1:1"}]},"cap":"0"*64,
                   "content":{"digest":"sha256:"+"1"*64,"size":24,"index":"sha256:"+"2"*64}}
            encoded=base64.urlsafe_b64encode(json.dumps(inert,separators=(",",":")).encode("ascii")).rstrip(b"=")
            ticket=d/"inert-synthetic.private"
            ticket.write_bytes(b"burncloud1_"+encoded+b"\n")
            # An intentionally mismatched independent pin forces an exact
            # parser-accepted rejection BEFORE the runtime initializes a peer.
            helper=Path(__file__).with_name("test-native-ticket-cms-transfer.ps1").resolve()
            args=[str(ps),"-NoProfile","-NonInteractive","-File",str(helper),"-Binary",str(binary),
                  "-OpaqueTicket",str(ticket),"-Model",name,"-Pin","3"*64,"-Bytes","24"]
            child=subprocess.run(args,env=rx.env,cwd=d,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE,timeout=100,text=True)
            if child.returncode!=0 or "SYNTHETIC_CMS_EXACT_PIN_REFUSAL_PASS" not in child.stdout:
                stage=re.search(r"^SYNTHETIC_CMS_FIXTURE_PHASE=(prepare|encrypt|decrypt|framing|child-launch|child-transfer|cleanup)$",child.stdout,re.M)
                if stage:print("Synthetic local PS phase:",stage.group(1),flush=True)
                # Whitelisted invariant names only, never raw stderr/stdout.
                for expected,label in (
                    ("Invalid synthetic native fixture","OS-or-size-guard"),
                    ("Exact native pilot binary mismatch","binary-pin"),
                    ("Not isolated local receiver","receiver-policy"),
                    ("OpenSSL fixture unavailable","OpenSSL-path"),
                    ("Synthetic helper parser failed","helper-parse"),
                    ("Missing exact helper functions","helper-functions"),
                    ("Synthetic exact native fixture stopped","inner-fixture"),
                    ("ParserError","PowerShell-parser"),
                ):
                    if expected in child.stderr:print("Synthetic fixed invariant:",label,flush=True)
                raise FixtureError("native CMS strict parser fixture failed")
            state=rx.api("/api/p2p")
            need(state.get("downloaded")==0 and state.get("uploaded")==0 and not state.get("active")
                 and state.get("last") is None and not state.get("shares") and not state.get("peers")
                 and not state.get("node_id"),"unexpected peer state or network attempt")
            need(not rx.root.joinpath("models","blobs","sha256-"+"1"*64).exists(),"unexpected model write")
            result={"scope":"native Windows exact candidate; local synthetic inert sealed ticket; no transfer/WAN/GPU",
                    "binary_sha256":PIN,"windows_sender_guard_preserved":True,
                    "helper_exact_decrypt":True,"forced_bom_console":True,
                    "actual_ticket_parser_accepted":True,"independent_wrong_pin_refused":True,
                    "verified_peer_bytes":0,"origin_bytes":0,"network_started":False,"result":"pass"}
            report.write_text(json.dumps(result,indent=2))
            print("Actual native Windows synthetic sealed ticket -> no-BOM stdin -> strict offline independent pin refusal PASS")
        finally:
            if rx:
                rx.stop()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True);p.add_argument("--powershell",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True);a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.powershell.resolve(strict=True),a.report)
    except FixtureError as e:raise SystemExit("Native CMS fixed fixture check: "+str(e)) from None
    except Exception as e:raise SystemExit("Native CMS proof stopped: "+type(e).__name__) from None
