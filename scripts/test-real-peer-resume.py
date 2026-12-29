"""Local exact-binary real GGUF receiver crash/restart and peer-only resume."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error

HELPER=Path(__file__).resolve().with_name("benchmark-peer-receiver.py")
SHA="797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"
SIZE=45949216; PIECE=4*1024*1024; MODEL="resumed:latest"
sys.path.insert(0,str(HELPER.parent))
BASE=runpy.run_path(str(HELPER))
request=BASE["request"]
verify_status=BASE["verify_receive_only_status"]
scan=BASE["inspect_receive_only_output"]
secrets_for=BASE["receive_only_secrets"]
verify_embedding=BASE["verify_embedding"]

def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

class Daemon:
    def __init__(self,home,mode,binary,fixture,cap=0):
        self.home=home;home.mkdir(exist_ok=True)
        self.binary=binary;self.fixture=fixture
        self.models=home/"models"
        self.env={"HOME":str(home),"PATH":str(home),"BURNCLOUD_MODELS":str(self.models),
                  "BURNCLOUD_REGISTRY":"off","BURNCLOUD_P2P":mode,
                  "BURNCLOUD_P2P_PARALLELISM":"2","BURNCLOUD_HOST":"127.0.0.1:0"}
        if os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE"):
            self.env.update(BURNCLOUD_LLAMA_ENGINE_DIR=os.environ["BURNCLOUD_TEST_OFFICIAL_BUNDLE"], BURNCLOUD_LLAMA_BACKEND="cpu")
        if cap:self.env["BURNCLOUD_P2P_UPLOAD_BPS"]=str(cap)
        log=home/"server.log"
        with log.open("wb") as f:
            self.proc=subprocess.Popen([str(self.binary),"serve"],env=self.env,stdin=subprocess.DEVNULL,
                                       stdout=f,stderr=f)
        self.host=None
        try:
            until=time.monotonic()+30
            while time.monotonic()<until:
                assert self.proc.poll() is None
                match=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if match:
                    self.host=match.group()
                    self.env["BURNCLOUD_HOST"]=self.host
                    assert self.api("/api/runtime")["gpu_offload_supported"] is False
                    return
                time.sleep(.05)
            raise RuntimeError("owned daemon readiness timeout")
        except BaseException:
            self.stop(True);raise
    def api(self,path,body=None,timeout=10):
        return request(self.host,path,body,timeout)
    def cli(self,*args):
        result=subprocess.run([str(self.binary),*args],env=self.env,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,timeout=120)
        assert result.returncode==0,"owned CLI failed"
        return result.stdout.strip()
    def seed(self):
        report=json.loads(self.cli("deploy","seed","--file",str(self.fixture),"--offline",
                                   "--verify-only","--sha256",SHA,"--json"))
        assert report["verified"]
        return self.cli("p2p","share","seed")
    def status(self):
        return self.api("/api/p2p")
    def stop(self,abrupt=False):
        if self.proc.poll() is None:
            if abrupt:self.proc.kill()
            else:self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(timeout=10)

def do_test(args):
    binary=args.binary.resolve(strict=True);fixture_path=args.fixture.resolve(strict=True)
    if sys.platform!="linux" or not __debug__:
        raise RuntimeError("native Linux with enabled assertions required")
    if args.manifest.stat().st_size>16384:
        raise ValueError("candidate manifest too large")
    m=json.loads(args.manifest.read_text())
    assert re.fullmatch(r"[0-9a-f]{40}",args.source_sha) and m["source_sha"]==args.source_sha
    assert isinstance(m["ci_run_id"],str) and re.fullmatch(r"[1-9][0-9]*",m["ci_run_id"])
    assert re.fullmatch(r"[0-9a-f]{64}",m["archive_sha256"]) and m["result"]=="bytes-verified"
    assert m["binary_sha256"]==digest(binary) and m["packaging_tree"]=="clean"
    assert digest(fixture_path)==SHA and fixture_path.stat().st_size==SIZE
    fixture=fixture_path.read_bytes()
    started=time.monotonic()
    daemons=[]
    receipt={"scope":"same-host real GGUF, application-level capped direct P2P; not WAN, GPU or production",
             "candidate":m,"weight_sha256":SHA,"weight_bytes":SIZE,"sender_cap_bps":1048576}
    with tempfile.TemporaryDirectory(prefix="burncloud-peer-resume-owned-") as t:
        root=Path(t)
        def daemon(name,mode,cap=0):
            d=Daemon(root/name,mode,binary,fixture_path,cap);daemons.append(d);return d
        try:
            a=daemon("source-a","direct",1048576);b=daemon("source-b","direct",1048576)
            ta,tb=a.seed(),b.seed()
            assert ta!=tb
            secrets=secrets_for([ta,tb])
            aids,bids=a.status()["node_id"],b.status()["node_id"]
            assert aids!=bids and aids and bids
            receiver=daemon("receiver","receive-direct"); verify_status(receiver.status())
            assert receiver.api("/api/tags")["models"]==[]
            result={};done=threading.Event()
            def first_fetch():
                try:result["response"]=receiver.api("/api/p2p/fetch",{"model":MODEL,"tickets":[ta,tb],"stream":False},120)
                except (OSError,urllib.error.URLError):result["interrupted"]=True
                finally:done.set()
            worker=threading.Thread(target=first_fetch,daemon=True);worker.start()
            start=time.monotonic()
            saved=None;first_id=None
            while time.monotonic()-start<60:
                assert not done.is_set(),"fetch ended before deliberate interruption"
                state=receiver.status();active=state["active"]
                if active and active[0]["completed"]>=2*PIECE and active[0]["completed"]<SIZE and len(active[0]["sources"])>=2:
                    saved=active[0];first_id=state["node_id"]
                    assert saved["origin_bytes"]==saved["reused_bytes"]==0
                    assert {s["node_id"] for s in saved["sources"]}=={aids,bids}
                    assert all(s["sampled_route_bytes"]["relay"]==0 for s in saved["sources"])
                    break
                time.sleep(.1)
            assert saved and first_id,"did not observe actual positive contributions before interruption"
            receipt["first_observed_ms"]=round((time.monotonic()-start)*1000)
            receipt["first_observed_bytes"]=saved["completed"]
            receipt["first_source_contributions"]=sorted(s["bytes"] for s in saved["sources"])
            receiver.stop(abrupt=True);worker.join(timeout=10)
            assert not worker.is_alive() and result.get("interrupted") and receiver.proc.returncode!=0
            blob=receiver.models/"blobs"/("sha256-"+SHA)
            partial=blob.with_suffix(".swarm.part");bitmap=blob.with_suffix(".swarm.map")
            assert not blob.exists()
            bits=bitmap.read_bytes();assert len(bits)==(SIZE+PIECE-1)//PIECE and set(bits)<={0,1}
            marked=[i for i,v in enumerate(bits) if v==1]
            assert 2<=len(marked)<len(bits)
            with partial.open("r+b") as f:
                for i in marked:
                    f.seek(i*PIECE)
                    expected=fixture[i*PIECE:min(SIZE,(i+1)*PIECE)]
                    assert f.read(len(expected))==expected
                damaged=marked[0];f.seek(damaged*PIECE+128)
                original=f.read(1);f.seek(damaged*PIECE+128);f.write(bytes([original[0]^1]));f.flush()
            retained=sum(min(PIECE,SIZE-i*PIECE) for i in marked[1:])
            assert retained>0 and bitmap.read_bytes()==bits
            receipt["marked_before_restart"]=len(marked)
            receipt["intentionally_corrupted_marked_piece_bytes"]=min(PIECE,SIZE-damaged*PIECE)
            receipt["expected_reused_bytes"]=retained
            # Stop one isolated source and only re-submit the surviving grant
            # to a fresh receiver process; never read production state.
            a.api("/api/p2p/unshare",{"model":"seed"})
            assert a.status()["shares"]==[]
            a.stop()
            receipt["source_a_revoked_and_stopped"]=True
            receiver2=daemon("receiver","receive-direct");verify_status(receiver2.status())
            assert receiver2.api("/api/tags")["models"]==[]
            resume_start=time.monotonic()
            res=receiver2.api("/api/p2p/fetch",{"model":MODEL,"tickets":[tb],"stream":False},120)
            assert res["status"]=="success"
            state=receiver2.status();verify_status(state);last=state["last"]
            assert state["node_id"] and state["node_id"]!=first_id
            assert last["status"]=="success" and last["completed"]==last["total"]==SIZE
            assert last["origin_bytes"]==0 and last["reused_bytes"]==retained
            assert last["peer_bytes"]+last["reused_bytes"]==SIZE
            assert len(last["sources"])==1 and last["sources"][0]["node_id"]==bids
            assert last["sources"][0]["sampled_route_bytes"]["relay"]==0
            assert not partial.exists() and not bitmap.exists() and not blob.with_suffix(".swarm.hashes").exists()
            assert digest(blob)==SHA
            ver=json.loads(receiver2.cli("deploy",MODEL,"--offline","--verify-only","--json"))
            assert ver["verified"] and ver["size"]==SIZE and ver["digest"]=="sha256:"+SHA
            # One actual model inference after verified peer-only reassembly.
            receipt["embedding_dimensions"]=verify_embedding(receiver2.api("/api/embed",{"model":MODEL,"input":"verified peer-only resume"},120))
            try:receiver2.api("/api/p2p/share",{"model":MODEL})
            except urllib.error.HTTPError as e:assert 400<=e.code<500
            else:raise AssertionError("receive-only sharing unexpectedly allowed")
            receiver2.stop()
            assert scan(receiver2.home,secrets)
            b.api("/api/p2p/unshare",{"model":"seed"});assert b.status()["shares"]==[]
            b.stop()
            receipt.update({"result":"pass","restart_ms":round((time.monotonic()-resume_start)*1000),
                            "reused_bytes":last["reused_bytes"],"new_peer_bytes":last["peer_bytes"],
                            "origin_bytes":0,"damaged_piece_not_credited":True,"receiver_identity_rotated":True,
                            "positive_surviving_source_count":1,"no_capability_or_identity_persisted":True,
                            "both_sources_revoked_and_stopped":True,"elapsed_ms":round((time.monotonic()-started)*1000)})
        finally:
            for d in reversed(daemons):d.stop(True)
    return receipt

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--binary",type=Path,required=True)
    cli.add_argument("--fixture",type=Path,required=True)
    cli.add_argument("--manifest",type=Path,required=True)
    cli.add_argument("--source-sha",required=True)
    cli.add_argument("--report",type=Path,required=True)
    args=cli.parse_args()
    assert not args.report.exists() and not args.report.is_symlink(), "report exists"
    r=do_test(args)
    with args.report.open("x") as f:json.dump(r,f,indent=2)
    print(json.dumps(r,indent=2))

if __name__=="__main__":
    try:main()
    except Exception as e:
        # Keep diagnostics bounded; do not serialize private ticket data.
        raise SystemExit("real peer-only resume failed: "+type(e).__name__) from None
