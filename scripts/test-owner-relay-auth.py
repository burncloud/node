#!/usr/bin/env python3
"""Exact Node owner relay auth, isolated synthetic private shared-token relay."""
import argparse,base64,hashlib,json,os,re,runpy,secrets,socket,struct,subprocess,tempfile,time
from pathlib import Path
M=runpy.run_path(str(Path(__file__).with_name("test-wan-owner-force-relay.py")))
Node,need=M["Node"],M["need"]
PIECE=4*1024**2;RATE=2*1024**2

def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def private_auth(root,url,token):
    p=root/"relay-auth.json"
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:
        json.dump([{"url":url,"token":token}],f)
    return p

def fixture(root):
    def txt(s):
        b=s.encode();return struct.pack("<Q",len(b))+b
    path=root/"synthetic.gguf"
    header=b"GGUF"+struct.pack("<IQQ",3,1,1)+txt("general.architecture")+struct.pack("<I",8)+txt("llama")
    header+=txt("test.weight")+struct.pack("<IQIQ",1,2*PIECE//4,0,0)
    header+=b"\0"*((-len(header))%32)
    with path.open("xb") as f:f.write(header);f.write(bytes([7])*PIECE);f.write(bytes([11])*PIECE)
    return path,sha(path),path.stat().st_size

def protected_relay(root,exe,token):
    with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    p=root/"relay.toml"
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:
        f.write(f'http_bind_addr = "127.0.0.1:{port}"\nenable_relay = true\nenable_quic_addr_discovery = false\nenable_metrics = false\naccess.shared_token = ["{token}"]\n')
    with (root/"relay.log").open("wb") as log:
        proc=subprocess.Popen([str(exe),"--dev","--config-path",str(p)],cwd=root,stdout=log,stderr=log,
                              stdin=subprocess.DEVNULL,env={"PATH":os.environ["PATH"],"HOME":str(root),"RUST_LOG":"warn"})
    for _ in range(100):
        need(proc.poll() is None,"private relay fixture exited")
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.8):return proc,f"http://127.0.0.1:{port}/"
        except OSError:time.sleep(.1)
    proc.terminate();proc.wait(timeout=10)
    raise ValueError("private relay readiness timeout")

class AuthNode(Node):
    def __init__(self,root,binary,url,token,receiving):
        root.mkdir(mode=0o700);self.root=root;self.binary=binary
        self.env={"PATH":os.environ["PATH"],"HOME":str(root),"BURNCLOUD_MODELS":str(root/"models"),
                  "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                  "BURNCLOUD_P2P":"receive-relay" if receiving else "relay",
                  "BURNCLOUD_P2P_RELAY_URLS":url,"BURNCLOUD_P2P_PARALLELISM":"1",
                  "BURNCLOUD_P2P_UPLOAD_BPS":str(RATE),"BURNCLOUD_P2P_DOWNLOAD_BPS":str(RATE),
                  "BURNCLOUD_HOST":"127.0.0.1:0","TOKIO_WORKER_THREADS":"2"}
        if receiving:self.env["BURNCLOUD_P2P_RELAY_ONLY"]="1"
        if token is not None:self.env["BURNCLOUD_P2P_RELAY_AUTH_FILE"]=str(private_auth(root,url,token))
        log=root/"node.log";self.host=None
        with log.open("wb") as out:self.proc=subprocess.Popen([str(binary),"serve"],env=self.env,stdout=out,stderr=out)
        try:
            for _ in range(300):
                need(self.proc.poll() is None,"isolated auth node exited")
                match=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if match:
                    self.host=match.group();self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:return
                time.sleep(.1)
            raise ValueError("auth node readiness timed out")
        except BaseException:self.stop();raise

def no_secret(obj,values):
    if isinstance(obj,bytes):b=obj
    else:b=json.dumps(obj,ensure_ascii=True).encode()
    need(all(v.encode() not in b for v in values),"synthetic relay token leaked")

def run(binary,relay,report,binary_pin):
    need(sha(binary)==binary_pin,"exact auth candidate binary mismatch")
    good=secrets.token_urlsafe(40);wrong=secrets.token_urlsafe(40)
    with tempfile.TemporaryDirectory(prefix="bc-owner-relay-auth-") as tmp:
        root=Path(tmp);relaydir=root/"relay";relaydir.mkdir()
        proc,url=protected_relay(relaydir,relay,good);nodes=[]
        try:
            need(M["prove_udp_reachable"](),"loopback UDP baseline")
            model,pin,size=fixture(root)
            source=AuthNode(root/"source",binary,url,good,False);nodes.append(source)
            mf=root/"Modelfile";mf.write_text("FROM "+str(model)+"\n")
            source.cli("create","seed","-f",str(mf))
            proof=source.api("/api/verify",{"model":"seed"},timeout=60)
            need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,"source pin")
            end=time.monotonic()+45
            while time.monotonic()<end:
                ticket=source.cli("p2p","share","seed")
                try:M["source_ticket_has_direct"](ticket,url,pin,size)
                except ValueError as e:
                    if str(e)!="hybrid source did not advertise direct and owned relay":raise
                    time.sleep(1);continue
                break
            else:raise ValueError("authenticated seed relay advertisement timeout")
            # Inspect only synthetic locally minted grant. No external capability.
            raw=ticket.split("_",1)[1];no_secret(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)),(good,wrong))
            state=source.status();need(state.get("relay_auth_configured") is True and state.get("relay_policy")=="custom","source auth status")
            no_secret(state,(good,wrong))
            cases={}
            for case,token in (("missing",None),("wrong",wrong),("correct",good)):
                rx=AuthNode(root/("receiver-"+case),binary,url,token,True);nodes.append(rx)
                state=rx.status()
                need(state.get("relay_auth_configured") is (token is not None) and state.get("relay_only") is True
                    and state.get("receive_only") is True and state.get("relay_policy")=="custom","receiver auth policy")
                no_secret(state,(good,wrong))
                failed=False;result=None
                try:result=rx.api("/api/p2p/fetch",{"model":"synthetic-auth:latest","tickets":[ticket],"stream":False},45)
                except Exception:failed=True
                state=rx.status();last=state.get("last") or {};no_secret(state,(good,wrong))
                obs=state.get("network_observation")
                need(obs is not None and obs.get("bound_ipv4") is False and obs.get("bound_ipv6") is False,"unexpected direct IP socket")
                if case!="correct":
                    need(failed and last.get("status")=="interrupted" and last.get("peer_bytes")==last.get("origin_bytes")==0
                         and last.get("phases",{}).get("verified_table_sources")==0,"unapproved relay got data or table")
                    source_state=source.status();no_secret(source_state,(good,wrong))
                    need(source_state.get("uploaded")==0,"unapproved receiver caused source payload")
                    cases[case]={"refused":True,"verified_peer_bytes":0,"verified_table_sources":0,"origin_bytes":0,"no_ip_bound":True}
                else:
                    need(not failed and result.get("status")=="success" and last.get("peer_bytes")==size
                         and last.get("origin_bytes")==last.get("reused_bytes")==0,"authorized actual relay transfer failed")
                    sources=last.get("sources",[])
                    need(len(sources)==1 and sources[0]["sampled_route_bytes"]=={"direct":0,"relay":size,"unknown":0},"authorized payload not forced relay")
                    blob=rx.root/"models"/"blobs"/("sha256-"+pin)
                    need(blob.stat().st_size==size and sha(blob)==pin,"independent receiver full hash")
                    cases[case]={"verified":True,"verified_peer_bytes":size,"relay_bytes":size,"origin_bytes":0,"no_ip_bound":True}
                rx.stop()
                no_secret((rx.root/"node.log").read_bytes(),(good,wrong))
            source.api("/api/p2p/unshare",{"model":"seed"})
            need(source.status().get("shares")==[],"synthetic grant not revoked")
            source.stop();no_secret((source.root/"node.log").read_bytes(),(good,wrong))
            state_file=source.root/"models"/"p2p"/"state.json"
            if state_file.exists():no_secret(state_file.read_bytes(),(good,wrong))
            no_secret((relaydir/"relay.log").read_bytes(),(good,wrong))
            data={"result":"pass","scope":"isolated loopback owner shared-token relay; synthetic auth only, not WAN or production credential",
                  "binary_sha256":binary_pin,"relay_binary_sha256":sha(relay),"fixture_sha256":pin,
                  "fixture_bytes":size,"cases":cases,"independent_full_sha256":True,"synthetic_grant_revoked":True,
                  "no_token_in_node_logs_status_ticket_or_saved_state":True,"no_token_in_warn_level_relay_log":True}
            report.write_text(json.dumps(data,indent=2))
            print("Actual private relay: missing/wrong token zero, correct token complete verified P2P, redaction passed")
        finally:
            for n in nodes:
                if n.proc.poll() is None:n.stop()
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("binary","relay","report"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--binary-sha256",required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.relay.resolve(strict=True),a.report,a.binary_sha256)
    except Exception as e:raise SystemExit("Owner relay auth fixture failed: "+type(e).__name__) from None
