#!/usr/bin/env python3
"""Actual owner-forced relay-only proof while UDP is reachable.

Synthetic controlled loopback peers, same exact candidate used as source and
receiver. No real tickets/credentials, external relay or firewall change.
The source is hybrid and advertises a direct address; the receiver explicitly
binds no IP transports and accepts only the owner's pinned custom relay.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import tempfile
import threading
import time

from hostile_network_profiles import AGGREGATE_CAP,DURATION,gate
M=runpy.run_path(str(Path(__file__).with_name("test-wan-hostile-matrix.py")))
Node=M["Node"];need=M["need"]

def prove_udp_reachable():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as b:
        a.bind(("127.0.0.1",0));b.bind(("127.0.0.1",0));b.settimeout(1)
        for n in range(3):
            payload=b"owned-udp-probe"+bytes([n]);a.sendto(payload,b.getsockname())
            data,addr=b.recvfrom(1024);need(data==payload and addr==a.getsockname(),"UDP reachability proof failed")
    return True

def source_ticket_has_direct(ticket,url,pin,size):
    # Synthetic source capability created within this fixture only, never log
    # or accept an external ticket. Inspect only address types and content pin.
    need(ticket.startswith("burncloud1_") and len(ticket)<=8192,"invalid owned ticket format")
    raw=ticket.split("_",1)[1];obj=json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
    addrs=obj.get("addr",{}).get("addrs",[])
    need(obj.get("content",{}).get("digest")=="sha256:"+pin and obj.get("content",{}).get("size")==size,"owned content mismatch")
    direct=[a["Ip"] for a in addrs if isinstance(a,dict) and set(a)=={"Ip"}]
    relays=[a["Relay"] for a in addrs if isinstance(a,dict) and set(a)=={"Relay"}]
    need(bool(direct) and url in relays,"hybrid source did not advertise direct and owned relay")
    need(all(re.fullmatch(r"(127\.0\.0\.1:[0-9]{1,5}|\[::1\]:[0-9]{1,5})",a) for a in direct),"nonloopback synthetic direct address")
    return True

class ForcedReceiver(Node):
    def __init__(self,root,binary,url):
        root.mkdir(mode=0o700);self.root=root;self.binary=binary
        need(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/",url),"invalid local relay")
        self.env={"PATH":os.environ["PATH"],"HOME":str(root),"BURNCLOUD_MODELS":str(root/"models"),
                  "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                  "BURNCLOUD_P2P":"receive-relay","BURNCLOUD_P2P_RELAY_URLS":url,
                  "BURNCLOUD_P2P_RELAY_ONLY":"1","BURNCLOUD_P2P_PARALLELISM":"1",
                  "BURNCLOUD_P2P_DOWNLOAD_BPS":str(AGGREGATE_CAP),"BURNCLOUD_HOST":"127.0.0.1:0",
                  "TOKIO_WORKER_THREADS":"2"}
        log=root/"node.log";self.host=None
        with log.open("wb") as out:self.proc=subprocess.Popen([str(binary),"serve"],env=self.env,stdout=out,stderr=out)
        try:
            for _ in range(300):
                need(self.proc.poll() is None,"isolated receiver exited")
                match=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if match:
                    self.host=match.group();self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:return
                time.sleep(.1)
            raise ValueError("receiver readiness timeout")
        except BaseException:self.stop();raise


def fixture_relay(root,exe,requested_port=0):
    with socket.socket() as s:s.bind(("127.0.0.1",requested_port));port=s.getsockname()[1]
    p=root/"relay.toml";p.write_text(f'http_bind_addr = "127.0.0.1:{port}"\nenable_relay = true\nenable_quic_addr_discovery = false\nenable_metrics = false\naccess = "everyone"\n')
    with (root/"relay.log").open("wb") as log:
        proc=subprocess.Popen([str(exe),"--dev","--config-path",str(p)],cwd=root,stdout=log,stderr=log,stdin=subprocess.DEVNULL,
                              env={"PATH":os.environ["PATH"],"HOME":str(root)})
    for _ in range(100):
        need(proc.poll() is None,"explicit relay fixture exited")
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.8):return proc,f"http://127.0.0.1:{port}/"
        except OSError:time.sleep(.1)
    proc.terminate();proc.wait(timeout=10)
    raise ValueError("relay readiness timeout")


def run(binary,relay_binary,report,relay_port=0):
    need(prove_udp_reachable(),"UDP reachability not proven")
    with tempfile.TemporaryDirectory(prefix="bc-force-relay-owned-") as td:
        root=Path(td);relay=None;source=None;receiver=None;worker=None;done=threading.Event();result={}
        try:
            model,pin,size=M["fixture"](root)
            relay,url=fixture_relay(root,relay_binary,relay_port)
            # Independent real TCP handshake RTT samples to the owned relay.
            # These do not count toward the 300s application payload window.
            port=int(url.rsplit(":",1)[1].rstrip("/"));connect_ms=[]
            for _ in range(5):
                started=time.monotonic()
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=4):
                        connect_ms.append(round((time.monotonic()-started)*1000,2))
                except OSError:connect_ms.append(None)
            source=Node(root/"source",binary,"relay","cubic",local_relay=url)
            mf=root/"Modelfile";mf.write_text("FROM "+str(model)+"\n")
            source.cli("create","seed","-f",str(mf))
            ver=source.api("/api/verify",{"model":"seed"},timeout=60)
            need(ver.get("verified") is True and ver.get("digest")=="sha256:"+pin and ver.get("size")==size,"source pin mismatch")
            ticket=source.cli("p2p","share","seed")
            need(source.status().get("relay_policy")=="custom","unexpected relay policy")
            need(source_ticket_has_direct(ticket,url,pin,size),"source not hybrid")
            receiver=ForcedReceiver(root/"receiver",binary,url)
            state=receiver.status();need(state.get("relay_policy")=="custom" and state.get("receive_only") is True and state.get("relay_only") is True,"explicit forced receiver policy absent")
            name="relay-matrix:latest"
            def fetch():
                try:result["response"]=receiver.api("/api/p2p/fetch",{"model":name,"tickets":[ticket],"stream":False},DURATION+15)
                except Exception:result["failed"]=True
                finally:done.set()
            start=time.monotonic();worker=threading.Thread(target=fetch,daemon=True);worker.start()
            samples=[];timeline=[];last={};next_sample=0;socket_observations=0
            while time.monotonic()-start<DURATION:
                st=receiver.status();f=(st.get("active")or[st.get("last")])[0]
                if f:last=f
                obs=st.get("network_observation")
                if obs is not None:
                    need(obs.get("bound_ipv4") is False and obs.get("bound_ipv6") is False,"forced receiver unexpectedly bound IP socket")
                    socket_observations+=1
                now=int((time.monotonic()-start)*1000)
                samples.append({"elapsed_ms":now,"peer_bytes":int(last.get("peer_bytes",0)),"origin_bytes":int(last.get("origin_bytes",0))})
                if now>=next_sample:
                    timeline.append({"elapsed_ms":now,"receiver":samples[-1],"sender":M["M"]["sender_counts"](source.status())});next_sample=now+10000
                time.sleep(min(1,max(0,DURATION-(time.monotonic()-start))))
            elapsed=int((time.monotonic()-start)*1000)
            st=receiver.status();f=(st.get("active")or[st.get("last")])[0]
            if f:last=f
            peer=int(last.get("peer_bytes",0));origin=int(last.get("origin_bytes",0));reuse=int(last.get("reused_bytes",0))
            need(origin==0 and reuse==0,"unexpected origin/cache")
            samples.append({"relay_tcp_connect_ms":connect_ms,"elapsed_ms":elapsed,"peer_bytes":peer,"origin_bytes":origin})
            relay_bytes=sum(r.get("sampled_route_bytes",{}).get("relay",0) for r in last.get("sources",[]))
            direct_bytes=sum(r.get("sampled_route_bytes",{}).get("direct",0) for r in last.get("sources",[]))
            full=result.get("response",{}).get("status")=="success" and peer==size
            snd=M["M"]["sender_counts"](source.status());receiver.stop();worker.join(5)
            checked=M["disk_check"](receiver.root,model,pin,size,peer,full)
            coverage=peer>0 and relay_bytes==peer and direct_bytes==0 and snd.get("path",{}).get("kind")=="relay" and socket_observations>0 and prove_udp_reachable()
            first=last.get("phases",{}).get("first_verified_peer_piece_ms")
            metrics=gate(samples,peer,elapsed,first,origin,checked,coverage,full)
            source.api("/api/p2p/unshare",{"model":"seed"});need(source.status().get("shares")==[],"grant not revoked")
            payload={"scope":"owned forced-receiver relay test with UDP reachable; not WAN or production TLS",
                     "binary_sha256":M["digest"](binary),"relay_binary_sha256":M["digest"](relay_binary),
                     "fixture_bytes":size,"fixture_sha256":pin,"udp_reachable_before_and_after":True,"source_hybrid_ticket":True,"receiver_socket_observations":socket_observations,"relay_only":True,"relay_policy":"custom",
                     "relay_tcp_connect_ms":connect_ms,"elapsed_ms":elapsed,"peer_bytes":peer,"origin_bytes":origin,"reused_bytes":reuse,
                     "relay_sampled_bytes":relay_bytes,"direct_sampled_bytes":direct_bytes,
                     "relay_coverage":coverage,"disk_verified_bytes":checked,"first_verified_ms":first,
                     "full_hash_verified":full,"gate":metrics,"sender":snd,"revoked":True,"samples":samples,"timeline":timeline}
            with report.open("x") as out:json.dump(payload,out,indent=2)
            print(json.dumps({k:v for k,v in payload.items() if k not in ("samples","timeline")},indent=2))
            need(coverage,"relay path not proven")
        finally:
            if receiver:receiver.stop()
            if worker:worker.join(5)
            if source:
                if source.proc.poll() is None:
                    try:source.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                source.stop()
            if relay and relay.poll() is None:
                relay.terminate()
                try:relay.wait(timeout=10)
                except subprocess.TimeoutExpired:relay.kill();relay.wait(timeout=10)


def self_test():
    url="http://127.0.0.1:39179/";pin="a"*64;size=1234
    def ticket(addrs):
        data={"addr":{"id":"c"*64,"addrs":addrs},"cap":"d"*64,
              "content":{"digest":"sha256:"+pin,"size":size}}
        return "burncloud1_"+base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    addr={"Ip":"127.0.0.1:12345"};relay={"Relay":url}
    need(source_ticket_has_direct(ticket([addr,relay]),url,pin,size),"valid hybrid fixture rejected")
    for items in ([relay],[addr],[{"Ip":"192.0.2.1:12345"},relay]):
        try:source_ticket_has_direct(ticket(items),url,pin,size)
        except ValueError:pass
        else:raise ValueError("invalid hybrid fixture accepted")
    need(prove_udp_reachable(),"synthetic owned loopback UDP unreachable")
    print("5 forced receiver fixture controls passed")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path);p.add_argument("--binary-sha256",)
    p.add_argument("--relay-binary",type=Path);p.add_argument("--relay-binary-sha256",);p.add_argument("--report",type=Path)
    p.add_argument("--relay-port",type=int,default=0);p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:self_test();return
    need(all((a.binary,a.binary_sha256,a.relay_binary,a.relay_binary_sha256,a.report)),"explicit fixture binary pins/output required")
    need(a.relay_port==0 or 1024<=a.relay_port<=65535,"invalid owned fixture port");binary=a.binary.resolve(strict=True);relay=a.relay_binary.resolve(strict=True)
    for f,pin in ((binary,a.binary_sha256),(relay,a.relay_binary_sha256)):
        need(re.fullmatch("[0-9a-f]{64}",pin) and M["digest"](f)==pin,"fixture executable hash mismatch")
    run(binary,relay,a.report,a.relay_port)

if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("owned forced relay fixture failed: "+type(e).__name__) from None
