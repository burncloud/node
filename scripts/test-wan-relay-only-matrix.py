#!/usr/bin/env python3
"""Actual local relay-only 300s scenario; explicit owned test relay executable.

Requires a disposable environment where direct UDP is already blocked. This
script DOES NOT alter any firewall, route or interface. It verifies no
delivery over a local UDP socket before starting any test. Loopback HTTP is
permitted for the test fixture only; production owner relays require HTTPS.
No public relay, arbitrary URL, real ticket, WAN or product release claim.
"""
import argparse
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

def prove_udp_blocked():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as b:
        a.bind(("127.0.0.1",0));b.bind(("127.0.0.1",0));b.settimeout(.3)
        for _ in range(3):
            try:a.sendto(b"synthetic-udp-policy-probe",b.getsockname())
            except OSError:pass
            try:b.recvfrom(1024)
            except TimeoutError:continue
            raise ValueError("UDP is still reachable; relay-only case requires owner-provided isolated fixture")
    return True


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
    need(prove_udp_blocked(),"UDP policy not proven")
    with tempfile.TemporaryDirectory(prefix="bc-relay-owned-") as td:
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
            receiver=Node(root/"receiver",binary,"receive-relay",parallelism=1,download_cap=AGGREGATE_CAP,local_relay=url)
            need(receiver.status().get("relay_policy")=="custom" and receiver.status().get("receive_only") is True,"receiver relay not explicitly scoped")
            name="relay-matrix:latest"
            def fetch():
                try:result["response"]=receiver.api("/api/p2p/fetch",{"model":name,"tickets":[ticket],"stream":False},DURATION+15)
                except Exception:result["failed"]=True
                finally:done.set()
            start=time.monotonic();worker=threading.Thread(target=fetch,daemon=True);worker.start()
            samples=[];timeline=[];last={};next_sample=0
            while time.monotonic()-start<DURATION:
                st=receiver.status();f=(st.get("active")or[st.get("last")])[0]
                if f:last=f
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
            coverage=peer>0 and relay_bytes==peer and direct_bytes==0 and snd.get("path",{}).get("kind")=="relay"
            first=last.get("phases",{}).get("first_verified_peer_piece_ms")
            metrics=gate(samples,peer,elapsed,first,origin,checked,coverage,full)
            source.api("/api/p2p/unshare",{"model":"seed"});need(source.status().get("shares")==[],"grant not revoked")
            payload={"scope":"owned loopback relay-only test over HTTP transport; encrypted peer data; not public WAN or TLS deployment acceptance",
                     "binary_sha256":M["digest"](binary),"relay_binary_sha256":M["digest"](relay_binary),
                     "fixture_bytes":size,"fixture_sha256":pin,"direct_udp_blocked":True,"relay_policy":"custom",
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


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True);p.add_argument("--binary-sha256",required=True)
    p.add_argument("--relay-binary",type=Path,required=True);p.add_argument("--relay-binary-sha256",required=True);p.add_argument("--report",type=Path,required=True)
    p.add_argument("--relay-port",type=int,default=0)
    a=p.parse_args();need(a.relay_port==0 or 1024<=a.relay_port<=65535,"invalid owned fixture port");binary=a.binary.resolve(strict=True);relay=a.relay_binary.resolve(strict=True)
    for f,pin in ((binary,a.binary_sha256),(relay,a.relay_binary_sha256)):
        need(re.fullmatch("[0-9a-f]{64}",pin) and M["digest"](f)==pin,"fixture executable hash mismatch")
    run(binary,relay,a.report,a.relay_port)

if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("owned relay-only fixture failed: "+type(e).__name__) from None
