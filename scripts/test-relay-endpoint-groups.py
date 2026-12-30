#!/usr/bin/env python3
"""Actual shared vs distinct owned local relay endpoint grouping, not a speed test."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
import threading
import time

M = runpy.run_path(str(Path(__file__).with_name("test-wan-multi-owned-relays.py")))
F, H, Node, need = M["F"], M["M"], M["Node"], M["need"]
PIECE = 4 * 1024 * 1024
PIECES = 16
RATE = 2 * 1024 * 1024


class Receiver(Node):
    def __init__(self, root, binary, urls):
        need(len(urls) in (1, 2) and len(set(urls)) == len(urls)
             and all(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/", u) for u in urls),
             "only explicit distinct owner-local relay URLs")
        root.mkdir(mode=0o700)
        self.root, self.binary = root, binary
        self.env = {"PATH": os.environ["PATH"], "HOME": str(root), "BURNCLOUD_MODELS": str(root/"models"),
                    "BURNCLOUD_REGISTRY":"off", "BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                    "BURNCLOUD_P2P":"receive-relay", "BURNCLOUD_P2P_RELAY_URLS":",".join(urls),
                    "BURNCLOUD_P2P_RELAY_ONLY":"1", "BURNCLOUD_P2P_PARALLELISM":"2",
                    "BURNCLOUD_P2P_DOWNLOAD_BPS":str(RATE), "BURNCLOUD_HOST":"127.0.0.1:0",
                    "TOKIO_WORKER_THREADS":"2"}
        log = root/"node.log"
        self.host = None
        with log.open("wb") as out:
            self.proc = subprocess.Popen([str(binary),"serve"], env=self.env, stdout=out, stderr=out)
        try:
            for _ in range(300):
                need(self.proc.poll() is None, "isolated receiver exited")
                match = re.search(r"http://127\.0\.0\.1:[0-9]+", log.read_text(errors="replace"))
                if match:
                    self.host=match.group();self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:
                        return
                time.sleep(.1)
            raise ValueError("receiver readiness timeout")
        except BaseException:
            self.stop()
            raise


def fixture(root):
    def txt(s):
        b = s.encode()
        return struct.pack("<Q",len(b))+b
    path = root/"synthetic-64m.gguf"
    header = b"GGUF"+struct.pack("<IQQ",3,1,1)+txt("general.architecture")+struct.pack("<I",8)+txt("llama")
    header += txt("test.weight")+struct.pack("<IQIQ",1,PIECES*PIECE//4,0,0)
    header += b"\0"*((-len(header))%32)
    with path.open("xb") as f:
        f.write(header)
        for j in range(PIECES):
            f.write(bytes([j+1])*PIECE)
    return path,H["digest"](path),path.stat().st_size


def fresh_groups(transport):
    """Only anonymous slot and attempt information; never retain the raw frame."""
    known = {}
    for p in transport.get("peers",[]):
        if p.get("fresh") is not True:
            continue
        selected = (p.get("observation") or {}).get("selected")
        if not selected:
            continue
        need(selected.get("kind") == "relay", "unexpected direct/unknown selected route")
        slot = selected.get("relay_endpoint_slot")
        if slot is None:
            continue
        attempt = p.get("attempt")
        need(type(slot) is int and 0 <= slot < 64 and type(attempt) is int and 0 <= attempt < 32,
             "invalid anonymous slot/attempt")
        need(attempt not in known, "duplicate fresh attempt")
        known[attempt] = slot
    return list(known.values())


def run(binary, relay, case, report):
    expected = 1 if case == "shared" else 2
    with tempfile.TemporaryDirectory(prefix="bc-relay-groups-") as tmp:
        root=Path(tmp);sources=[];relays=[];urls=[];ids=[];tickets=[];rx=None;worker=None;done=threading.Event();result={}
        try:
            need(F["prove_udp_reachable"](),"UDP fixture failed")
            model,pin,size=fixture(root)
            for i in range(expected):
                sub=root/f"relay-{i}";sub.mkdir()
                proc,url=F["fixture_relay"](sub,relay,39180+i);relays.append(proc);urls.append(url)
            for i in range(2):
                url=urls[i%expected]
                node=Node(root/f"source-{i}",binary,"relay","cubic",local_relay=url,upload_cap=RATE)
                sources.append(node)
                mf=root/f"source-{i}.Modelfile";mf.write_text("FROM "+str(model)+"\n")
                node.cli("create","seed","-f",str(mf))
                proof=node.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,
                     "source independent pin failed")
                until=time.monotonic()+45
                while time.monotonic()<until:
                    ticket=node.cli("p2p","share","seed")
                    try:F["source_ticket_has_direct"](ticket,url,pin,size)
                    except ValueError as e:
                        if str(e)!="hybrid source did not advertise direct and owned relay":raise
                        time.sleep(1);continue
                    break
                else:raise ValueError("synthetic source readiness timeout")
                tickets.append(ticket)
                state=node.status();need(state.get("relay_policy")=="custom","source policy")
                ids.append(state["node_id"])
            need(len(set(ids))==2,"source identities not independent")
            rx=Receiver(root/"receiver",binary,urls)
            state=rx.status();need(state.get("receive_only") is True and state.get("relay_only") is True
                   and state.get("relay_policy")=="custom","receiver policy")
            name="relay-groups-pilot:latest"
            def fetch():
                try:result["response"]=rx.api("/api/p2p/fetch",{"model":name,"tickets":tickets,"stream":False},120)
                except Exception:result["failed"]=True
                finally:done.set()
            start=time.monotonic();worker=threading.Thread(target=fetch,daemon=True);worker.start()
            frames=[];last={};socket_samples=0;max_groups=0
            while not done.is_set() and time.monotonic()-start<100:
                state=rx.status();frame=(state.get("active") or [state.get("last")])[0]
                if frame:
                    last=frame
                    groups=fresh_groups(frame.get("phases",{}).get("transport_observation",{}))
                    if len(groups)==2:
                        need(1<=len(set(groups))<=expected,"more endpoint groups than owned relay URLs")
                        max_groups=max(max_groups,len(set(groups)))
                        frames.append({"elapsed_ms":int((time.monotonic()-start)*1000),
                                       "simultaneous_fresh_peers":2,"distinct_endpoint_slots":len(set(groups))})
                obs=state.get("network_observation")
                if obs is not None:
                    need(obs.get("bound_ipv4") is False and obs.get("bound_ipv6") is False,
                         "receiver bound an IP socket")
                    socket_samples+=1
                time.sleep(.25)
            need(done.is_set() and not result.get("failed"),"bounded diagnostic fetch failed")
            worker.join(5)
            state=rx.status();frame=state.get("last")
            if frame:last=frame
            counts=M["route_counts"](last,ids)
            full=result.get("response",{}).get("status")=="success" and last.get("peer_bytes")==size
            checked=H["disk_check"](rx.root,model,pin,size,last.get("peer_bytes",0),full)
            need(full and checked==size and all(v>0 for v in counts) and last.get("reused_bytes")==0
                 and socket_samples>0 and F["prove_udp_reachable"](),"independent full pin or route proof failed")
            for node in sources:
                node.api("/api/p2p/unshare",{"model":"seed"})
                need(node.status().get("shares")==[],"grant cleanup failed")
            proof=max_groups==expected and bool(frames)
            payload={"scope":"controlled actual selected relay endpoint grouping; not throughput or physical path diversity",
                     "case":case,"binary_sha256":H["digest"](binary),"relay_binary_sha256":H["digest"](relay),
                     "expected_distinct_endpoints":expected,"max_sampled_distinct_endpoints":max_groups,
                     "simultaneous_fresh_frames":len(frames),"frames":frames,"full_sha256_verified":True,
                     "fixture_sha256":pin,"fixture_bytes":size,"peer_bytes":size,"origin_bytes":0,
                     "reused_bytes":0,"per_source_verified_bytes":counts,"disk_verified_bytes":checked,
                     "receiver_no_ip_observations":socket_samples,"grants_revoked":True,"proof":proof}
            with report.open("x") as out:json.dump(payload,out,indent=2)
            print(json.dumps({k:v for k,v in payload.items() if k!="frames"}))
            need(proof,"relay endpoint grouping did not match actual fixture")
        finally:
            if rx:rx.stop()
            if worker:worker.join(5)
            for n in sources:
                if n.proc.poll() is None:
                    try:n.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                    n.stop()
            for proc in relays:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)


def self_test():
    def row(attempt,slot,fresh=True,kind="relay"):
        return {"attempt":attempt,"fresh":fresh,"observation":{"selected":{"kind":kind,"relay_endpoint_slot":slot,"address":"not-reported"}}}
    need(fresh_groups({"peers":[row(0,3),row(1,3)]})==[3,3],"shared endpoint grouping")
    need(fresh_groups({"peers":[row(0,3),row(1,7)]})==[3,7],"distinct endpoint grouping")
    need(fresh_groups({"peers":[row(0,None),row(1,7,False)]})==[],"unknown/stale counted")
    for p in ([row(0,64)], [row(0,True)], [row(0,1,True,"direct_ipv4")], [row(0,1),row(0,2)]):
        try:fresh_groups({"peers":p})
        except ValueError:pass
        else:raise ValueError("bad sampled endpoint accepted")
    print("7 grouping controls passed")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--self-test",action="store_true")
    p.add_argument("--case",choices=("shared","distinct"));p.add_argument("--binary",type=Path)
    p.add_argument("--binary-sha256");p.add_argument("--relay-binary",type=Path);p.add_argument("--relay-binary-sha256")
    p.add_argument("--report",type=Path);a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(all((a.case,a.binary,a.binary_sha256,a.relay_binary,a.relay_binary_sha256,a.report)),"missing exact fixture options")
            for path,pin in ((a.binary,a.binary_sha256),(a.relay_binary,a.relay_binary_sha256)):
                need(re.fullmatch(r"[0-9a-f]{64}",pin) and H["digest"](path)==pin,"wrong fixture SHA")
            run(a.binary,a.relay_binary,a.case,a.report)
    except Exception as e:
        raise SystemExit("relay grouping fixture failed: "+type(e).__name__) from None
