#!/usr/bin/env python3
"""Bounded A/B direct-only localhost loss+RTT experiment; no public relay.
Uses synthetic GGUF and isolated grant fixtures only (never user tickets).
No GPU, WAN, production, or throughput guarantee. Report both outcomes.
"""
import argparse
import hashlib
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
import urllib.error

BASE = runpy.run_path(str(Path(__file__).with_name("test-udp-impaired-peer.py")))
Proxy, rewrite = BASE["Proxy"], BASE["rewrite_owned_ticket"]
PIECE = 4*1024*1024
DELAY = .105
DROP_EVERY = 16
UPLOAD_CAP = 2*1024*1024


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()


def fixture(path):
    # Same valid GGUF structure as tests/peer_transfer.rs, real content digest.
    def text(s):
        b=s.encode();return struct.pack("<Q",len(b))+b
    v=b"GGUF"+struct.pack("<IQQ",3,1,1)+text("general.architecture")+struct.pack("<I",8)+text("llama")
    v+=text("test.weight")+struct.pack("<IQIQ",1,2*PIECE//4,0,0)
    v+=b"\0"*((-len(v))%32)+b"\x01"*PIECE+b"\x02"*PIECE
    path.write_bytes(v)
    return digest(path),path.stat().st_size


class Node:
    def __init__(self, root, binary, mode, cc=None, parallelism=1, download_cap=0, local_relay=None, upload_cap=UPLOAD_CAP, small_pieces=False):
        root.mkdir(mode=0o700)
        self.root=root
        self.binary=binary
        self.env={"PATH":os.environ["PATH"],"HOME":str(root),"BURNCLOUD_MODELS":str(root/"models"),
                  "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                  "BURNCLOUD_P2P":mode,"BURNCLOUD_P2P_PARALLELISM":str(parallelism),"BURNCLOUD_HOST":"127.0.0.1:0",
                  "TOKIO_WORKER_THREADS":"2"}
        if download_cap:self.env["BURNCLOUD_P2P_DOWNLOAD_BPS"]=str(download_cap)
        if small_pieces:
            need(small_pieces is True and mode=="direct" and cc is not None and upload_cap>=16384,
                 "small-piece comparison requires explicit capped direct owner")
            self.env["BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT"]="1m"
        if local_relay is not None:
            match=re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})/",local_relay)
            need(mode in ("relay","receive-relay") and match is not None and 1<=int(match.group(1))<=65535,
                 "local test relay must be explicit numeric loopback")
            self.env["BURNCLOUD_P2P_RELAY_URLS"]=local_relay
        if cc:
            need(1<=upload_cap<=8*1024*1024,"invalid isolated synthetic upload cap")
            self.env.update(BURNCLOUD_P2P_SENDER_CC=cc,BURNCLOUD_P2P_UPLOAD_BPS=str(upload_cap))
        log=root/"node.log"
        with log.open("wb") as out:
            self.proc=subprocess.Popen([str(binary),"serve"],env=self.env,stdout=out,stderr=out)
        self.host=None
        try:
            for _ in range(300):
                need(self.proc.poll() is None,"isolated process exited")
                match=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if match:
                    self.host=match.group()
                    self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:return
                time.sleep(.1)
            raise ValueError("isolated node readiness timeout")
        except BaseException:
            self.stop();raise
    def api(self,path,body=None,timeout=10):
        return BASE["B"]["request"](self.host,path,body,timeout)
    def status(self):return self.api("/api/p2p")
    def cli(self,*args):
        r=subprocess.run([str(self.binary),*args],env=self.env,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=120,text=True)
        need(r.returncode==0,"isolated CLI failed")
        return r.stdout.strip()
    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=10)


def sender_counts(state):
    o=state["upload_observation"];active=o["active"];closed=o["recent_closed"];rows=active+closed
    fields=("prepared_bytes","quic_submitted_body_bytes","transport_acked_body_bytes","active_pieces",
            "interrupted_pieces","ack_wait_timeouts","peer_stopped_pieces","ack_wait_errors")
    out={k:sum(row[k] for row in rows) for k in fields}
    # Recent closed snapshots remain useful for cumulative body accounting,
    # but must not masquerade as the currently transferring connection.
    payload=[row for row in active if row["active_pieces"]>0]
    selected=lambda row:row["transport"]["selected"]
    out["active_payload_sessions"]=len(payload)
    out["active_selected_paths"]=sum(selected(row) is not None for row in active)
    out["closed_selected_paths"]=sum(selected(row) is not None for row in closed)
    out["path_scope"]="unavailable"
    row=None
    if payload:
        if len(payload)==1 and selected(payload[0]) is not None:
            row=payload[0];out["path_scope"]="active-payload"
        elif len(payload)>1:out["path_scope"]="ambiguous-active-payload"
    elif active:
        if len(active)==1 and selected(active[0]) is not None:
            row=active[0];out["path_scope"]="active-idle"
        elif len(active)>1:out["path_scope"]="ambiguous-active-idle"
    elif closed:
        # Preserve a terminal observation for historical short-fixture
        # reports only. A closed path is never a fresh phase sample.
        latest=closed[-1]
        if selected(latest) is not None:
            row=latest;out["path_scope"]="closed-history"
    if row is not None:
        p=selected(row)
        out["path_attempt"]=row["attempt"]
        out["path_elapsed_ms"]=row["elapsed_ms"]
        out["path"]={k:p[k] for k in ("kind","rtt_ms","cwnd_bytes","mtu_bytes","sent_packets",
                                      "lost_packets","congestion_events","quic_tx_bytes","bandwidth_estimate_bps")}
    return out


def sender_path_controls():
    def entry(attempt,active,cwnd):
        path={"kind":"direct_ipv4","rtt_ms":175,"cwnd_bytes":cwnd,"mtu_bytes":1452,"sent_packets":8,
              "lost_packets":1,"congestion_events":1,"quic_tx_bytes":1000,"bandwidth_estimate_bps":None} if cwnd else None
        return {"attempt":attempt,"elapsed_ms":20,"prepared_bytes":4096,"quic_submitted_body_bytes":4096,
                "transport_acked_body_bytes":4096,"active_pieces":active,"interrupted_pieces":0,
                "ack_wait_timeouts":0,"peer_stopped_pieces":0,"ack_wait_errors":0,"transport":{"selected":path}}
    def observe(active,closed):return sender_counts({"upload_observation":{"active":active,"recent_closed":closed}})
    old,new=entry(1,0,11111),entry(2,1,22222)
    a=observe([new],[old]);need(a["path_attempt"]==2 and a["path"]["cwnd_bytes"]==22222 and a["path_scope"]=="active-payload" and a["transport_acked_body_bytes"]==8192,"active path replaced by closed state or changed aggregate accounting")
    a=observe([entry(3,1,0)],[old]);need(a["path_scope"]=="unavailable" and "path" not in a,"missing current path credited closed state")
    a=observe([new,entry(3,1,33333)],[old]);need(a["path_scope"]=="ambiguous-active-payload" and "path" not in a,"multiple payload paths silently attributed")
    a=observe([entry(3,0,33333)],[old]);need(a["path_scope"]=="active-idle" and a["path_attempt"]==3,"idle active path mislabeled")
    a=observe([], [old,entry(2,0,22222)]);need(a["path_scope"]=="closed-history" and a["path_attempt"]==2,"terminal closed receipt missing")
    a=observe([], [old,entry(2,0,0)]);need(a["path_scope"]=="unavailable" and "path" not in a,"stale closed route borrowed across attempts")
    a=observe([], []);need(a["path_scope"]=="unavailable" and "path" not in a,"empty telemetry invented route")


def impairment_valid(report):
    outbound=report["proxy"]["directions"]["source_to_receiver"]
    p=report["sender"].get("path") or {}
    peer=report["peer_bytes"]
    return (p.get("kind")=="direct_ipv4" and 150<=p.get("rtt_ms",0)<=1000
            and outbound["intentionally_dropped"]>0
            and (peer==0 or report["proxy_coverage_proven"]))


def run_one(binary, root, model, sha, size, cc, seconds, proxy_port=0):
    root.mkdir()
    src=Node(root/"source",binary,"direct",cc)
    receiver=None;proxy=None;worker=None
    done=threading.Event();result={}
    report={"algorithm":cc,"deadline_seconds":seconds,"scope":"isolated localhost direct synthetic only"}
    phase="source-import"
    try:
        # Local test fixture only. Generated ticket never printed, stored or
        # transmitted outside this test. No externally supplied capabilities.
        mf=root/"Modelfile";mf.write_text("FROM "+str(model)+"\n")
        src.cli("create","seed","-f",str(mf))
        proof=src.api("/api/verify",{"model":"seed"})
        need(proof.get("verified") is True and proof.get("digest")=="sha256:"+sha and proof.get("size")==size,
             "source pin verification failed")
        phase="source-share"
        ticket=src.cli("p2p","share","seed")
        need(src.status().get("sender_congestion_control")==cc,"sender profile mismatch")
        # The actual owned source ticket is rewritten only within the local
        # fault-injection harness; never use a real/user ticket.
        phase="loopback-address-validation"
        upstream=rewrite(ticket,sha=sha,size=size,allow_loopback_ipv6=True)
        proxy=Proxy(upstream,delay=DELAY,drop_every=DROP_EVERY,forward_only_loss=True,bind_port=proxy_port)
        forwarded=rewrite(ticket,proxy.address,sha=sha,size=size,allow_loopback_ipv6=True)
        phase="receiver-readiness"
        receiver=Node(root/"receiver",binary,"receive-direct")
        BASE["B"]["verify_status"](receiver.status())
        name="cc-probe:latest"
        def fetch():
            try:result["response"]=receiver.api("/api/p2p/fetch",
                      {"model":name,"tickets":[forwarded],"stream":False},seconds+15)
            except Exception:result["failed"]=True
            finally:done.set()
        phase="bounded-transfer"
        start=time.monotonic();worker=threading.Thread(target=fetch,daemon=True);worker.start()
        samples=[];last=None
        while time.monotonic()-start<seconds:
            state=receiver.status();frame=(state.get("active") or [state.get("last")])[0]
            now=int((time.monotonic()-start)*1000)
            if frame:
                last=frame
                samples.append({"elapsed_ms":now,"peer_bytes":frame.get("peer_bytes",0),
                                "origin_bytes":frame.get("origin_bytes",0),
                                "reused_bytes":frame.get("reused_bytes",0)})
            if done.is_set():break
            time.sleep(1)
        elapsed=int((time.monotonic()-start)*1000)
        state=receiver.status();frame=(state.get("active") or [state.get("last")])[0]
        if frame:last=frame
        if last is None:last={}
        peer=int(last.get("peer_bytes",0));origin=int(last.get("origin_bytes",0));reused=int(last.get("reused_bytes",0))
        complete=(result.get("response",{}).get("status")=="success" and peer==size and origin==0 and reused==0)
        phase="receiver-verify"
        if complete:
            proof=receiver.api("/api/verify",{"model":name})
            need(proof.get("verified") is True and proof.get("digest")=="sha256:"+sha and proof.get("size")==size,
                 "receiver pin verification failed")
            time.sleep(1)
        report.update(result="complete" if complete else "bounded-incomplete",elapsed_ms=elapsed,
                      peer_bytes=peer,origin_bytes=origin,reused_bytes=reused,verified=complete,
                      verified_goodput_bps=round(peer*1000/max(elapsed,1)),
                      first_verified_peer_piece_ms=last.get("phases",{}).get("first_verified_peer_piece_ms"),
                      samples=samples,sender=sender_counts(src.status()))
        need(origin==0 and reused==0 and peer<=size,"unexpected source or reused bytes")
        phase="proxy-receipt"
        receiver.stop()
        if worker:worker.join(5)
        proxy.stop()
        receipt=proxy.receipt()
        report["proxy"]=receipt
        outbound=receipt["directions"]["source_to_receiver"]
        report["proxy_coverage_proven"]=(peer>0 and outbound["delivered_bytes"]>=peer
                                         and outbound["intentionally_dropped"]>0)
        # Iroh can discover an unproxied local path through migration. The
        # receipt must prove real impairment or the experiment is invalid.
        # Zero verified bytes can be a legitimate measured failure only if
        # the source selected the impaired path and actual drops occurred.
        report["impairment_observed"]=impairment_valid(report)
        # Sender report collected before teardown; cleanup does not overwrite it.
        phase="revoke"
        src.api("/api/p2p/unshare",{"model":"seed"});need(src.status().get("shares")==[],"source not revoked")
        report["revoked"]=True
        return report
    except Exception as e:
        # Only fixed phases and exception types; no exception text, ticket,
        # IP, or paths may appear even on setup or transfer failures.
        print(f"local synthetic {cc} case failed at {phase} ({type(e).__name__})",flush=True)
        raise
    finally:
        if receiver:receiver.stop()
        if worker:worker.join(5)
        if proxy and proxy.thread.is_alive():proxy.stop()
        if src.proc.poll() is None:
            try:src.api("/api/p2p/unshare",{"model":"seed"})
            except Exception:pass
        src.stop()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true",help="offline policy controls only")
    p.add_argument("--binary",type=Path)
    p.add_argument("--binary-sha256")
    p.add_argument("--report",type=Path)
    p.add_argument("--seconds",type=int,default=300)
    p.add_argument("--proxy-port",type=int,default=0,help="optional fixed IPv4 loopback proxy port for an isolated test namespace")
    args=p.parse_args()
    if args.self_test:
        import copy
        base={"peer_bytes":4194304,"proxy_coverage_proven":True,
              "sender":{"path":{"kind":"direct_ipv4","rtt_ms":210}},
              "proxy":{"directions":{"source_to_receiver":{"intentionally_dropped":10}}}}
        need(impairment_valid(base),"positive impairment control failed")
        for changes in ({"proxy_coverage_proven":False},{"sender":{"path":{"kind":"direct_ipv4","rtt_ms":0}}},
                        {"proxy":{"directions":{"source_to_receiver":{"intentionally_dropped":0}}}},
                        {"sender":{"path":{"kind":"relay","rtt_ms":210}}}):
            bad=copy.deepcopy(base);bad.update(changes)
            need(not impairment_valid(bad),"invalid impairment accepted")
        # Zero verified bytes can still be an observed low-throughput failure.
        zero=copy.deepcopy(base);zero.update(peer_bytes=0,proxy_coverage_proven=False)
        need(impairment_valid(zero),"verified-zero impaired-path case not classified")
        sender_path_controls()
        print("13 offline impairment and sender path freshness controls passed")
        return
    need(args.binary is not None and args.binary_sha256 is not None and args.report is not None,
         "binary, exact binary SHA-256 and report required")
    binary=args.binary.resolve(strict=True)
    need(re.fullmatch("[0-9a-f]{64}",args.binary_sha256) is not None and digest(binary)==args.binary_sha256,"binary identity mismatch")
    need(30<=args.seconds<=300,"deadline out of bounds")
    need(args.proxy_port==0 or 1024<=args.proxy_port<=65535,"invalid proxy port")
    with tempfile.TemporaryDirectory(prefix="burncloud-cc-owned-") as td:
        root=Path(td);model=root/"synthetic.gguf";sha,size=fixture(model)
        # Separate clean paths, same fixture, order recorded. No WAN access.
        rows=[run_one(binary,root/cc,model,sha,size,cc,args.seconds,args.proxy_port) for cc in ("cubic","bbr3")]
        report={"scope":"controlled same-host UDP impairment only; NOT actual WAN, GPU or production",
                "binary_sha256":args.binary_sha256,"delay_each_direction_ms":105,
                "forward_drop_every_datagram":DROP_EVERY,"reverse_drop_every_datagram":None,
                "sender_upload_cap_bps":UPLOAD_CAP,"fixture_bytes":size,"fixture_sha256":sha,
                "impairment_observed":all(r["impairment_observed"] for r in rows),"rows":rows}
        with args.report.open("x") as f:json.dump(report,f,indent=2)
        print(json.dumps({"result":"completed A/B; no WAN claim" if report["impairment_observed"] else "invalid A/B: path impairment not substantiated",
                          "rows":[{k:r[k] for k in ("algorithm","result","verified_goodput_bps","first_verified_peer_piece_ms","proxy_coverage_proven","impairment_observed")} for r in rows]}))
        need(report["impairment_observed"],"unproven impaired path; do not use this report for speed comparison")


if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("isolated A/B fixture failed: "+type(e).__name__) from None
