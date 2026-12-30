#!/usr/bin/env python3
"""Exact candidate 300-second hostile network matrix, owned localhost only.

Runs ONE named synthetic scenario at a time. No public relay, external P2P
ticket, actual WAN/GPU, or host firewall changes. Pending transport scenarios
must be exercised separately using an authorized local fixture.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
import threading
import time

from hostile_network_profiles import DURATION,AGGREGATE_CAP,FIXTURE_PIECES,PIECE,SCENARIOS,PENDING,gate
from hostile_network_proxy import HostileProxy, SharedBottleneck

M=runpy.run_path(str(Path(__file__).with_name("test-wan-congestion-ab.py")))
Node,rewrite=M["Node"],M["rewrite"]


def need(ok,reason):
    if not ok:raise ValueError(reason)


def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def fixture(d):
    p=d/"synthetic-768m.gguf"
    def txt(s):
        b=s.encode();return struct.pack("<Q",len(b))+b
    v=b"GGUF"+struct.pack("<IQQ",3,1,1)+txt("general.architecture")+struct.pack("<I",8)+txt("llama")
    v+=txt("test.weight")+struct.pack("<IQIQ",1,FIXTURE_PIECES*PIECE//4,0,0)
    v+=b"\0"*((-len(v))%32)
    with p.open("xb") as f:
        f.write(v)
        for j in range(FIXTURE_PIECES):f.write(bytes([j+1])*PIECE)
    return p,digest(p),p.stat().st_size


def disk_check(root,p,pin,size,peer,complete):
    base=root/"models"/"blobs"/("sha256-"+pin)
    if complete:
        need(base.is_file() and base.stat().st_size==size and digest(base)==pin,"whole-file hash failure")
        return size
    partial=base.with_suffix(".swarm.part");bitmap=base.with_suffix(".swarm.map")
    if peer==0 and not bitmap.exists():return 0
    need(partial.is_file() and bitmap.is_file(),"missing partial")
    bits=bitmap.read_bytes();need(len(bits)==(size+PIECE-1)//PIECE and set(bits)<={0,1},"invalid piece bitmap")
    checked=0
    with p.open("rb") as original,partial.open("rb") as received:
        for i,v in enumerate(bits):
            if v:
                off=i*PIECE;n=min(PIECE,size-off);original.seek(off);received.seek(off)
                need(hashlib.sha256(original.read(n)).digest()==hashlib.sha256(received.read(n)).digest(),
                     "persisted piece does not match exact original")
                checked+=n
    need(checked>=peer,"sample differs from independently checked disk")
    return checked



def verified_route_health(frame):
    """Check new optional receiver telemetry without crediting raw or reused bytes."""
    h=frame.get("verified_route_health")
    if h is None:return None # Earlier pinned binaries remain comparable.
    need(isinstance(h,dict),"invalid health frame")
    keys=("observed_elapsed_ms","recent_window_ms","peer_bytes","recent_peer_bytes",
          "overall_bps","recent_bps","current_gap_ms","max_gap_ms")
    need(all(type(h.get(k)) is int and h[k]>=0 for k in keys),"invalid health counters")
    parts=h.get("recent_sampled_route_bytes",{})
    need(set(parts)=={"direct","relay","unknown"} and all(type(v) is int and v>=0 for v in parts.values()),
         "invalid health route accounting")
    need(h["peer_bytes"]==int(frame.get("peer_bytes",0)) and h["recent_peer_bytes"]<=h["peer_bytes"]
         and sum(parts.values())==h["recent_peer_bytes"] and h["recent_window_ms"]<=120000
         and h["current_gap_ms"]<=h["max_gap_ms"],"inconsistent verified health accounting")
    need(h.get("assessment") in ("observing","stalled","low-goodput","healthy-observed"),
         "invalid health assessment")
    if h["assessment"]=="healthy-observed":
        need(h["observed_elapsed_ms"]>=300000 and h["overall_bps"]>=524288
             and h["recent_bps"]>=524288 and h["max_gap_ms"]<=60000,"false healthy assessment")
    return h


def candidate_counts(frame,ids):
    counts=[0]*len(ids)
    for src in frame.get("sources",[]):
        need(src["node_id"] in ids,"unexpected source")
        counts[ids.index(src["node_id"])]=src["bytes"]
    return counts


def verify_neighbor_warmup(frame,source_id,size):
    sources=frame.get("sources",[])
    need(frame.get("status")=="success" and frame.get("completed")==size
         and frame.get("total")==size and frame.get("peer_bytes")==size
         and frame.get("origin_bytes")==0 and frame.get("reused_bytes")==0
         and len(sources)==1 and sources[0].get("node_id")==source_id
         and sources[0].get("bytes")==size
         and sources[0].get("sampled_route_bytes",{}).get("direct")==size,
         "neighbor did not acquire the complete pinned file from the authorized direct peer")
    return {"peer_bytes":size,"origin_bytes":0,"reused_bytes":0,"route":"direct",
            "source_count":1,"full_hash_verified":True}

def run_case(binary,case,cc,seed):
    nodes=[];proxies=[];tickets=[];ids=[];rx=None;worker=None
    shared=SharedBottleneck(case.shared_rate) if case.shared_rate else None
    upstream=None;warmup=None
    with tempfile.TemporaryDirectory(prefix="burncloud-hostile-owned-") as temp:
        d=Path(temp);model,pin,size=fixture(d)
        result={};done=threading.Event();phase="source-preparation"
        try:
            if case.neighbor_seed:
                phase="neighbor-upstream-preparation"
                upstream=Node(d/"upstream",binary,"direct",cc,upload_cap=8*1024*1024)
                mf=d/"upstream.Modelfile";mf.write_text("FROM "+str(model)+"\n")
                upstream.cli("create","seed","-f",str(mf))
                proof=upstream.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin
                     and proof.get("size")==size,"upstream pin mismatch")
                upstream_ticket=upstream.cli("p2p","share","seed")
                upstream_id=upstream.status()["node_id"]
            for i,profile in enumerate(case.paths):
                phase="source-isolated-readiness"
                src=Node(d/f"source-{i}",binary,"direct",cc);nodes.append(src)
                mf=d/f"source-{i}.Modelfile";mf.write_text("FROM "+str(model)+"\n")
                if upstream:
                    phase="neighbor-verified-p2p-warmup"
                    started=time.monotonic()
                    resp=src.api("/api/p2p/fetch",{"model":"seed","tickets":[upstream_ticket],"stream":False},180)
                    need(resp.get("status")=="success","neighbor acquisition did not finish")
                    warmup=verify_neighbor_warmup(src.status().get("last") or {},upstream_id,size)
                    need(disk_check(src.root,model,pin,size,size,True)==size,"neighbor disk rehash failed")
                    warmup["elapsed_ms"]=int((time.monotonic()-started)*1000)
                    warmup["upstream_upload_cap_bps"]=8*1024*1024
                else:
                    phase="source-import"
                    src.cli("create","seed","-f",str(mf))
                phase="source-content-pin"
                proof=src.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,
                     "source content pin failed")
                phase="source-share"
                own=src.cli("p2p","share","seed");st=src.status()
                need(st.get("sender_congestion_control")==cc,"unexpected source algorithm")
                ids.append(st["node_id"])
                # Generated synthetic local capability only. No real/user ticket
                # input. Preserve authentication and exact content when rewriting.
                phase="source-exact-loopback-validation"
                proxy=HostileProxy(rewrite(own,sha=pin,size=size,allow_loopback_ipv6=True),profile,seed+i,shared=shared)
                proxies.append(proxy)
                tickets.append(rewrite(own,proxy.address,sha=pin,size=size,allow_loopback_ipv6=True))
            if upstream:
                upstream.api("/api/p2p/unshare",{"model":"seed"})
                need(upstream.status().get("shares")==[],"upstream grant not revoked")
                upstream.stop();need(upstream.proc.poll() is not None,"upstream still running")
                warmup["upstream_revoked_and_stopped"]=True
            need(len(set(ids))==len(ids),"duplicate source")
            phase="receiver-readiness"
            rx=Node(d/"receiver",binary,"receive-direct",parallelism=case.parallelism or max(1,len(ids)),download_cap=AGGREGATE_CAP)
            M["BASE"]["B"]["verify_status"](rx.status())
            name="hostile:latest"
            def fetch():
                try:result["response"]=rx.api("/api/p2p/fetch",
                         {"model":name,"tickets":tickets,"stream":False},DURATION+15)
                except Exception:result["failed"]=True
                finally:done.set()
            start=time.monotonic()
            for proxy in proxies:proxy.arm(start)
            worker=threading.Thread(target=fetch,daemon=True);worker.start()
            phase="300-second-observation";samples=[];timelines=[];last={};next_sample=0
            # Observe entire fixed budget even on early safe refusal.
            while time.monotonic()-start<DURATION:
                st=rx.status();f=(st.get("active")or[st.get("last")])[0]
                now=int((time.monotonic()-start)*1000)
                if f:last=f
                raw=last.get("phases",{}).get("peer_payload_observation",{}).get("raw_body_bytes")
                row={"elapsed_ms":now,"peer_bytes":int(last.get("peer_bytes",0)),
                     "origin_bytes":int(last.get("origin_bytes",0)),"raw_peer_bytes":raw,
                     "per_source_verified":candidate_counts(last,ids),"verified_route_health":verified_route_health(last)}
                samples.append(row)
                if now>=next_sample:
                    timelines.append({"elapsed_ms":now,"receiver":row,"sources":[M["sender_counts"](n.status()) for n in nodes]})
                    next_sample=now+10000
                time.sleep(min(1,max(0,DURATION-(time.monotonic()-start))))
            elapsed=int((time.monotonic()-start)*1000)
            st=rx.status();f=(st.get("active")or[st.get("last")])[0]
            if f:last=f
            peer=int(last.get("peer_bytes",0));origin=int(last.get("origin_bytes",0));reused=int(last.get("reused_bytes",0));per=candidate_counts(last,ids)
            need(sum(per)==peer and origin==0 and reused==0,"unexpected source or reused data")
            samples.append({"elapsed_ms":elapsed,"peer_bytes":peer,"origin_bytes":origin,
                 "raw_peer_bytes":last.get("phases",{}).get("peer_payload_observation",{}).get("raw_body_bytes"),"per_source_verified":per,
                 "verified_route_health":verified_route_health(last)})
            full=result.get("response",{}).get("status")=="success" and peer==size
            sender=[M["sender_counts"](n.status()) for n in nodes];timelines.append({"elapsed_ms":elapsed,"receiver":samples[-1],"sources":sender})
            rx.stop();worker.join(5)
            phase="disk-verification";checked=disk_check(rx.root,model,pin,size,peer,full)
            phase="proxy-evidence"
            rows=[]
            for i,profile in enumerate(case.paths):
                proxies[i].stop();r=proxies[i].receipt();out=r["directions"]["source_to_receiver"]
                p=sender[i].get("path")or{}
                # A healthy baseline may deliberately have zero drops. For an
                # actual impaired path require observed drop/rate/outage proof.
                drop_observed=out["loss_drops"]+out["outage_drops"]+out["queue_drops"]>0
                expected_drops=profile.loss_percent>0 or profile.pauses or profile.rates
                proof=(p.get("kind")=="direct_ipv4" and 150<=p.get("rtt_ms",0)<=1500
                       and out["delivered_bytes"]>=per[i] and (not expected_drops or drop_observed))
                if profile.blocked:
                    proof=(peer==0 and r["directions"]["receiver_to_source"]["outage_drops"]>0)
                nodes[i].api("/api/p2p/unshare",{"model":"seed"});need(nodes[i].status().get("shares")==[],"grant not revoked")
                rows.append({"source":i,"profile":profile.__dict__,"verified_peer_bytes":per[i],
                             "proxy_evidence":proof,"proxy":r,"sender":sender[i],"revoked":True})
            first=last.get("phases",{}).get("first_verified_peer_piece_ms")
            valid=all(row["proxy_evidence"] for row in rows)
            shared_receipt=shared.receipt() if shared else None
            if shared_receipt:
                forward=sum(row["proxy"]["directions"]["source_to_receiver"]["delivered_bytes"] for row in rows)
                # Packets admitted but not emitted cannot increase verified goodput.
                valid=valid and forward<=shared_receipt["admitted_bytes"] and forward<=case.shared_rate*(elapsed/1000+1)
            outcome=gate(samples,peer,elapsed,first,origin,checked,valid,full)
            if full:label="invalid-early-completion"
            elif not valid:label="invalid-proxy-evidence"
            elif outcome["pass"]:label="pass-throughput-gate"
            elif not case.expect_progress and peer==0 and done.is_set():label="safe-blocked-not-throughput-pass"
            else:label="fail-throughput-gate"
            return {"scope":"controlled localhost synthetic only; not WAN/GPU/production",
                    "case":case.name,"algorithm":cc,"seed":seed,"duration_target_seconds":DURATION,
                    "binary_sha256":digest(binary),"fixture_bytes":size,"fixture_sha256":pin,
                    "elapsed_ms":elapsed,"status":label,"peer_bytes":peer,"disk_verified_bytes":checked,
                    "origin_bytes":origin,"reused_bytes":reused,"first_verified_ms":first,
                    "full_hash_verified":full,"aggregate_receiver_cap_bps":AGGREGATE_CAP,
                    "neighbor_warmup":warmup,"shared_bottleneck":shared_receipt,"receiver_stream_ceiling":case.parallelism or max(1,len(ids)),
                    "gate":outcome,"sources":rows,"samples":samples,"timeline":timelines}
        except Exception as e:
            # No runtime exception text or synthetic capability in report.
            print(f"hostile matrix case failed at {phase} ({type(e).__name__})",flush=True)
            raise
        finally:
            if upstream and upstream.proc.poll() is None:
                try:upstream.api("/api/p2p/unshare",{"model":"seed"})
                except Exception:pass
                upstream.stop()
            if rx:rx.stop()
            if worker:worker.join(5)
            for proxy in proxies:
                if proxy.thread.is_alive():proxy.stop()
            for n in nodes:
                if n.proc.poll() is None:
                    try:n.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                n.stop()


def self_test():
    from hostile_network_profiles import Profile
    need(FIXTURE_PIECES*PIECE>AGGREGATE_CAP*DURATION,"fixture not long enough")
    p=Profile(300,10,pauses=((55,130),),rates=((60,180,128*1024),),variable_delays=((60,180,400),))
    need(p.pause(75) and not p.pause(131) and p.rate(70)==128*1024 and p.rtt(70)==400,"profile control")
    good=[{"elapsed_ms":i*1000,"peer_bytes":i*600000} for i in range(301)]
    need(gate(good,180000000,300000,1000,0,180000000,True,False)["pass"],"positive gate")
    need(not gate(good,180000000,299999,1000,0,180000000,True,False)["pass"],"short test accepted")
    need(not gate(good,180000000,300000,1000,1,180000000,True,False)["pass"],"origin accepted")
    need(not gate(good,180000000,300000,1000,0,180000000,False,False)["pass"],"unproven proxy accepted")
    need(not gate(good,180000000,300000,1000,0,179999999,True,False)["pass"],"disk mismatch accepted")
    slow=[{"elapsed_ms":i*1000,"peer_bytes":min(i,180)*1000000+max(0,i-180)*30000} for i in range(301)]
    need(not gate(slow,183600000,300000,1000,0,183600000,True,False)["pass"],"frontloaded stall accepted")
    stalled=[{"elapsed_ms":i*1000,"peer_bytes":(i-min(max(i-100,0),75))*900000} for i in range(301)]
    need(not gate(stalled,202500000,300000,1000,0,202500000,True,False)["pass"],"outage accepted")
    shared=SharedBottleneck(1024*1024)
    a=shared.reserve(0,0.105,1024);b=shared.reserve(0,0.105,1024)
    need(a is not None and b>a and abs((b-a)-1024/(1024*1024))<1e-9,"shared serialization")
    need(shared.reserve(0,3,1024) is None and shared.receipt()["queue_drops"]==1,"shared queue bound")
    need(shared.receipt()["admitted_bytes"]==2048,"shared accounting")
    warm={"status":"success","completed":PIECE,"total":PIECE,"peer_bytes":PIECE,
          "origin_bytes":0,"reused_bytes":0,"sources":[{"node_id":"synthetic-upstream","bytes":PIECE,
          "sampled_route_bytes":{"direct":PIECE}}]}
    need(verify_neighbor_warmup(warm,"synthetic-upstream",PIECE)["full_hash_verified"],"neighbor provenance")
    for change in ({"origin_bytes":1},{"reused_bytes":1},{"sources":[]},{"status":"interrupted"}):
        try:verify_neighbor_warmup(dict(warm,**change),"synthetic-upstream",PIECE)
        except ValueError:pass
        else:raise ValueError("unverified neighbor accepted")
    import random
    rng=random.Random(3060)
    early=Profile(400,15,"burst");ongoing=Profile(400,15,"burst",burst_offset=50)
    need(all(early.loss(n,rng) for n in range(1,14)),"startup burst control")
    need(not any(ongoing.loss(n,rng) for n in range(1,51)),"handshake grace must deliver")
    need(sum(ongoing.loss(n,rng) for n in range(1,101))==15,"ongoing burst ratio")
    health={"observed_elapsed_ms":300000,"recent_window_ms":120000,"peer_bytes":10,
            "recent_peer_bytes":4,"overall_bps":0,"recent_bps":0,"current_gap_ms":100,
            "max_gap_ms":500,"assessment":"low-goodput","recent_sampled_route_bytes":{"direct":4,"relay":0,"unknown":0}}
    need(verified_route_health({"peer_bytes":10,"verified_route_health":health})==health,"valid health rejected")
    need(verified_route_health({"peer_bytes":10}) is None,"legacy optional health")
    for bad in (dict(health,peer_bytes=11),dict(health,recent_peer_bytes=11),
                dict(health,assessment="healthy-observed")):
        try:verified_route_health({"peer_bytes":10,"verified_route_health":bad})
        except ValueError:pass
        else:raise ValueError("invalid health accepted")
    print("25 offline hostile matrix, shared queue, neighbor, burst and health controls passed")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--list",action="store_true");p.add_argument("--self-test",action="store_true")
    p.add_argument("--case");p.add_argument("--binary",type=Path);p.add_argument("--binary-sha256")
    p.add_argument("--report",type=Path);p.add_argument("--cc",choices=("cubic","bbr3"),default="bbr3")
    p.add_argument("--seed",type=int,default=3060)
    a=p.parse_args()
    if a.list:
        print(json.dumps({"direct_cases":{k:{"paths":[p.__dict__ for p in v.paths],"shared_rate":v.shared_rate,"parallelism":v.parallelism} for k,v in SCENARIOS.items()},
                          "requires_separate_fixture":PENDING,"duration_seconds":DURATION},indent=2));return
    if a.self_test:self_test();return
    need(a.case in SCENARIOS,"case not implemented; use --list for pending owned fixtures")
    need(a.binary is not None and a.report is not None and a.binary_sha256 is not None,"explicit binary pin and output required")
    binary=a.binary.resolve(strict=True)
    need(re.fullmatch("[0-9a-f]{64}",a.binary_sha256) and digest(binary)==a.binary_sha256,"binary mismatch")
    r=run_case(binary,SCENARIOS[a.case],a.cc,a.seed)
    with a.report.open("x") as f:json.dump(r,f,indent=2)
    print(json.dumps({k:v for k,v in r.items() if k not in ("samples","timeline","sources")},indent=2))
    need(r["status"] not in ("invalid-early-completion","invalid-proxy-evidence"),"invalid experimental measurement")

if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("hostile matrix failed: "+type(e).__name__) from None
