#!/usr/bin/env python3
"""A new causal fixture: two independently impaired UDP classes in an owned netns.

Only synthetic peer grants created in this process are inspected to classify
loopback UDP endpoints. Never accept external tickets, hosts, relays or devices.
This is not physical path independence, WAN, GPU or release acceptance.
"""
import argparse
import base64
import json
import os
from pathlib import Path as P
import pwd
import re
import stat
import runpy
import subprocess
import tempfile
import threading
import time

L=runpy.run_path(str(P(__file__).with_name("test-wan-long-congestion.py")))
Node,M,disk_check,digest=(L[k] for k in ("Node","M","disk_check","digest"))
fixture,independent_index,atomic_json=(L[k] for k in ("fixture","independent_index","atomic_json"))
candidate_counts,verified_route_health=(L[k] for k in ("candidate_counts","verified_route_health"))
phase_metrics,rolling_verified_gate,config_loss,need=(L[k] for k in ("phase_metrics","rolling_verified_gate","config_loss","need"))
PIECE,AGGREGATE_CAP,gate=(L[k] for k in ("PIECE","AGGREGATE_CAP","gate"))
PHASES=(("initial",(.77,.77),305),("a-blackout",(100,.77),42),
        ("a-degraded",(6,.77),305),("b-blackout",(.77,100),42),
        ("recovery",(.77,.77),305))
DURATION=sum(s for _,_,s in PHASES)
HANDLES=("30:","40:")
CLASSES=("1:3","1:4")
FALLBACK="20:"

def owned_ports(ticket):
    """Only after legacy synthetic ticket identity/table validation in child."""
    need(ticket.startswith("burncloud1_"),"synthetic legacy ticket required")
    b=ticket.split("_",1)[1]
    obj=json.loads(base64.urlsafe_b64decode(b+"="*(-len(b)%4)))
    out={}
    for x in obj["addr"]["addrs"]:
        address=x["Ip"]
        v4=re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})",address)
        v6=re.fullmatch(r"\[::1\]:([0-9]{1,5})",address)
        need(bool(v4 or v6),"non-loopback source refused")
        k="ip" if v4 else "ipv6";v=(v4 or v6).group(1)
        need(k not in out,"duplicate source family")
        out[k]=int(v)
    validate_port_row(out)
    return out

def validate_port_row(row):
    need(type(row) is dict and set(row) in ({"ip"},{"ip","ipv6"}),"invalid synthetic source port row")
    need(all(type(v) is int and 1<=v<=65535 for v in row.values()),"invalid synthetic port")

def validate_ports(rows):
    need(type(rows) is list and len(rows)==2,"two owned endpoints required")
    for r in rows:validate_port_row(r)
    for k in set(rows[0])&set(rows[1]):
        need(rows[0][k]!=rows[1][k],"ambiguous same-family endpoint")
    return rows

def filter_specs(rows):
    validate_ports(rows)
    out=[]
    for slot,row in enumerate(rows):
        for family,port in sorted(row.items()):
            for direction in ("src_port","dst_port"):
                out.append({"slot":slot,"family":family,"direction":direction,"port":port,
                            "priority":10+len(out),"classid":CLASSES[slot]})
    return out

def assert_loopback_only():
    links=json.loads(subprocess.check_output(["ip","-j","link","show"]))
    need([l["ifname"] for l in links]==["lo"],"refuse non-isolated network namespace")

def tc(*args):
    subprocess.run(["tc",*args],check=True,timeout=10)

def netems():
    assert_loopback_only()
    rows=json.loads(subprocess.check_output(["tc","-s","-j","qdisc","show","dev","lo"],timeout=10))
    out={x["handle"]:x for x in rows if x.get("kind")=="netem" and x.get("handle") in (*HANDLES,FALLBACK)}
    need(set(out)==set((*HANDLES,FALLBACK)),"private path queues absent")
    return [out[k] for k in HANDLES],out[FALLBACK]

def qdiff(b,c,k):
    need(type(b.get(k)) is int and type(c.get(k)) is int and 0<=b[k]<=c[k],"discontinuous queue counter")
    return c[k]-b[k]

def install_filters(rows):
    specs=filter_specs(rows)
    for s in specs:
        tc("filter","add","dev","lo","parent","1:","protocol",s["family"],"prio",str(s["priority"]),
           "flower","ip_proto","udp",s["direction"],str(s["port"]),"classid",s["classid"])
    actual=json.loads(subprocess.check_output(["tc","-j","filter","show","dev","lo","parent","1:"],timeout=10))
    observed=[x for x in actual if x.get("options",{}).get("classid") in CLASSES]
    expected={(s["priority"],s["family"],s["classid"]) for s in specs}
    found={(x["pref"],x["protocol"],x["options"]["classid"]) for x in observed}
    need(found==expected and len(observed)==len(specs),"private UDP classifier proof missing")
    for s in specs:
        o=next(x["options"] for x in observed if x["pref"]==s["priority"])
        keys=o.get("keys",{})
        need(keys.get("ip_proto")=="udp" and str(keys.get(s["direction"]))==str(s["port"]),"private UDP selector differs")
    return specs,actual

def evaluate_intervals(intervals,report):
    wire=0;all_covered=True;all_healthy=True;fallback_forwarded=0
    for p in intervals:
        p.update(phase_metrics(report["samples"],report["timeline"],p["begin_ms"],p["end_ms"]))
        verified=p["per_source_verified_delta"]
        need(verified is not None and len(verified)==2,"source-specific phase evidence absent")
        path_rows=[]
        for i,(b,c,loss) in enumerate(zip(p["before"],p["after"],p["configured_loss_percent"])):
            drops=qdiff(b,c,"drops");packets=qdiff(b,c,"packets");n=qdiff(b,c,"bytes")
            live=p["sender_per_source"][i]
            exercised=(drops>0 if loss==100 else packets>0 and drops>0 and n>0)
            healthy_proven=(verified[i]>0 and live["active_samples"]>0 and live["median_rtt_ms"] is not None and live["median_rtt_ms"]>=140) if loss<=.77 else None
            if healthy_proven is not None:all_healthy=all_healthy and healthy_proven
            all_covered=all_covered and exercised
            wire+=n
            path_rows.append({"slot":i,"loss_percent":loss,"drops":drops,"packets":packets,
                              "wire_bytes":n,"verified_bytes":verified[i],"exercised":exercised,"healthy_path_contributed":healthy_proven})
        fallback_forwarded+=qdiff(p["fallback_before"],p["fallback_after"],"packets")
        p["path_evidence"]=path_rows
    return {"coverage_all_phases":all_covered and wire>=report["peer_bytes"] and fallback_forwarded==0,
            "all_healthy_paths_contributed":all_healthy,"observed_netem_bytes":wire,
            "unclassified_udp_forwarded_packets":fallback_forwarded}

def child(a):
    need(os.geteuid() != 0, "Node must be unprivileged")
    assert_loopback_only()
    binary = a.binary.resolve(strict=True)
    need(digest(binary) == a.binary_sha256, "candidate pin mismatch")
    with tempfile.TemporaryDirectory(prefix="burncloud-long-cc-owned-") as tmp:
        root = P(tmp)
        model, pin, size = fixture(root,2)
        need(size>AGGREGATE_CAP*DURATION,"fixture can finish before planned window")
        piece_bytes=PIECE
        table_pin=independent_index(model,piece_bytes)
        srcs=[];ids=[];tickets=[];ports=[]
        rx = worker = None
        result = {}
        try:
            for i in range(2):
                src=Node(root/f"source-{i}",binary,"direct",a.cc,upload_cap=AGGREGATE_CAP//2)
                srcs.append(src)
                mf=root/f"Modelfile-{i}"
                mf.write_text("FROM "+str(model)+"\n")
                src.cli("create","seed","-f",str(mf))
                proof=src.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,"source content mismatch")
                ticket=src.cli("p2p","share","seed")
                M["rewrite"](ticket,sha=pin,size=size,allow_loopback_ipv6=True,expected_index=table_pin)
                ports.append(owned_ports(ticket))
                tickets.append(ticket)
                st=src.status()
                need(st.get("sender_congestion_control")==a.cc and st.get("upload_limit_bps")==AGGREGATE_CAP//2 and st.get("source_piece_bytes",PIECE)==piece_bytes,"sender algorithm/cap/layout mismatch")
                ids.append(st["node_id"])
            need(len(set(ids))==2,"source identities not distinct")
            rx = Node(root/"receiver", binary, "receive-direct", parallelism=a.parallel,
                      download_cap=AGGREGATE_CAP)
            M["BASE"]["B"]["verify_status"](rx.status())
            def fetch():
                try:
                    result["response"] = rx.api("/api/p2p/fetch",
                        {"model":"long-cc:latest","tickets":tickets,"stream":False,"expected_digest":"sha256:"+pin,"expected_bytes":size}, DURATION+20)
                except Exception:
                    result["failed"] = True
            validate_ports(ports)
            atomic_json(a.output/"owned-ports.json",ports)
            deadline=time.monotonic()+60
            while not (a.output/"paths-ready.json").exists():
                need(time.monotonic()<deadline,"private path supervisor not ready")
                time.sleep(.05)
            need(json.loads((a.output/"paths-ready.json").read_text())=={"configured":True,"paths":2},"invalid path readiness")
            start_ns = time.monotonic_ns()
            atomic_json(a.output/"start.json", {"monotonic_ns":start_ns})
            worker = threading.Thread(target=fetch, daemon=True)
            worker.start()
            samples, timeline, last = [], [], {}
            next_sample = 0
            def sample():
                nonlocal last
                st = rx.status()
                frame = (st.get("active") or [st.get("last")])[0]
                if frame:
                    last = frame
                now = (time.monotonic_ns()-start_ns)//1_000_000
                raw=last.get("phases",{}).get("peer_payload_observation",{})
                return {"elapsed_ms":now,"peer_bytes":int(last.get("peer_bytes",0)),
                        "raw_body_bytes":raw.get("raw_body_bytes"),"last_payload_ms":raw.get("last_payload_ms"),
                        "body_deadlines":raw.get("body_deadlines"),
                        "origin_bytes":int(last.get("origin_bytes",0)),
                        "per_source_verified":candidate_counts(last,ids),
                        "verified_route_health":verified_route_health(last),
                        "retries":last.get("retries",0),
                        "active_requests":int(last.get("phases",{}).get("peer_payload_observation",{}).get("active_piece_requests",0)),
                        "peak_requests":int(last.get("phases",{}).get("peer_payload_observation",{}).get("peak_piece_requests_per_source",0))}
            # Even after a terminal receiver failure, observe the complete
            # window. Do not initiate any new transfer or conceal failure.
            while (time.monotonic_ns()-start_ns) < DURATION*1_000_000_000:
                row = sample()
                samples.append(row)
                if row["elapsed_ms"] >= next_sample:
                    timeline.append({"elapsed_ms":row["elapsed_ms"],
                                     "senders":[M["sender_counts"](src.status()) for src in srcs]})
                    next_sample = row["elapsed_ms"] + 5000
                time.sleep(min(1,max(0,DURATION-(time.monotonic_ns()-start_ns)/1e9)))
            row = sample()
            samples.append(row)
            timeline.append({"elapsed_ms":row["elapsed_ms"],"senders":[M["sender_counts"](src.status()) for src in srcs]})
            peer, origin, elapsed = row["peer_bytes"], row["origin_bytes"], row["elapsed_ms"]
            need(sum(row["per_source_verified"]) == peer and origin == 0 and last.get("reused_bytes",0)==0,
                 "non-peer byte accounting")
            routes = {k:sum(s.get("sampled_route_bytes",{}).get(k,0) for s in last.get("sources",[]))
                      for k in ("direct","relay","unknown")}
            need(routes == {"direct":peer,"relay":0,"unknown":0}, "non-direct route")
            full = result.get("response",{}).get("status")=="success" and peer==size
            need(not full and elapsed>=DURATION*1000, "short observation or early complete")
            live = worker.is_alive()
            rx.stop()
            worker.join(5)
            checked = disk_check(rx.root, model, pin, size, peer, full)
            for src in srcs:
                src.api("/api/p2p/unshare",{"model":"seed"})
                need(src.status().get("shares")==[],"grant not revoked")
            first = last.get("phases",{}).get("first_verified_peer_piece_ms")
            atomic_json(a.output/"receiver.json", {
                "scope":f"{DURATION}s controlled distinct private netem classes; not physical path diversity, WAN or GPU",
                "profile":"diverse-asymmetric","piece_bytes":piece_bytes,"piece_table_sha256":table_pin,"source_count":2,"source_upload_cap_bps":AGGREGATE_CAP//2,
                "aggregate_upload_cap_bps":AGGREGATE_CAP,"distinct_source_identities":len(set(ids))==2,
                "per_source_verified":row["per_source_verified"],
                "topology_scope":"separate source identities and QUIC connections, distinct private netem classes; same loopback device, not physical path diversity",
                "algorithm":a.cc,"receiver_parallelism_ceiling":a.parallel,"binary_sha256":digest(binary),
                "fixture_sha256":pin,"fixture_bytes":size,"elapsed_ms":elapsed,
                "peer_bytes":peer,"origin_bytes":origin,"reused_bytes":0,"routes":routes,
                "first_verified_ms":first,"disk_verified_bytes":checked,"full_hash_verified":False,
                "receiver_terminal_result":last.get("status"),"retries":row["retries"],
                "transfer_live_at_observation_end":live,
                "grant_revoked":True,"samples":samples,"timeline":timeline})
        finally:
            if rx:rx.stop()
            if worker:worker.join(5)
            for src in srcs:
                if src.proc.poll() is None:
                    try:src.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                src.stop()


def supervisor(a):
    need(os.geteuid()==0 and a.owner and pwd.getpwnam(a.owner).pw_uid!=0,"isolated supervisor needs nonroot owner")
    assert_loopback_only()
    initial,fall=netems()
    need(all(config_loss(x,.77) for x in initial),"initial path configuration mismatches")
    need(fall.get("options",{}).get("loss-random",{}).get("loss")==1,"unclassified UDP must be dropped")
    cmd=["runuser","-u",a.owner,"--","python3",str(P(__file__).resolve()),"--child",
         "--binary",str(a.binary),"--binary-sha256",a.binary_sha256,"--cc",a.cc,"--parallel",str(a.parallel),
         "--output",str(a.output)]
    proc=subprocess.Popen(cmd);intervals=[]
    def wait_for(name,seconds):
        p=a.output/name;deadline=time.monotonic()+seconds
        while not p.exists():
            need(proc.poll() is None and time.monotonic()<deadline,"isolated child startup failed")
            time.sleep(.05)
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=4096,"invalid child readiness file")
            raw=os.read(fd,4097)
            need(len(raw)==st.st_size,"changed child readiness file")
            return json.loads(raw)
        finally:os.close(fd)
    try:
        specs,filters=install_filters(wait_for("owned-ports.json",180))
        atomic_json(a.output/"filters.json",{"classification":specs,"raw":filters,
                    "scope":"synthetic private loopback UDP selectors; no source identity or grants"})
        atomic_json(a.output/"paths-ready.json",{"configured":True,"paths":2})
        start=wait_for("start.json",15)["monotonic_ns"]
        need(type(start) is int and abs(time.monotonic_ns()-start)<5_000_000_000,"invalid start marker")
        elapsed=0
        # Prevent a phase transition race from losing the final sample: child
        # observes the full planned window, supervisor samples both classes.
        for i,(name,losses,seconds) in enumerate(PHASES):
            if i:
                for slot,loss in enumerate(losses):
                    tc("qdisc","change","dev","lo","parent",CLASSES[slot],"handle",HANDLES[slot],
                       "netem","limit","20000","delay","87500us","loss",f"{loss}%")
            begin=(time.monotonic_ns()-start)//1_000_000
            before,fb=netems()
            need(all(config_loss(x,loss) for x,loss in zip(before,losses)),"path loss mismatch")
            elapsed+=seconds;target=start+elapsed*1_000_000_000
            while time.monotonic_ns()<target:
                need(proc.poll() is None,"child exited during full observation")
                time.sleep(min(.2,max(0,(target-time.monotonic_ns())/1e9)))
            after,fa=netems();end=(time.monotonic_ns()-start)//1_000_000
            need(all(config_loss(x,loss) for x,loss in zip(after,losses)) and end-begin>=(40 if "blackout" in name else 300)*1000,"path duration/config mismatch")
            intervals.append({"phase":name,"configured_loss_percent":list(losses),"begin_ms":begin,"end_ms":end,
                              "before":before,"after":after,"fallback_before":fb,"fallback_after":fa})
        need(proc.wait(timeout=90)==0,"unprivileged measurement failed")
        r=json.loads((a.output/"receiver.json").read_text())
        need(r["binary_sha256"]==a.binary_sha256 and r["algorithm"]==a.cc and r["source_count"]==2 and
             r["piece_bytes"]==PIECE and r["elapsed_ms"]>=DURATION*1000 and r["distinct_source_identities"] and r["grant_revoked"],
             "candidate/duration/revocation mismatch")
        need(r["origin_bytes"]==r["reused_bytes"]==0 and r["routes"]=={"direct":r["peer_bytes"],"relay":0,"unknown":0} and
             r["disk_verified_bytes"]>=r["peer_bytes"] and sum(r["per_source_verified"])==r["peer_bytes"],"strict byte accounting mismatch")
        r["phases"]=intervals
        r.update(evaluate_intervals(intervals,r))
        r["rolling_verified_gate"]=rolling_verified_gate(r["samples"])
        r["gate"]=gate(r["samples"],r["peer_bytes"],r["elapsed_ms"],r["first_verified_ms"],r["origin_bytes"],
                       r["disk_verified_bytes"],r["coverage_all_phases"],False)
        r["gate"]["pass"]=r["gate"]["pass"] and r["elapsed_ms"]>=DURATION*1000 and r["transfer_live_at_observation_end"] and r["all_healthy_paths_contributed"] and r["rolling_verified_gate"]["pass"]
        r["result"]="measured"
        r["topology_scope"]="distinct controlled netem classes by exact synthetic source UDP port; same physical loopback, not WAN or independent uplinks"
        atomic_json(a.output/"result.json",r)
        print(json.dumps({"result":r["result"],"gate":r["gate"],"rolling":r["rolling_verified_gate"],"coverage":r["coverage_all_phases"],"healthy":r["all_healthy_paths_contributed"]}))
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=20)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()

def self_test():
    def reject(f):
        try:f()
        except (ValueError,KeyError,TypeError):return
        raise ValueError("bad control accepted")
    good=[{"ip":30001,"ipv6":31001},{"ip":30002,"ipv6":31002}]
    specs=filter_specs(good)
    need(len(specs)==8 and len({(s["priority"],s["family"],s["classid"]) for s in specs})==8,"classifier width")
    need({s["classid"] for s in specs if s["slot"]==0}=={"1:3"} and {s["classid"] for s in specs if s["slot"]==1}=={"1:4"},"path isolation")
    reject(lambda:filter_specs([{"ip":30001},{"ip":30001}]))
    reject(lambda:filter_specs([{"ip":True},{"ip":30002}]))
    reject(lambda:filter_specs([{"ip":-1},{"ip":30002}]))
    reject(lambda:filter_specs([{"ip":30001,"tcp":1},{"ip":30002}]))
    reject(lambda:qdiff({"bytes":10},{"bytes":9},"bytes"))
    need(qdiff({"bytes":10},{"bytes":15},"bytes")==5,"counter delta")
    need(sum(s for _,_,s in PHASES)==999 and all(any(x<=.77 for x in loss) for _,loss,_ in PHASES),"one healthy path per phase")
    need(all(any(loss[i]==100 for _,loss,_ in PHASES) for i in range(2)),"both exclusive outages")
    print("10 diverse-path offline controls passed")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true");p.add_argument("--child",action="store_true")
    p.add_argument("--owner");p.add_argument("--binary",type=P);p.add_argument("--binary-sha256")
    p.add_argument("--cc",choices=("bbr3",),default="bbr3");p.add_argument("--parallel",type=int,choices=(2,),default=2)
    p.add_argument("--output",type=P)
    a=p.parse_args()
    if a.self_test:self_test();return
    need(a.binary and a.binary_sha256 and a.output and a.output.is_dir(), "exact private fixture required")
    if a.child:child(a)
    else:supervisor(a)

if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("diverse-path fixture failed: "+type(e).__name__) from None
