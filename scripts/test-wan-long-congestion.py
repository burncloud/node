#!/usr/bin/env python3
"""Long evolving-loss / interrupted-link comparator in a disposable namespace.

One pinned executable, one synthetic source, no public route or user data.
The root supervisor only changes private netem; both Node processes run as
the unprivileged CI owner. An acceptance miss is reported, not hidden.
"""
import argparse
import base64
import bisect
import hashlib
import json
import os
import pathlib
import pwd
import runpy
import shutil
import statistics
import struct
import subprocess
import tempfile
import threading
import time

P = pathlib.Path
H = runpy.run_path(str(P(__file__).with_name("test-wan-hostile-matrix.py")))
K = runpy.run_path(str(P(__file__).with_name("test-wan-kernel-congestion.py")))
Node, M, disk_check, digest = H["Node"], H["M"], H["disk_check"], H["digest"]
candidate_counts, verified_route_health = H["candidate_counts"], H["verified_route_health"]
netem = K["netem"]
from hostile_network_profiles import PIECE, AGGREGATE_CAP, gate

LOSS_PHASES = (("initial", 0.77, 305), ("degraded", 6.0, 305), ("recovery", 0.77, 305))
OUTAGE_PHASES = (("initial", 0.77, 305), ("blackout", 100.0, 42),
                 ("degraded", 6.0, 305), ("recovery", 0.77, 305))
PHASES = LOSS_PHASES
DURATION = sum(s for _, _, s in PHASES)

def select_profile(profile):
    global PHASES, DURATION
    PHASES = OUTAGE_PHASES if profile == "outage" else LOSS_PHASES
    DURATION = sum(s for _, _, s in PHASES)
RTT = 175
PIECES = 512


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def fixture(root, source_count=1):
    p = root / "synthetic-2g.gguf"
    def txt(s):
        b = s.encode()
        return struct.pack("<Q", len(b)) + b
    v = b"GGUF" + struct.pack("<IQQ", 3, 1, 1)
    v += txt("general.architecture") + struct.pack("<I", 8) + txt("llama")
    v += txt("test.weight") + struct.pack("<IQIQ", 1, PIECES * PIECE // 4, 0, 0)
    v += b"\0" * ((-len(v)) % 32)
    need(shutil.disk_usage(root).free >= (9+2*(source_count-1)) * 1024**3, "insufficient isolated fixture disk")
    with p.open("xb") as f:
        f.write(v)
        for j in range(PIECES):
            f.write(bytes([j % 251 + 1]) * PIECE)
    need(p.stat().st_size > AGGREGATE_CAP * DURATION, "fixture could finish early")
    return p, digest(p), p.stat().st_size


def atomic_json(path, value):
    tmp = path.with_suffix(".tmp")
    with tmp.open("x") as f:
        json.dump(value, f, indent=2)
    tmp.replace(path)


def raw_payload_interval(rows):
    """Report sampled raw progress over the actual verified gap, never count it as proof."""
    if len(rows)<2 or any(r.get("raw_body_bytes") is None for r in rows):
        return {"observation":"unavailable","raw_body_delta":None,"retry_delta":None,
                "body_deadline_delta":None,"raw_progress_while_unverified":None}
    keys=("raw_body_bytes","retries","body_deadlines")
    if any(r.get(k) is None for r in rows for k in keys) or any(
            a[k]>b[k] for a,b in zip(rows,rows[1:]) for k in keys):
        return {"observation":"discontinuous","raw_body_delta":None,"retry_delta":None,
                "body_deadline_delta":None,"raw_progress_while_unverified":None}
    raw=rows[-1]["raw_body_bytes"]-rows[0]["raw_body_bytes"]
    # The ending sample can include the verified piece itself. The interior
    # alone proves raw progress before the subsequent verified sample.
    interior=max(0,rows[-2]["raw_body_bytes"]-rows[0]["raw_body_bytes"])
    return {"observation":"sampled","raw_body_delta":raw,
            "retry_delta":rows[-1]["retries"]-rows[0]["retries"],
            "body_deadline_delta":rows[-1]["body_deadlines"]-rows[0]["body_deadlines"],
            "raw_progress_while_unverified":interior}


def longest_verified_gap(rows):
    if not rows:
        return None
    boundaries=[0]+[i for i in range(1,len(rows)) if rows[i]["peer_bytes"]>rows[i-1]["peer_bytes"]]
    if boundaries[-1]!=len(rows)-1:
        boundaries.append(len(rows)-1)
    if len(boundaries)<2:
        return None
    a,b=max(zip(boundaries,boundaries[1:]),key=lambda x:rows[x[1]]["elapsed_ms"]-rows[x[0]]["elapsed_ms"])
    span=rows[a:b+1]
    return {"begin_ms":span[0]["elapsed_ms"],"end_ms":span[-1]["elapsed_ms"],
            "gap_ms":span[-1]["elapsed_ms"]-span[0]["elapsed_ms"],
            **raw_payload_interval(span)}


def phase_metrics(samples, timeline, begin, end):
    # Choose actual samples at or before each boundary, preserving their
    # elapsed timestamps. No interpolation of newly verified piece bytes.
    a = max((s for s in samples if s["elapsed_ms"] <= begin), key=lambda s:s["elapsed_ms"], default=samples[0])
    b = max((s for s in samples if s["elapsed_ms"] <= end), key=lambda s:s["elapsed_ms"], default=a)
    delta = b["elapsed_ms"] - a["elapsed_ms"]
    peer = b["peer_bytes"] - a["peer_bytes"]
    need(delta > 0 and peer >= 0, "invalid phase interval")
    phase_rows=[x for x in samples if a["elapsed_ms"]<=x["elapsed_ms"]<=b["elapsed_ms"]]
    progress=[a["elapsed_ms"]]+[r["elapsed_ms"] for i,r in enumerate(phase_rows) if i and r["peer_bytes"]>phase_rows[i-1]["peer_bytes"]]+[b["elapsed_ms"]]
    gap=max(y-x for x,y in zip(progress,progress[1:]))
    ts = [t for t in timeline if begin <= t["elapsed_ms"] <= end]
    groups = [t.get("senders",[t.get("sender")]) for t in ts]
    width=len(groups[0]) if groups else 0
    need(all(len(g)==width and all(isinstance(x,dict) for x in g) for g in groups),"sender sample width changed")
    rows = [x for g in groups for x in g]
    per_source=[]
    for i in range(width):
        own=[g[i] for g in groups]
        live=[x["path"] for x in own if x.get("path_scope")=="active-payload" and x.get("path")]
        ack=[x["transport_acked_body_bytes"] for x in own]
        delta_ack=ack[-1]-ack[0] if len(ack)>=2 and all(x<=y for x,y in zip(ack,ack[1:])) else None
        per_source.append({"slot":i,"active_samples":len(live),"ack_delta":delta_ack,
                           "median_cwnd_bytes":statistics.median(x["cwnd_bytes"] for x in live) if live else None,
                           "median_rtt_ms":statistics.median(x["rtt_ms"] for x in live) if live else None})
    # Only an unambiguous live payload connection can substantiate phase
    # congestion metrics; closed-session snapshots remain cumulative history.
    paths = [s["path"] for s in rows if s.get("path") and s.get("path_scope")=="active-payload"]
    path_attempts={(i,x["path_attempt"]) for g in groups for i,x in enumerate(g) if x.get("path_scope")=="active-payload" and x.get("path")}
    scopes={}
    for s in rows:
        scope=s.get("path_scope","unavailable");scopes[scope]=scopes.get(scope,0)+1
    # Sum only individually continuous source counters, not alternating rows.
    ack=sum(x["ack_delta"] for x in per_source) if per_source and all(x["ack_delta"] is not None for x in per_source) else None
    per_verified=None
    if "per_source_verified" in a and "per_source_verified" in b:
        need(len(a["per_source_verified"])==len(b["per_source_verified"]),"receiver source width changed")
        per_verified=[y-x for x,y in zip(a["per_source_verified"],b["per_source_verified"])]
        need(all(x>=0 for x in per_verified) and sum(per_verified)==peer,"per-source phase accounting mismatch")
    return {"sample_start_ms":a["elapsed_ms"],"sample_end_ms":b["elapsed_ms"],"per_source_verified_delta":per_verified,
            "peer_bytes":peer,"verified_bps":round(peer*1000/delta),"sampled_max_gap_ms":gap,"longest_verified_gap_payload":longest_verified_gap(phase_rows),
            "sender_ack_delta_observed":ack,"sender_per_source":per_source,
            "sender_path_samples":len(paths),"sender_active_path_attempts":len(path_attempts),"sender_path_scope_counts":scopes,
            "median_cwnd_bytes":statistics.median([p["cwnd_bytes"] for p in paths]) if paths else None,
            "median_rtt_ms":statistics.median([p["rtt_ms"] for p in paths]) if paths else None}


def independent_index(path, piece_bytes):
    sha=hashlib.sha256()
    with path.open("rb") as f:
        while True:
            data=f.read(piece_bytes)
            if not data:break
            sha.update(hashlib.sha256(data).digest())
    return sha.hexdigest()


def check_small_piece_disk(root, source, pin, size, peer, table_pin):
    base=root/"models"/"blobs"/("sha256-"+pin)
    part=base.with_suffix(".swarm.part")
    bitmap=base.with_suffix(".swarm-v2-1m-"+table_pin+".map")
    if peer==0 and not bitmap.exists():return 0
    need(part.is_file() and bitmap.is_file(),"missing v2 checkpoint")
    unit=1<<20;bits=bitmap.read_bytes()
    need(len(bits)==(size+unit-1)//unit and set(bits)<={0,1},"invalid v2 bitmap")
    checked=0
    with source.open("rb") as good,part.open("rb") as rx:
        for i,bit in enumerate(bits):
            if bit:
                off=i*unit;n=min(unit,size-off);good.seek(off);rx.seek(off)
                truth=good.read(n);actual=rx.read(n)
                need(len(truth)==len(actual)==n and hashlib.sha256(truth).digest()==hashlib.sha256(actual).digest(),
                     "persisted v2 piece differs from original")
                checked+=n
    need(checked>=peer,"sample exceeds independently rehashed disk")
    return checked


def rolling_verified_gate(samples):
    times=[s["elapsed_ms"] for s in samples];rows=[]
    need(len(times)>=2 and all(a<b for a,b in zip(times,times[1:])),"invalid rolling sample clock")
    need(all(a["peer_bytes"]<=b["peer_bytes"] for a,b in zip(samples,samples[1:])),"non-monotonic verified bytes")
    max_gap=max(b-a for a,b in zip(times,times[1:]))
    missing=0
    for row in samples:
        target=row["elapsed_ms"]-120000
        if target<times[0]:continue
        i=bisect.bisect_right(times,target)-1
        prev=samples[i];span=row["elapsed_ms"]-prev["elapsed_ms"]
        if not 120000<=span<=150000:
            missing+=1;continue
        rows.append(((row["peer_bytes"]-prev["peer_bytes"])*1000//span,prev["elapsed_ms"],row["elapsed_ms"]))
    worst=min(rows) if rows else None
    return {"minimum_bps":worst[0] if worst else None,"begin_ms":worst[1] if worst else None,
            "end_ms":worst[2] if worst else None,"windows":len(rows),"missing":missing,
            "maximum_sample_gap_ms":max_gap,"pass":bool(worst and worst[0]>=524288 and missing==0 and max_gap<=30000)}


def child(a):
    need(os.geteuid() != 0, "Node must be unprivileged")
    netem()
    binary = a.binary.resolve(strict=True)
    need(digest(binary) == a.binary_sha256, "candidate pin mismatch")
    with tempfile.TemporaryDirectory(prefix="burncloud-long-cc-owned-") as tmp:
        root = P(tmp)
        model, pin, size = fixture(root,a.sources)
        piece_bytes=(1<<20) if a.small_pieces else PIECE
        table_pin=independent_index(model,piece_bytes)
        srcs=[];ids=[];tickets=[]
        rx = worker = None
        result = {}
        try:
            for i in range(a.sources):
                src=Node(root/f"source-{i}",binary,"direct",a.cc,upload_cap=AGGREGATE_CAP//a.sources,small_pieces=a.small_pieces)
                srcs.append(src)
                mf=root/f"Modelfile-{i}"
                mf.write_text("FROM "+str(model)+"\n")
                src.cli("create","seed","-f",str(mf))
                proof=src.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,"source content mismatch")
                ticket=src.cli("p2p","share","seed")
                M["rewrite"](ticket,sha=pin,size=size,allow_loopback_ipv6=True,small_pieces=a.small_pieces,expected_index=table_pin)
                tickets.append(ticket)
                st=src.status()
                need(st.get("sender_congestion_control")==a.cc and st.get("upload_limit_bps")==AGGREGATE_CAP//a.sources and st.get("source_piece_bytes",PIECE)==piece_bytes,"sender algorithm/cap/layout mismatch")
                ids.append(st["node_id"])
            need(len(set(ids))==a.sources,"source identities not distinct")
            rx = Node(root/"receiver", binary, "receive-direct", parallelism=a.parallel,
                      download_cap=AGGREGATE_CAP)
            M["BASE"]["B"]["verify_status"](rx.status())
            def fetch():
                try:
                    result["response"] = rx.api("/api/p2p/fetch",
                        {"model":"long-cc:latest","tickets":tickets,"stream":False,"expected_digest":"sha256:"+pin,"expected_bytes":size}, DURATION+20)
                except Exception:
                    result["failed"] = True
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
            checked = check_small_piece_disk(rx.root,model,pin,size,peer,table_pin) if a.small_pieces else disk_check(rx.root, model, pin, size, peer, full)
            for src in srcs:
                src.api("/api/p2p/unshare",{"model":"seed"})
                need(src.status().get("shares")==[],"grant not revoked")
            first = last.get("phases",{}).get("first_verified_peer_piece_ms")
            atomic_json(a.output/"receiver.json", {
                "scope":f"{DURATION}s controlled direct loopback, neither actual WAN nor GPU",
                "profile":a.profile,"piece_bytes":piece_bytes,"piece_table_sha256":table_pin,"source_count":a.sources,"source_upload_cap_bps":AGGREGATE_CAP//a.sources,
                "aggregate_upload_cap_bps":AGGREGATE_CAP,"distinct_source_identities":len(set(ids))==a.sources,
                "per_source_verified":row["per_source_verified"],
                "topology_scope":"separate source identities and QUIC connections, same impaired shared loopback path; not physical path diversity",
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


def config_loss(row, expected):
    opt = row.get("options",{})
    return (abs(opt.get("delay",{}).get("delay",-1) - RTT/2000) < .001
            and abs(opt.get("loss-random",{}).get("loss",-1) - expected/100) < .001)


def supervisor(a):
    need(os.geteuid()==0 and a.owner and pwd.getpwnam(a.owner).pw_uid!=0,
         "isolated supervisor requires explicit nonroot owner")
    links=json.loads(subprocess.check_output(["ip","-j","link","show"]))
    need([l["ifname"] for l in links]==["lo"], "not a private loopback namespace")
    # The workflow creates direct-only UDP filters and the initial qdisc.
    initial=netem()
    need(config_loss(initial, PHASES[0][1]), "initial qdisc mismatch")
    cmd=["runuser","-u",a.owner,"--","python3",str(P(__file__).resolve()),"--child",
         "--binary",str(a.binary),"--binary-sha256",a.binary_sha256,
         "--cc",a.cc,"--parallel",str(a.parallel),"--sources",str(a.sources),"--output",str(a.output),"--profile",a.profile]
    if a.small_pieces:cmd.append("--small-pieces")
    proc=subprocess.Popen(cmd)
    intervals=[]
    try:
        deadline=time.monotonic()+180
        start_file=a.output/"start.json"
        while not start_file.exists():
            need(proc.poll() is None and time.monotonic()<deadline, "child startup failed")
            time.sleep(.1)
        start_ns=json.loads(start_file.read_text())["monotonic_ns"]
        need(abs(time.monotonic_ns()-start_ns)<5_000_000_000, "invalid start marker")
        elapsed_plan=0
        for i,(name,loss,seconds) in enumerate(PHASES):
            if i:
                subprocess.run(["tc","qdisc","change","dev","lo","parent","1:3",
                                "handle","30:","netem","limit","20000","delay","87500us","loss",f"{loss}%"],check=True)
            begin=(time.monotonic_ns()-start_ns)//1_000_000
            before=netem()
            need(config_loss(before,loss), "qdisc configuration mismatch")
            elapsed_plan += seconds
            target=start_ns+elapsed_plan*1_000_000_000
            while time.monotonic_ns()<target:
                need(proc.poll() is None,"child exited during observation")
                time.sleep(min(.2,max(0,(target-time.monotonic_ns())/1e9)))
            after=netem()
            end=(time.monotonic_ns()-start_ns)//1_000_000
            need(config_loss(after,loss),"qdisc changed unexpectedly")
            need(end-begin>=(40 if name=="blackout" else 300)*1000,"phase too short")
            intervals.append({"phase":name,"configured_loss_percent":loss,"begin_ms":begin,"end_ms":end,
                              "qdisc_before":before,"qdisc_after":after})
        need(proc.wait(timeout=90)==0,"unprivileged measurement failed")
        report=json.loads((a.output/"receiver.json").read_text())
        need(report["binary_sha256"]==a.binary_sha256 and report["profile"]==a.profile and report["source_count"]==a.sources and report["piece_bytes"]==((1<<20) if a.small_pieces else PIECE) and report["distinct_source_identities"] and report["elapsed_ms"]>=DURATION*1000,
             "candidate or duration mismatch")
        need(report["origin_bytes"]==0 and report["routes"]=={"direct":report["peer_bytes"],"relay":0,"unknown":0}
             and report["disk_verified_bytes"]>=report["peer_bytes"],"strict receiver accounting failed")
        for row in intervals:
            row.update(phase_metrics(report["samples"],report["timeline"],row["begin_ms"],row["end_ms"]))
            b,c=row["qdisc_before"],row["qdisc_after"]
            if row["phase"]=="blackout":
                # Fully dropped UDP need not produce forwarded packets or a
                # selected-path sample. Actual drop counter and 100% config
                # prove the forced outage; include in-flight verified bytes.
                row["impairment_exercised"]=c.get("drops",0)>b.get("drops",0)
            else:
                row["impairment_exercised"]=(c.get("packets",0)>b.get("packets",0) and
                    c.get("drops",0)>b.get("drops",0) and c.get("bytes",0)>b.get("bytes",0)
                    and row["sender_path_samples"]>0 and row["median_rtt_ms"] is not None and row["median_rtt_ms"]>=140)
        need(intervals[0]["impairment_exercised"],"initial direct impairment not proven")
        report["phases"]=intervals
        wire_bytes=sum(max(0,row["qdisc_after"].get("bytes",0)-row["qdisc_before"].get("bytes",0)) for row in intervals)
        report["observed_netem_bytes"]=wire_bytes
        coverage=all(row["impairment_exercised"] for row in intervals) and wire_bytes>=report["peer_bytes"]
        report["coverage_all_phases"]=coverage
        if a.profile=="outage":
            blackout=next(r for r in intervals if r["phase"]=="blackout")
            report["outage_recovery"]=outage_evidence(report["samples"],blackout["begin_ms"],blackout["end_ms"],report["piece_bytes"])
            report["blackout_proven"]=blackout["impairment_exercised"]
        report["gate"]=gate(report["samples"],report["peer_bytes"],report["elapsed_ms"],
                            report["first_verified_ms"],report["origin_bytes"],
                            report["disk_verified_bytes"],coverage,False)
        report["gate"]["transfer_live_at_end"]=report["transfer_live_at_observation_end"]
        report["source_contribution_proven"]=all(x>0 for x in report["per_source_verified"])
        report["all_sources_degraded_and_recovery_contributed"]=all(
            len(row["sender_per_source"])==a.sources and
            all(x["active_samples"]>0 for x in row["sender_per_source"]) and
            row["per_source_verified_delta"] is not None and all(x>0 for x in row["per_source_verified_delta"])
            for row in intervals if row["phase"] in ("degraded","recovery"))
        if a.sources>1:
            report["source_contribution_proven"]=report["source_contribution_proven"] and report["all_sources_degraded_and_recovery_contributed"]
        report["rolling_verified_gate"]=rolling_verified_gate(report["samples"])
        report["gate"]["pass"]=report["gate"]["pass"] and report["transfer_live_at_observation_end"] and report["source_contribution_proven"] and report["rolling_verified_gate"]["pass"]
        report["result"]="measured"
        atomic_json(a.output/"result.json",report)
        print(json.dumps({"algorithm":a.cc,"parallelism_ceiling":a.parallel,
                         "gate":report["gate"],"coverage_all_phases":coverage,
                         "phase_bps":[r["verified_bps"] for r in intervals],
                         "outage_recovery":report.get("outage_recovery")}))
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=20)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()


def outage_evidence(rows, start, end, piece_bytes=PIECE):
    warm=[r for r in rows if r["elapsed_ms"]<=start]
    after=[r for r in rows if r["elapsed_ms"]>=end]
    need(warm and after,"missing outage boundary samples")
    retries=warm[-1]["retries"]
    serial=next((r for r in after if r["retries"]>retries and r["active_requests"]==1),None)
    ramp=next((r for r in after if serial and r["elapsed_ms"]>serial["elapsed_ms"] and
               r["peer_bytes"]>=serial["peer_bytes"]+12*(1<<20)+piece_bytes and r["active_requests"]>=2),None)
    return {"scope":"aggregate receiver activity only; multiple source identities can each supply one request",
            "initial_parallel_observed":any(r["active_requests"]>=2 and r["peer_bytes"]>=PIECE for r in warm),
            "post_outage_serial_observed":serial is not None,
            "serial_ms":serial["elapsed_ms"] if serial else None,
            "reramp_observed":ramp is not None,"reramp_ms":ramp["elapsed_ms"] if ramp else None,
            "post_outage_verified_bytes":after[-1]["peer_bytes"]-warm[-1]["peer_bytes"],
            "post_outage_retry_delta":after[-1]["retries"]-retries}


def self_test():
    rows=[{"elapsed_ms":n,"peer_bytes":p} for n,p in [(0,0),(999,100),(2000,300),(3001,400)]]
    frame={"transport_acked_body_bytes":100,"path_scope":"active-payload","path_attempt":2,"path":{"cwnd_bytes":12345,"rtt_ms":175}}
    ts=[{"elapsed_ms":1000,"sender":frame},{"elapsed_ms":2000,"sender":dict(frame,transport_acked_body_bytes=350)}]
    m=phase_metrics(rows,ts,1000,2500)
    need(m["peer_bytes"]==200 and m["verified_bps"]==200 and m["sender_ack_delta_observed"]==250,
         "interval calculation failed")
    need(m["median_cwnd_bytes"]==12345 and m["median_rtt_ms"]==175 and m["sender_active_path_attempts"]==1,"sender summary")
    stale={"transport_acked_body_bytes":200,"path_scope":"closed-history","path_attempt":1,"path":{"cwnd_bytes":1,"rtt_ms":1}}
    ts2=[ts[0],{"elapsed_ms":1500,"sender":stale},ts[1]]
    m=phase_metrics(rows,ts2,1000,2500)
    need(m["median_cwnd_bytes"]==12345 and m["sender_path_samples"]==2 and m["sender_path_scope_counts"]["closed-history"]==1,"closed history polluted phase telemetry")
    ts3=[ts[0],{"elapsed_ms":1500,"sender":dict(stale,transport_acked_body_bytes=90)},ts[1]]
    need(phase_metrics(rows,ts3,1000,2500)["sender_ack_delta_observed"] is None,"discontinuous ACK history credited")
    need(config_loss({"options":{"delay":{"delay":.0875},"loss-random":{"loss":.06}}},6),"valid qdisc")
    need(not config_loss({"options":{"delay":{"delay":.0875},"loss-random":{"loss":.0077}}},6),"wrong loss accepted")
    need(PIECES*PIECE>AGGREGATE_CAP*DURATION,"fixture cap")
    need(sum(s for _,_,s in LOSS_PHASES)==915 and sum(s for _,_,s in OUTAGE_PHASES)==957,"profile duration")
    need(config_loss({"options":{"delay":{"delay":.0875},"loss-random":{"loss":1.0}}},100),"100% blackout")
    sample=[{"elapsed_ms":n,"peer_bytes":p*PIECE,"retries":r,"active_requests":q}
            for n,p,r,q in [(0,0,0,1),(100,3,0,6),(200,3,2,1),(300,6,2,1),(400,7,2,2)]]
    o=outage_evidence(sample,100,200)
    need(o["initial_parallel_observed"] and o["post_outage_serial_observed"] and o["reramp_observed"] and
        o["reramp_ms"]==400 and o["post_outage_retry_delta"]==2,"recovery proof controls")
    need(not outage_evidence(sample[:-1],100,200)["reramp_observed"],"false reramp proof")
    diag=[{"elapsed_ms":n,"peer_bytes":v,"raw_body_bytes":raw,"retries":r,"body_deadlines":d}
          for n,v,raw,r,d in [(0,0,0,0,0),(100,0,30,0,0),(200,0,50,0,0),(300,100,100,0,0)]]
    gap=longest_verified_gap(diag)
    need(gap["gap_ms"]==300 and gap["raw_progress_while_unverified"]==50 and gap["raw_body_delta"]==100,"raw progress within verified gap")
    need(raw_payload_interval(diag[:2])["raw_progress_while_unverified"]==0,"ending sample must not establish interior raw progress")
    missing=[dict(x) for x in diag];missing[1]["raw_body_bytes"]=None
    need(longest_verified_gap(missing)["observation"]=="unavailable","missing raw evidence fabricated")
    reset=[dict(x) for x in diag];reset[2]["raw_body_bytes"]=1
    need(longest_verified_gap(reset)["observation"]=="discontinuous","reset raw counter credited")
    second=dict(frame,path={"cwnd_bytes":555,"rtt_ms":176},path_attempt=2)
    two=[{"elapsed_ms":1000,"senders":[frame,second]},
         {"elapsed_ms":2000,"senders":[dict(frame,transport_acked_body_bytes=350),dict(second,transport_acked_body_bytes=180)]}]
    dual=phase_metrics(rows,two,1000,2500)
    need(dual["sender_active_path_attempts"]==2 and dual["sender_ack_delta_observed"]==330 and dual["sender_per_source"][1]["median_cwnd_bytes"]==555,"separate source telemetry")
    two[1]["senders"][1]["transport_acked_body_bytes"]=90
    need(phase_metrics(rows,two,1000,2500)["sender_ack_delta_observed"] is None,"one source discontinuity hidden")
    stable=[{"elapsed_ms":j*15000,"peer_bytes":j*8388608} for j in range(61)]
    need(rolling_verified_gate(stable)["pass"],"stable rolling proof")
    trough=[{"elapsed_ms":j*15000,"peer_bytes":sum(4194304 if 21<=i<=32 else 16777216 for i in range(1,j+1))} for j in range(61)]
    need(not rolling_verified_gate(trough)["pass"],"mid-transfer bad rolling speed accepted")
    missing=[x for x in stable if not 450000<=x["elapsed_ms"]<=480000]
    need(not rolling_verified_gate(missing)["pass"],"missing rolling observation accepted")
    with tempfile.TemporaryDirectory(prefix="burncloud-layout-control-") as tmp:
        root=P(tmp);original=root/"original.gguf"
        original.write_bytes(b"a"*(1<<20)+b"tail")
        pin=digest(original);index=independent_index(original,1<<20)
        obj={"addr":{"id":"a"*64,"addrs":[{"Ip":"127.0.0.1:12345"}]},"cap":"b"*64,
             "content":{"digest":"sha256:"+pin,"size":original.stat().st_size,"layout":"v2-1m","index":"sha256:"+index}}
        ticket="burncloud2_"+base64.urlsafe_b64encode(json.dumps(obj,separators=(",",":")).encode()).rstrip(b"=").decode()
        need(M["rewrite"](ticket,sha=pin,size=original.stat().st_size,small_pieces=True,expected_index=index)==("127.0.0.1",12345),"v2 owner-local pin")
        try:M["rewrite"](ticket,sha=pin,size=original.stat().st_size,small_pieces=True,expected_index="c"*64)
        except (ValueError,RuntimeError):pass
        else:raise ValueError("wrong v2 table accepted")
        b=root/"models"/"blobs"/("sha256-"+pin);b.parent.mkdir(parents=True)
        b.with_suffix(".swarm.part").write_bytes(original.read_bytes())
        b.with_suffix(".swarm-v2-1m-"+index+".map").write_bytes(b"\x01\x01")
        need(check_small_piece_disk(root,original,pin,original.stat().st_size,original.stat().st_size,index)==original.stat().st_size,"v2 exact tail disk")
        b.with_suffix(".swarm.part").write_bytes(b"x"+original.read_bytes()[1:])
        try:check_small_piece_disk(root,original,pin,original.stat().st_size,1,index)
        except ValueError:pass
        else:raise ValueError("corrupt v2 checkpoint accepted")
    print("24 long-congestion offline controls passed")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--child",action="store_true")
    p.add_argument("--owner")
    p.add_argument("--binary",type=P)
    p.add_argument("--binary-sha256")
    p.add_argument("--cc",choices=("cubic","bbr3"))
    p.add_argument("--parallel",type=int,choices=(1,2,6))
    p.add_argument("--sources",type=int,choices=(1,2),default=1)
    p.add_argument("--small-pieces",action="store_true")
    p.add_argument("--output",type=P)
    p.add_argument("--profile",choices=("loss","outage"),default="loss")
    a=p.parse_args()
    select_profile(a.profile)
    if a.self_test:self_test();return
    need(a.binary and a.binary_sha256 and a.cc and a.parallel and a.output,"exact fixture parameters required")
    need(a.parallel>=a.sources,"receiver width below source count")
    if a.child:child(a)
    else:supervisor(a)


if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("long congestion fixture failed: "+type(e).__name__) from None
