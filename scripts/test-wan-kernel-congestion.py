#!/usr/bin/env python3
"""Exact 300s direct kernel-impairment comparator, isolated localhost only.

This fixture is intentionally distinct from the user-space UDP proxy. Iroh
may discover direct addresses outside the rewritten test ticket, so actual
kernel impairment on all private-loopback UDP is the test boundary. The
wrapper must create a disposable network namespace; never change host rules.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import time

from hostile_network_profiles import DURATION, AGGREGATE_CAP, gate
import runpy
H = runpy.run_path(str(Path(__file__).with_name("test-wan-hostile-matrix.py")))
M, Node = H["M"], H["Node"]
fixture, disk_check, digest = H["fixture"], H["disk_check"], H["digest"]
candidate_counts, verified_route_health = H["candidate_counts"], H["verified_route_health"]


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def netem():
    # Read-only proof. Only the calling workflow sets this isolated qdisc.
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
    need([l["ifname"] for l in links] == ["lo"], "fixture is not isolated to loopback")
    rows = json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"]))
    matches = [r for r in rows if r.get("kind") == "netem" and r.get("handle") == "30:"]
    need(len(matches) == 1, "missing private UDP impairment")
    return matches[0]


def valid_impairment(before, after, rtt, loss, peer, sender):
    options = after.get("options", {})
    delay = options.get("delay", {}).get("delay", -1)
    actual_loss = options.get("loss-random", {}).get("loss", -1)
    path = sender.get("path") or {}
    return (
        abs(delay - rtt / 2000) < 0.001
        and abs(actual_loss - loss / 100) < 0.001
        and after.get("packets", 0) > before.get("packets", 0)
        and after.get("drops", 0) > before.get("drops", 0)
        and after.get("bytes", 0) - before.get("bytes", 0) >= peer
        and path.get("kind") in ("direct_ipv4", "direct_ipv6")
        and 150 <= path.get("rtt_ms", 0) <= 2000
    )


def run(binary, rtt, loss, cc):
    before = netem()
    with tempfile.TemporaryDirectory(prefix="burncloud-kernel-cc-owned-") as temp:
        root = Path(temp)
        model, pin, size = fixture(root)
        src = rx = worker = None
        result = {}
        try:
            src = Node(root/"source", binary, "direct", cc)
            mf = root/"Modelfile"
            mf.write_text("FROM "+str(model)+"\n")
            src.cli("create", "seed", "-f", str(mf))
            proof = src.api("/api/verify", {"model":"seed"}, timeout=60)
            need(proof.get("verified") is True and proof.get("digest") == "sha256:"+pin
                 and proof.get("size") == size, "seed pin mismatch")
            ticket = src.cli("p2p", "share", "seed")
            # Validate the local test source without rewriting its address.
            M["rewrite"](ticket, sha=pin, size=size, allow_loopback_ipv6=True)
            st = src.status()
            need(st.get("sender_congestion_control") == cc, "sender algorithm mismatch")
            node = st["node_id"]
            rx = Node(root/"receiver", binary, "receive-direct", parallelism=1,
                      download_cap=AGGREGATE_CAP)
            M["BASE"]["B"]["verify_status"](rx.status())
            def fetch():
                try:
                    result["response"] = rx.api("/api/p2p/fetch",
                        {"model":"hostile:latest","tickets":[ticket],"stream":False}, DURATION+15)
                except Exception:
                    result["failed"] = True
            start = time.monotonic()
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
                now = int((time.monotonic()-start)*1000)
                return {"elapsed_ms":now,"peer_bytes":int(last.get("peer_bytes",0)),
                        "origin_bytes":int(last.get("origin_bytes",0)),
                        "per_source_verified":candidate_counts(last,[node]),
                        "verified_route_health":verified_route_health(last)}
            while time.monotonic()-start < DURATION:
                row = sample()
                samples.append(row)
                if row["elapsed_ms"] >= next_sample:
                    timeline.append({"elapsed_ms":row["elapsed_ms"],"sender":M["sender_counts"](src.status())})
                    next_sample = row["elapsed_ms"] + 10000
                time.sleep(min(1,max(0,DURATION-(time.monotonic()-start))))
            row = sample()
            samples.append(row)
            elapsed = row["elapsed_ms"]
            peer = row["peer_bytes"]
            origin = row["origin_bytes"]
            reused = last.get("reused_bytes",0)
            need(sum(row["per_source_verified"]) == peer and origin == 0 and reused == 0,
                 "peer-only accounting mismatch")
            routes = {"direct":0,"relay":0,"unknown":0}
            for source in last.get("sources",[]):
                for k in routes:
                    routes[k] += source.get("sampled_route_bytes",{}).get(k,0)
            need(routes == {"direct":peer,"relay":0,"unknown":0}, "unexpected route")
            sender = M["sender_counts"](src.status())
            full = result.get("response",{}).get("status") == "success" and peer == size
            rx.stop()
            worker.join(5)
            checked = disk_check(rx.root, model, pin, size, peer, full)
            src.api("/api/p2p/unshare",{"model":"seed"})
            need(src.status().get("shares") == [], "grant not revoked")
            after = netem()
            valid = valid_impairment(before,after,rtt,loss,peer,sender)
            first = last.get("phases",{}).get("first_verified_peer_piece_ms")
            outcome = gate(samples,peer,elapsed,first,origin,checked,valid,full)
            health = [x["verified_route_health"] for x in samples if x["verified_route_health"] is not None]
            need(health and row["verified_route_health"] is not None, "candidate health is absent")
            return {"scope":"isolated loopback kernel UDP impairment, not WAN","algorithm":cc,
                    "nominal_rtt_ms":rtt,"loss_percent":loss,"binary_sha256":digest(binary),
                    "fixture_sha256":pin,"fixture_bytes":size,"elapsed_ms":elapsed,"peer_bytes":peer,
                    "origin_bytes":origin,"reused_bytes":reused,"disk_verified_bytes":checked,
                    "routes":routes,"first_verified_ms":first,"full_hash_verified":full,
                    "health_frames":len(health),"last_health":health[-1],
                    "proof":valid,"gate":outcome,"sender":sender,"qdisc_before":before,
                    "qdisc_after":after,"grant_revoked":True,"samples":samples,"timeline":timeline}
        finally:
            if rx:
                rx.stop()
            if worker:
                worker.join(5)
            if src:
                if src.proc.poll() is None:
                    try:src.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                src.stop()


def self_test():
    before={"packets":0,"drops":0,"bytes":0}
    after={"packets":1000,"drops":55,"bytes":10**7,
           "options":{"delay":{"delay":.1},"loss-random":{"loss":.05}}}
    sender={"path":{"kind":"direct_ipv6","rtt_ms":205}}
    need(valid_impairment(before,after,200,5,10000,sender),"valid qdisc rejected")
    for row in (dict(after,drops=0),dict(after,bytes=100),dict(after,options={})):
        need(not valid_impairment(before,row,200,5,10000,sender),"invalid qdisc accepted")
    need(not valid_impairment(before,after,200,5,10000,{"path":{"kind":"direct_ipv4","rtt_ms":0}}),
         "shortcut path accepted")
    print("5 offline kernel impairment proof controls passed")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--rtt",type=int,choices=(200,300,400))
    p.add_argument("--loss",type=int,choices=(5,10,15))
    p.add_argument("--cc",choices=("cubic","bbr3"))
    p.add_argument("--binary",type=Path)
    p.add_argument("--binary-sha256")
    p.add_argument("--report",type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test();return
    need((a.rtt,a.loss) in ((200,5),(300,10),(400,15)) and a.cc and a.binary and a.report,
         "explicit exact fixture parameters required")
    binary=a.binary.resolve(strict=True)
    need(digest(binary)==a.binary_sha256,"candidate pin mismatch")
    report=run(binary,a.rtt,a.loss,a.cc)
    with a.report.open("x") as f:json.dump(report,f,indent=2)
    print(json.dumps({k:v for k,v in report.items() if k not in ("samples","timeline")},indent=2))
    need(report["proof"] and report["elapsed_ms"]>=300000 and not report["full_hash_verified"],
         "invalid measurement")


if __name__=="__main__":
    try:main()
    except Exception as e:raise SystemExit("kernel fixture failed: "+type(e).__name__) from None
