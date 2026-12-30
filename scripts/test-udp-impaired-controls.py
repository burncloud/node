#!/usr/bin/env python3
"""Actual tiny local UDP control, and independent receipt negative controls."""
import argparse
import base64
import copy
import json
from pathlib import Path
import runpy
import socket
import time

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"test-udp-impaired-peer.py"))
V=runpy.run_path(str(HERE/"verify-udp-impaired-peer.py"))
Proxy,rewrite=M["Proxy"],M["rewrite_owned_ticket"]


def proxy_controls():
    obj={"addr":{"id":"1"*64,"addrs":[{"Ip":"127.0.0.1:34567"}]},"cap":"2"*64,
         "content":{"digest":"sha256:"+M["SHA"],"size":M["SIZE"],"index":"sha256:"+"3"*64}}
    def pack(x):
        return "burncloud1_"+base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    t=pack(obj)
    assert rewrite(t)==("127.0.0.1",34567)
    new=rewrite(t,("127.0.0.1",34568)).split("_",1)[1]
    new=json.loads(base64.urlsafe_b64decode(new+"="*(-len(new)%4)))
    assert new["cap"]==obj["cap"] and new["content"]==obj["content"] and new["addr"]["id"]==obj["addr"]["id"]
    assert new["addr"]["addrs"]==[{"Ip":"127.0.0.1:34568"}]
    for addr in ("0.0.0.0:34567","127.0.0.1:0","8.8.8.8:34567","127.0.0.1:65536"):
        bad=copy.deepcopy(obj);bad["addr"]["addrs"]=[{"Ip":addr}]
        try:rewrite(pack(bad))
        except RuntimeError:pass
        else:raise AssertionError("accepted nonloopback/invalid endpoint")
    dual=copy.deepcopy(obj)
    dual["addr"]["addrs"] += [{"Ip":"[::1]:34568"}]
    assert rewrite(pack(dual),allow_loopback_ipv6=True)==("127.0.0.1",34567)
    try:rewrite(pack(dual))
    except RuntimeError:pass
    else:raise AssertionError("legacy single-address contract changed")
    bad=copy.deepcopy(dual);bad["addr"]["addrs"][1]["Ip"]="[2001:db8::1]:34568"
    try:rewrite(pack(bad),allow_loopback_ipv6=True)
    except RuntimeError:pass
    else:raise AssertionError("accepted nonloopback IPv6")
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    r=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    for sock in (s,r):
        sock.bind(("127.0.0.1",0));sock.settimeout(.3)
    p=Proxy(s.getsockname(),delay=.015,drop_every=3)
    try:
        start=time.monotonic()
        for i in range(6):r.sendto(bytes([i]),p.address)
        seen=[]
        while True:
            try:b,addr=s.recvfrom(100)
            except TimeoutError:break
            if not seen:assert time.monotonic()-start>=.014
            seen.append(b[0]);assert addr==p.address;s.sendto(b,p.address)
        assert seen==[0,1,3,4]
        replies=[]
        while True:
            try:b,addr=r.recvfrom(100)
            except TimeoutError:break
            replies.append(b[0]);assert addr==p.address
        assert replies==[0,1,4]
    finally:
        p.stop();s.close();r.close()
    receipt=p.receipt()
    assert receipt["directions"]["receiver_to_source"]["intentionally_dropped"]==2
    assert receipt["directions"]["source_to_receiver"]["intentionally_dropped"]==1
    print("Actual local UDP delay/loss both directions, ticket preservation and 4 invalid endpoint controls passed")


def report_controls(report,manifest):
    verify=V["verify"];print(json.dumps(verify(report,manifest),sort_keys=True))
    def change(*path,value):
        candidate=copy.deepcopy(report);row=candidate
        for part in path[:-1]:row=row[part]
        row[path[-1]]=value
        return candidate
    negative=[
        change("candidate","binary_sha256",value="0"*64),
        change("scope",value="public WAN"),
        change("source_metrics",value=report["source_metrics"][:1]),
        change("source_metrics",0,"directions","source_to_receiver","intentionally_dropped",value=0),
        change("source_metrics",0,"directions","receiver_to_source","delivered_packets",value=3),
        change("source_metrics",0,"directions","source_to_receiver","delivered_bytes",value=1),
        change("source_metrics",0,"verified_piece_bytes",value=0),
        change("source_metrics",0,"pending_on_shutdown",value=1),
        change("source_metrics",0,"unexpected_datagrams",value=1),
        change("source_metrics",0,"proxy_failure",value=True),
        change("origin_bytes",value=1),
        change("reused_bytes",value=1),
        change("receiver_no_persisted_capability_or_identity",value=False),
        change("all_source_grants_revoked",value=False),
        change("embedding_dimensions",value=0),
    ]
    for bad in negative:
        try:verify(bad,manifest)
        except ValueError:pass
        else:raise AssertionError("accepted inconsistent impairment receipt")
    print(f"{len(negative)} receipt negative controls passed")


def synthetic_receipt():
    """Exercise report contracts in ordinary CI, never claim real transfer."""
    manifest={"source_sha":"1"*40,"binary_sha256":"2"*64,
              "archive_sha256":"3"*64,"ci_run_id":"1","result":"bytes-verified",
              "packaging_tree":"clean"}
    def metrics(count):
        return {"directions":{
                    "receiver_to_source":{"received_packets":1000,"intentionally_dropped":10,
                                          "delivered_packets":990,"delivered_bytes":99000},
                    "source_to_receiver":{"received_packets":25000,"intentionally_dropped":250,
                                          "delivered_packets":24750,"delivered_bytes":30000000}},
                "peak_pending_packets":64,"pending_on_shutdown":0,
                "unexpected_datagrams":0,"proxy_failure":False,"verified_piece_bytes":count}
    report={"schema":1,"result":"pass","scope":V["SCOPE"],"candidate":manifest,
            "weight_sha256":V["SHA"],"weight_bytes":V["SIZE"],
            "delay_ms_each_direction":15,"drop_every_packet_per_direction":100,
            "source_metrics":[metrics(20971520),metrics(V["SIZE"]-20971520)],
            "elapsed_ms":48000,"origin_bytes":0,"reused_bytes":0,"verified_piece_bytes":V["SIZE"],
            "embedding_dimensions":384,"receiver_no_persisted_capability_or_identity":True,
            "all_source_grants_revoked":True}
    return report,manifest


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",type=Path);p.add_argument("--manifest",type=Path)
    a=p.parse_args()
    assert (a.report is None)==(a.manifest is None)
    proxy_controls()
    if a.report:
        report_controls(V["bounded_json"](a.report),V["bounded_json"](a.manifest))
    else:
        print("Synthetic receipt controls only; not actual model transfer evidence")
        report_controls(*synthetic_receipt())
