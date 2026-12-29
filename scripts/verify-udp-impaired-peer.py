#!/usr/bin/env python3
"""Verify a redacted same-host UDP impairment receipt independently."""
import argparse
import json
from pathlib import Path
import re

SHA="797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"
SIZE=45949216
SCOPE="same-host local user-space UDP impairment; no assertion of no path migration, physical network, NAT, WAN, GPU or production"
FIELDS={"schema","result","scope","candidate","weight_sha256","weight_bytes","delay_ms_each_direction",
        "drop_every_packet_per_direction","source_metrics","elapsed_ms","origin_bytes","reused_bytes",
        "verified_piece_bytes","embedding_dimensions","receiver_no_persisted_capability_or_identity",
        "all_source_grants_revoked"}
SOURCE_FIELDS={"directions","peak_pending_packets","pending_on_shutdown","unexpected_datagrams",
               "proxy_failure","verified_piece_bytes"}
PACKET_FIELDS={"received_packets","intentionally_dropped","delivered_packets","delivered_bytes"}
DIRECTIONS={"receiver_to_source","source_to_receiver"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def bounded_json(path):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=64*1024,
         "bad receipt file")
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate JSON field")
            result[k]=v
        return result
    return json.loads(path.read_bytes(),object_pairs_hook=unique)


def verify(report,manifest):
    need(set(report)==FIELDS and type(report["schema"]) is int and report["schema"]==1 and
         report["result"]=="pass" and report["scope"]==SCOPE,"incorrect report/scope")
    need(report["candidate"]==manifest and manifest["result"]=="bytes-verified" and
         manifest["packaging_tree"]=="clean" and re.fullmatch(r"[0-9a-f]{40}",manifest["source_sha"])
         and re.fullmatch(r"[0-9a-f]{64}",manifest["binary_sha256"])
         and re.fullmatch(r"[0-9a-f]{64}",manifest["archive_sha256"])
         and re.fullmatch(r"[1-9][0-9]*",manifest["ci_run_id"]),"candidate mismatch")
    for key,value in (("weight_bytes",SIZE),("verified_piece_bytes",SIZE),("origin_bytes",0),
                      ("reused_bytes",0),("embedding_dimensions",384),
                      ("delay_ms_each_direction",15),("drop_every_packet_per_direction",100)):
        need(type(report[key]) is int and report[key]==value,"receipt field differs: "+key)
    need(report["weight_sha256"]==SHA and type(report["elapsed_ms"]) is int and
         0<report["elapsed_ms"]<=120000 and report["receiver_no_persisted_capability_or_identity"] is True
         and report["all_source_grants_revoked"] is True,"runtime evidence missing")
    sources=report["source_metrics"]
    need(isinstance(sources,list) and len(sources)==2,"two source receipts required")
    verified=0;dropped=0;proxy_bytes=0
    for row in sources:
        need(set(row)==SOURCE_FIELDS and row["proxy_failure"] is False and
             all(type(row[k]) is int for k in ("unexpected_datagrams","pending_on_shutdown",
                                                "peak_pending_packets","verified_piece_bytes")) and
             row["unexpected_datagrams"]==row["pending_on_shutdown"]==0 and
             0<row["peak_pending_packets"]<=8192 and 0<row["verified_piece_bytes"]<=SIZE,
             "proxy isolation or queue count inconsistent")
        dirs=row["directions"]
        need(set(dirs)==DIRECTIONS,"missing direction")
        for packet in dirs.values():
            need(set(packet)==PACKET_FIELDS and all(type(v) is int and v>=0 for v in packet.values()),
                 "bad packet counters")
            n=packet["received_packets"];lost=packet["intentionally_dropped"];sent=packet["delivered_packets"]
            need(100<=n<=10_000_000 and lost==n//100 and n==lost+sent and
                 sent<=packet["delivered_bytes"]<=65507*sent,"packet accounting/loss differs")
            dropped+=lost
        wire=row["directions"]["source_to_receiver"]["delivered_bytes"]
        need(wire>=row["verified_piece_bytes"],"insufficient proxy-observed source traffic")
        proxy_bytes+=wire;verified+=row["verified_piece_bytes"]
    need(verified==SIZE,"piece bytes not conserved")
    return {"result":"verified-local-impairment-receipt","candidate_source":manifest["source_sha"],
            "candidate_binary_sha256":manifest["binary_sha256"],"verified_peer_bytes":verified,
            "observed_source_to_receiver_proxy_bytes":proxy_bytes,
            "intentionally_dropped_udp_datagrams":dropped,"elapsed_ms":report["elapsed_ms"],
            "application_goodput_mib_s":round(verified/1024**2/(report["elapsed_ms"]/1000),4),
            "scope":SCOPE}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--manifest",type=Path,required=True)
    a=p.parse_args()
    try:
        print(json.dumps(verify(bounded_json(a.report),bounded_json(a.manifest)),sort_keys=True))
    except (ValueError,TypeError,KeyError,OSError):
        raise SystemExit("Incomplete or inconsistent local impairment evidence") from None
