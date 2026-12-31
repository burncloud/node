#!/usr/bin/env python3
"""Offline explicit allocation for separate resident model and archive caps.

This validates a proposed payload allocation, not an OS traffic shaper,
runtime authorization, port availability, actual throughput, or deployment.
A zero service cap means leave that service stopped (never start unlimited).
"""
import argparse
import json


def need(ok, why):
    if not ok:
        raise ValueError(why)


def valid_rate(value, disabled=False):
    return type(value) is int and ((disabled and value == 0) or 16384 <= value <= (1 << 40))


def plan(host, model, archive, model_port, archive_port):
    need(valid_rate(host), "explicit bounded host payload budget required")
    need(valid_rate(model, True) and valid_rate(archive, True), "invalid service cap")
    need(model > 0 or archive > 0, "both services disabled")
    need(all(type(p) is int and 1024 <= p <= 65535 for p in (model_port, archive_port)),
         "explicit nonprivileged service ports required")
    need(not (model and archive and model_port == archive_port), "simultaneous services cannot share port")
    need(model + archive <= host, "configured aggregate payload exceeds owner budget")
    return {"result":"plan-valid","scope":"offline configured payload allocation only; not host wire shaper or live authorization",
            "host_payload_budget_bps":host,"combined_configured_payload_bps":model+archive,
            "unallocated_payload_bps":host-model-archive,
            "model":{"enabled":model>0,"upload_bps":model,"port":model_port},
            "archives":{"enabled":archive>0,"upload_bps":archive,"port":archive_port}}


def self_test():
    mib=1024**2
    a=plan(2*mib,2*mib,0,45831,45832)
    need(a["model"]["enabled"] and not a["archives"]["enabled"] and a["unallocated_payload_bps"]==0,
         "model-priority staging")
    b=plan(2*mib,1536*1024,512*1024,45831,45832)
    need(b["combined_configured_payload_bps"]==2*mib and b["archives"]["enabled"],"split budget")
    for values in ((2*mib,2*mib,2*mib,45831,45832),(2*mib,mib,mib,45831,45831),
                   (2*mib,0,0,45831,45832),(0,mib,0,45831,45832),
                   (2*mib,100,0,45831,45832),(2*mib,mib,0,22,45832)):
        try:plan(*values)
        except ValueError:pass
        else:raise ValueError("unsafe plan accepted")
    print("8 resident host allocation controls passed")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--host-payload-bps",type=int)
    p.add_argument("--model-upload-bps",type=int)
    p.add_argument("--archive-upload-bps",type=int)
    p.add_argument("--model-port",type=int)
    p.add_argument("--archive-port",type=int)
    a=p.parse_args()
    if a.self_test:self_test();return
    print(json.dumps(plan(a.host_payload_bps,a.model_upload_bps,a.archive_upload_bps,
                          a.model_port,a.archive_port),indent=2))


if __name__=="__main__":
    try:main()
    except ValueError as e:raise SystemExit(str(e)) from None
