#!/usr/bin/env python3
"""Offline readiness check using only redacted source receipts/status snapshots."""
import argparse, json, re, time
from pathlib import Path

PIN="7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
SIZE=2497280256

def need(ok,msg):
    if not ok:raise ValueError(msg)

def integer(v):
    need(type(v) is int and 0<=v<=2**63-1,"invalid timing/accounting integer")
    return v

def digest(v):
    need(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) is not None,"invalid redacted digest")
    return v

def read(path):
    p=Path(path)
    need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=262144,"invalid redacted JSON file")
    try:return json.loads(p.read_bytes())
    except (ValueError,OSError):raise ValueError("invalid redacted JSON") from None

def check_pair(ready_a,status_a,ready_b,status_b,now):
    now=integer(now)
    identities=[]
    for ready,status in ((ready_a,status_a),(ready_b,status_b)):
        need(isinstance(ready,dict) and isinstance(status,dict) and ready.get("result")=="ready"
             and status.get("schema")==1 and status.get("state")=="awaiting-first-payload","source not awaiting first payload")
        for k in ("cipher_sha256","model_sha256","recipient_public_sha256","owned_relay_config_sha256","seed_binary_sha256"):
            need(digest(ready.get(k))==digest(status.get(k)),"ready/status identity mismatch")
        need(ready["model_sha256"]==PIN and integer(ready.get("model_bytes"))==integer(status.get("model_bytes"))==SIZE,
             "source does not pin the exact Qwen model")
        need(integer(ready.get("first_probe_stop_ms"))==integer(status.get("first_probe_stop_ms"))==360000,
             "wrong one-shot source window")
        need(integer(ready["initial_observation"]["prepared_total_bytes"])==integer(status.get("prepared_total_bytes"))==0
             and status.get("first_prepared_elapsed_ms") is None,"final grant has already prepared payload")
        sample=integer(status.get("sample_utc"))
        need(now-20<=sample<=now+5,"source status stale or clock mismatch")
        elapsed=integer(status.get("elapsed_since_ready_ms"));integer(status.get("sample_sequence"))
        expires=integer(ready.get("expires_at_utc"))
        need(expires==integer(status.get("expires_at_utc")) and expires-now>=420,
             "insufficient common idle time for setup plus 300-second probe")
        need(elapsed<=4500000 and 0<=expires-sample<=4505,"invalid readiness duration")
        identities.append((ready["cipher_sha256"],ready["recipient_public_sha256"],
                           ready["owned_relay_config_sha256"],expires,now-sample))
    aa,bb=identities
    need(aa[0]!=bb[0] and aa[1]==bb[1] and aa[2]!=bb[2],
         "require distinct final grants and owner relay configurations for the same recipient")
    return {"result":"ready-observed","scope":"fresh redacted two-source overlap check; not a network, credential or path-independence proof",
            "common_idle_remaining_seconds":min(aa[3],bb[3])-now,
            "source_status_age_seconds":[aa[4],bb[4]],"both_prepared_zero":True,
            "same_recipient_public_pin":True,"distinct_cipher_digests":True,"distinct_relay_config_digests":True}

def self_test():
    import copy
    now=10000
    def pair(c,r):
        identity={"cipher_sha256":c*64,"model_sha256":PIN,"model_bytes":SIZE,
                  "recipient_public_sha256":"3"*64,"owned_relay_config_sha256":r*64,
                  "seed_binary_sha256":"6"*64,"first_probe_stop_ms":360000}
        ready={**identity,"result":"ready","expires_at_utc":now+3600,"initial_observation":{"prepared_total_bytes":0}}
        status={**identity,"schema":1,"state":"awaiting-first-payload","expires_at_utc":now+3600,
                "sample_utc":now-3,"prepared_total_bytes":0,"first_prepared_elapsed_ms":None,"elapsed_since_ready_ms":1000,"sample_sequence":1}
        return ready,status
    ar,ast=pair("1","4");br,bst=pair("2","5")
    need(check_pair(ar,ast,br,bst,now)["result"]=="ready-observed","valid overlap rejected")
    for field,value in (("sample_utc",now-90),("sample_utc",now+30),("prepared_total_bytes",4194304),
                        ("first_prepared_elapsed_ms",90000),("state","stopped"),("state","probe-started"),
                        ("expires_at_utc",now+60),("cipher_sha256","9"*64)):
        bad=copy.deepcopy(bst);bad[field]=value
        try:check_pair(ar,ast,br,bad,now)
        except ValueError:pass
        else:raise ValueError("invalid overlap accepted")
    bad_r,bad_s=pair("2","4")
    try:check_pair(ar,ast,bad_r,bad_s,now)
    except ValueError:pass
    else:raise ValueError("duplicate owner allowlist accepted")
    bad_r,bad_s=pair("2","5")
    bad_r["expires_at_utc"]=bad_s["expires_at_utc"]=now+410
    try:check_pair(ar,ast,bad_r,bad_s,now)
    except ValueError:pass
    else:raise ValueError("short overlapping window accepted")
    print("11 overlap fixture controls passed; no ticket or network")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for name in ("ready-a","status-a","ready-b","status-b"):p.add_argument("--"+name,type=Path)
    a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(all((a.ready_a,a.status_a,a.ready_b,a.status_b)),"both source redacted receipt/status pairs required")
            print(json.dumps(check_pair(read(a.ready_a),read(a.status_a),read(a.ready_b),read(a.status_b),int(time.time()))))
    except Exception as e:raise SystemExit("Overlap preflight refused: "+type(e).__name__) from None
