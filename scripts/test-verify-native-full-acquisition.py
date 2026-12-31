#!/usr/bin/env python3
"""Synthetic controls for offline full-acquisition audit; no real model or WAN."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("audit",Path(__file__).with_name("verify-native-full-acquisition.py"))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
SOURCE="a"*40
BINARY="b"*64
CONFIG="c"*64


def fixture(times=None, route="direct", *, slow=False, unknown=False, missing=(), final=True):
    times=list(range(0,300001,15000)) if times is None else times
    peer=lambda t: 165000*2200+(t-165000)*100 if slow and t>165000 else t*2200
    reuse=a.SIZE-peer(times[-1])
    def c(t):
        n=peer(t)
        direct=0 if unknown or route=="forced-relay" else (n//2 if route=="owned-relay" else n)
        relayed=0 if unknown else n-direct
        return dict(peer_bytes=n,reused_bytes=reuse,origin_bytes=0,
                    direct_bytes=direct,relay_bytes=relayed,unknown_bytes=n if unknown else 0)
    rows=[]
    for i,t in enumerate(times):
        if i in missing:
            rows.append(dict(wall_elapsed_ms=t,observation="unavailable-or-rejected"));continue
        row=c(t);rows.append(dict(wall_elapsed_ms=t,observation="available",
                     status="success" if i==len(times)-1 else "downloading verified pieces",
                     completed_bytes=row["peer_bytes"]+row["reused_bytes"],**row))
    trace=dict(elapsed_ms=times[-1],interval_target_ms=10000,
               transfer_started_utc="2027-01-01T00:00:00Z",
               available_samples=len(rows)-len(missing),unavailable_or_rejected_samples=len(missing),
               final_sample_proven=final,samples=rows)
    transfer=c(times[-1])
    relay=route!="direct";forced=route=="forced-relay";policy="custom" if relay else "disabled"
    report=dict(result="pass",verified=True,source_sha=SOURCE,binary_sha256=BINARY,
                model=a.MODEL,sha256=a.PIN,bytes=a.SIZE,acquisition="p2p-transfer-or-verified-resume",probe_profile="Resume",
                relay_allowed=relay,requested_relay_policy=policy,confirmed_relay_policy=policy,
                requested_relay_only=forced,confirmed_relay_only=forced,
                requested_relay_auth_configured=relay,confirmed_relay_auth_configured=relay,
                relay_only_route_proven=forced,start_utc="2027-01-01T00:00:00Z",
                end_utc="2027-01-01T00:10:00Z",transfer=transfer,full_transfer_trace=trace,
                full_transfer_performance={**a.calculate(trace,route,a.SIZE,transfer),"scope":"synthetic"})
    if relay: report["owned_relay_config_sha256"]=CONFIG
    return report


class Controls(unittest.TestCase):
    def verify(self,r,route="direct",config=None,short=False):
        return a.verify(r,SOURCE,BINARY,route,config,allow_short=short)

    def test_dense_long(self):
        p=self.verify(fixture())["performance"]
        self.assertEqual(p["result"],"pass")
        self.assertEqual(p["minimum_rolling_verified_goodput_bps"],2200000)
        self.assertEqual(p["verified_goodput_bps"],2200000)
        self.assertEqual(p["rolling_windows"],13)
        self.assertTrue(p["long_window_proven"])
        self.assertEqual(p["max_observation_gap_ms"],15000)

    def test_short_never_long(self):
        r=fixture([0,15000,30000])
        self.assertEqual(self.verify(r)["result"],"fail")
        short=self.verify(r,short=True)
        self.assertEqual(short["result"],"pass")
        self.assertFalse(short["performance"]["long_window_proven"])

    def test_slow_tail_unknown_and_missing(self):
        r=fixture(slow=True)
        p=self.verify(r)["performance"]
        self.assertEqual(p["result"],"fail")
        self.assertGreaterEqual(p["verified_goodput_bps"],a.MIN)
        self.assertLess(p["minimum_rolling_verified_goodput_bps"],a.MIN)
        self.assertEqual(self.verify(fixture(unknown=True))["result"],"fail")
        p=self.verify(fixture(missing=(2,3)))["performance"]
        self.assertEqual(p["result"],"fail")
        self.assertEqual(p["max_observation_gap_ms"],45000)
        self.assertEqual(p["unavailable_samples"],2)

    def test_v15_post300_cadence_and_old_receipt_refused(self):
        dense=fixture(list(range(0,400001,10000)))
        result=self.verify(dense)
        self.assertEqual(result["result"],"pass")
        self.assertTrue(result["performance"]["post_300_coverage_proven"])
        self.assertEqual(result["performance"]["post_300_max_observation_gap_ms"],10000)
        old=fixture([*range(0,400000,15000),400000])
        result=self.verify(old)
        self.assertEqual(result["result"],"fail")
        self.assertFalse(result["performance"]["post_300_coverage_proven"])
        self.assertEqual(result["performance"]["post_300_max_observation_gap_ms"],15000)
        dense["full_transfer_trace"]["interval_target_ms"]=15000
        with self.assertRaises(a.AuditError):self.verify(dense)

    def test_explicit_route_policy(self):
        for route in ("owned-relay","forced-relay"):
            r=fixture(route=route)
            self.assertEqual(self.verify(r,route,CONFIG)["result"],"pass")
            with self.assertRaises(a.AuditError): self.verify(r,route,"d"*64)
            with self.assertRaises(a.AuditError): self.verify(r)
            r["confirmed_relay_auth_configured"]=False
            with self.assertRaises(a.AuditError): self.verify(r,route,CONFIG)

    def test_tampering_rejected(self):
        for key,value in [("rolling_windows",True),("max_observation_gap_ms",999),
                          ("long_window_proven",False),("route_proven","true")]:
            r=fixture();r["full_transfer_performance"][key]=value
            with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["full_transfer_trace"]["samples"][2]["peer_bytes"]=0
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["full_transfer_trace"]["samples"][2]["origin_bytes"]=1
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture(missing=(2,));r["full_transfer_trace"]["samples"][2]["peer_bytes"]=0
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["full_transfer_trace"]["samples"][2]["wall_elapsed_ms"]=15000
        with self.assertRaises(a.AuditError):self.verify(r)

    def test_final_receipt_and_hash_are_distinct(self):
        r=fixture(final=False)
        self.assertTrue(self.verify(r)["full_verified_model"])
        self.assertEqual(self.verify(r)["result"],"fail")
        r=fixture();r["transfer"]["peer_bytes"]-=1;r["transfer"]["reused_bytes"]+=1;r["transfer"]["direct_bytes"]-=1
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["verified"]=False
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["transfer_timeout"]=""
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["probe_profile"]="Cold"
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["relay_only_route_proven"]=True
        with self.assertRaises(a.AuditError):self.verify(r)
        r=fixture();r["source_sha"]="d"*40
        with self.assertRaises(a.AuditError):self.verify(r)

    def test_original_receipt_hash_duplicate_members(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.json";raw=json.dumps(fixture()).encode();p.write_bytes(raw)
            digest=hashlib.sha256(raw).hexdigest()
            self.assertEqual(self.verify(a.read_report(p,digest))["result"],"pass")
            with self.assertRaises(a.AuditError):a.read_report(p,"0"*64)
            raw=b'{"result":"pass","result":"fail"}';p.write_bytes(raw)
            with self.assertRaises(a.AuditError):a.read_report(p,hashlib.sha256(raw).hexdigest())


if __name__=="__main__":unittest.main(verbosity=2)
