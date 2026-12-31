#!/usr/bin/env python3
"""Synthetic policy tests and optional real loopback with pinned candidate ELF."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import queue
import subprocess
import struct
import sys
import tempfile
import threading
import unittest

def load(name, file):
    here=Path(__file__).resolve().parent
    spec=importlib.util.spec_from_file_location(name,here/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

r=load("receiver","physical-wan-model-receiver.py")
def fixture(path):
    # Four synthetic 4 MiB pieces plus GGUF header; the 10-second test at a
    # 1 MiB/s source cap cannot accidentally complete the whole fixture.
    piece=4*1024**2
    def text(s):
        b=s.encode()
        return struct.pack("<Q",len(b))+b
    h=b"GGUF"+struct.pack("<IQQ",3,1,1)+text("general.architecture")+struct.pack("<I",8)+text("llama")
    h+=text("test.weight")+struct.pack("<IQIQ",1,4*piece//4,0,0)
    h+=b"\0"*((-len(h))%32)
    with path.open("xb") as f:
        f.write(h)
        for n in (29,31,37,41):f.write(bytes([n])*piece)
    return r.sha(path),path.stat().st_size


class Controls(unittest.TestCase):
    def samples(self, rate=33554432, reuse=0):
        return [{"elapsed_ms":i*15000,"peer_bytes":i*rate,"reused_bytes":reuse,
                 "origin_bytes":0,"direct_bytes":i*rate,"relay_bytes":0,"unknown_bytes":0}
                for i in range(21)]

    def test_cold_resume_and_source_window(self):
        cold=r.probe_gate(self.samples(),"cold")
        self.assertEqual(cold["result"],"pass")
        self.assertEqual(cold["origin_bytes"],0)
        self.assertEqual(cold["verified_cache_bytes"],20*33554432)
        self.assertFalse(cold["verified"])
        warm=r.probe_gate(self.samples(reuse=76*1024**2),"resume")
        self.assertEqual(warm["result"],"pass")
        self.assertEqual(r.probe_gate(self.samples(),"resume")["result"],"fail")
        self.assertEqual(r.probe_gate(self.samples(reuse=1),"cold")["result"],"fail")
        self.assertEqual(r.lease_plan(warm,1800,320,3600)["transfer_seconds"],1360)
        with self.assertRaises(r.Refused):r.lease_plan(warm,600,320,3600)
        slow={**warm,"recent_verified_goodput_bps":524288}
        with self.assertRaises(r.Refused):r.lease_plan(slow,3600,320,3600)
        self.assertEqual(r.lease_plan(slow,7200,320,7200)["transfer_seconds"],6760)
        with self.assertRaises(r.Refused):r.lease_plan(slow,7201,320,7200)

    def test_speed_origin_and_time_fail_closed(self):
        self.assertEqual(r.probe_gate(self.samples(4194304),"cold")["result"],"fail")
        samples=self.samples()
        for row in samples[:5]:row["peer_bytes"]=row["direct_bytes"]=0
        self.assertEqual(r.probe_gate(samples,"cold")["result"],"fail")
        samples=self.samples();samples[3]["origin_bytes"]=1
        with self.assertRaises(r.Refused):r.probe_gate(samples,"cold")
        samples=self.samples();samples[-1]["elapsed_ms"]=299999
        with self.assertRaises(r.Refused):r.probe_gate(samples,"cold")
        samples=self.samples();samples[5]["direct_bytes"]=0;samples[5]["relay_bytes"]=samples[5]["peer_bytes"]
        with self.assertRaises(r.Refused):r.probe_gate(samples,"cold")

    def test_route_and_sampling_evidence_gate(self):
        # Before this gate both these false positive direct probes passed:
        # verified bytes with no route attribution, and sparse 45s samples.
        samples=self.samples()
        for v in samples:
            v["unknown_bytes"]=v["direct_bytes"];v["direct_bytes"]=0
        failed=r.probe_gate(samples,"cold")
        self.assertEqual(failed["result"],"fail")
        self.assertFalse(failed["route_proven"])
        self.assertGreaterEqual(failed["verified_goodput_bps"],r.MIN_RATE)
        self.assertEqual(r.probe_gate(samples,"cold",relay=True)["result"],"fail")
        sparse=[dict(elapsed_ms=t,peer_bytes=t*800,reused_bytes=0,origin_bytes=0,
                     direct_bytes=t*800,relay_bytes=0,unknown_bytes=0)
                for t in [0,30000,75000,120000,165000,180000,225000,270000,300000]]
        failed=r.probe_gate(sparse,"cold")
        self.assertEqual(failed["result"],"fail")
        self.assertEqual(failed["max_observation_gap_ms"],45000)
        self.assertTrue(failed["route_proven"])
        startup=self.samples()[3:]
        failed=r.probe_gate(startup,"cold")
        self.assertEqual(failed["result"],"fail")
        self.assertEqual(failed["max_observation_gap_ms"],45000)
        relay=self.samples()
        for v in relay:
            v["relay_bytes"]=v["direct_bytes"];v["direct_bytes"]=0
        self.assertEqual(r.probe_gate(relay,"cold")["result"],"fail")
        self.assertTrue(r.probe_gate(relay,"cold",relay=True,force=True)["route_proven"])
        self.assertEqual(r.probe_gate(relay,"cold",relay=True,force=True)["result"],"pass")
        mixed=self.samples()
        for v in mixed:
            v["relay_bytes"]=v["direct_bytes"]//2;v["direct_bytes"]-=v["relay_bytes"]
        self.assertEqual(r.probe_gate(mixed,"cold",relay=True)["result"],"pass")
        self.assertEqual(r.probe_gate(mixed,"cold",relay=True,force=True)["result"],"fail")
        self.assertFalse(r.route_proven(samples[-1],False,False))
        self.assertFalse(r.route_proven(samples[-1],True,True))
        self.assertTrue(r.route_proven(mixed[-1],True,False))

    def test_full_acquisition_timing_not_probe_replay(self):
        good=self.samples()
        p=r.full_progress(good)
        self.assertEqual(p["result"],"pass")
        self.assertTrue(p["long_window_proven"])
        self.assertGreater(p["rolling_windows"],0)
        short=r.full_progress(good[:3])
        self.assertEqual(short["result"],"pass")
        self.assertFalse(short["long_window_proven"])
        self.assertIsNone(short["minimum_rolling_verified_goodput_bps"])
        slow=self.samples(4194304)
        self.assertEqual(r.full_progress(slow)["result"],"fail")
        degraded=self.samples()
        # Plenty of earlier fast data hides a bad final rolling window if
        # only the overall throughput is checked.
        for i in range(12,len(degraded)):
            v=degraded[i]
            v["peer_bytes"]=v["direct_bytes"]=degraded[11]["peer_bytes"]+(i-11)*4194304
        p=r.full_progress(degraded)
        self.assertGreaterEqual(p["verified_goodput_bps"],r.MIN_RATE)
        self.assertLess(p["minimum_rolling_verified_goodput_bps"],r.MIN_RATE)
        self.assertEqual(p["result"],"fail")
        unknown=self.samples()
        for v in unknown:v["unknown_bytes"]=v["direct_bytes"];v["direct_bytes"]=0
        self.assertEqual(r.full_progress(unknown)["result"],"fail")
        self.assertFalse(r.full_progress(unknown)["route_proven"])
        rows=[good[0]]
        r.append_full_sample(rows,{**good[0],"peer_bytes":1,"direct_bytes":1})
        self.assertEqual(len(rows),1)
        with self.assertRaises(r.Refused):r.append_full_sample(rows,good[0])
        with self.assertRaises(r.Refused):r.full_progress([good[1],good[0]])
        self.assertEqual(r.full_progress(good[::3])["max_observation_gap_ms"],45000)
        self.assertEqual(r.full_progress(good[::3])["result"],"fail")

    def test_v15_absolute_sampling_and_observed_cadence(self):
        self.assertEqual(r.next_sample_wait(0, 900), 10)
        self.assertEqual(r.next_sample_wait(12.5, 900), 7.5)
        self.assertEqual(r.next_sample_wait(899.5, 900), 0.5)
        self.assertEqual(r.next_sample_wait(901, 900), 0)
        def rows(times):
            return [dict(elapsed_ms=t,peer_bytes=t*1000,reused_bytes=0,
                         origin_bytes=0,direct_bytes=t*1000,relay_bytes=0,unknown_bytes=0)
                    for t in times]
        dense=r.full_progress(rows(range(0, 400001, 10000)))
        self.assertEqual(dense["result"],"pass")
        self.assertEqual(dense["interval_target_ms"],10000)
        self.assertEqual(dense["post_300_max_observation_gap_ms"],10000)
        self.assertTrue(dense["post_300_coverage_proven"])
        historic=r.full_progress(rows([*range(0, 400000, 15000),400000]))
        self.assertEqual(historic["result"],"fail")
        self.assertGreaterEqual(historic["minimum_rolling_verified_goodput_bps"],r.MIN_RATE)
        self.assertEqual(historic["post_300_max_observation_gap_ms"],15000)
        self.assertFalse(historic["post_300_coverage_proven"])
        dropped=r.full_progress(rows(t for t in range(0,400001,10000) if t!=350000))
        self.assertEqual(dropped["result"],"fail")
        self.assertEqual(dropped["post_300_max_observation_gap_ms"],20000)

    def test_policy_route_and_isolation(self):
        state={"receive_only":True,"relay":False,"relay_policy":"disabled","relay_auth_configured":False,
               "relay_only":False,"shares":[],"peers":[],"uploaded":0}
        r.receiver_status(state,False,False)
        with self.assertRaises(r.Refused):r.receiver_status({**state,"uploaded":1},False,False)
        snapshot={"model":r.MODEL,"digest":"sha256:"+r.PIN,"total":r.SIZE,"completed":10,"peer_bytes":10,
                  "reused_bytes":0,"origin_bytes":0,"sources":[{"bytes":10,"sampled_route_bytes":{"direct":10,"relay":0,"unknown":0}}]}
        self.assertEqual(r.sample({"active":[snapshot]},0,r.PIN,r.SIZE,False,False)["direct_bytes"],10)
        with self.assertRaises(r.Refused):r.sample({"active":[snapshot]},0,r.PIN,r.SIZE,True,True)
        snapshot["sources"][0]["sampled_route_bytes"]={"direct":0,"relay":10,"unknown":0}
        with self.assertRaises(r.Refused):r.sample({"active":[snapshot]},0,r.PIN,r.SIZE,False,False)
        with self.assertRaises(r.Refused):r.sample({"active":[snapshot]},0,r.PIN,r.SIZE,True,True)
        self.assertEqual(r.sample({"active":[snapshot],"network_observation":{"bound_ipv4":False,"bound_ipv6":False}},0,r.PIN,r.SIZE,True,True)["relay_bytes"],10)

    def test_private_root_no_adoption_or_discard(self):
        prior=os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as t:
                parent=Path(t)
                unmarked=parent/"unmarked";unmarked.mkdir(mode=0o700)
                (unmarked/"existing").write_bytes(b"owner-data")
                with self.assertRaises(OSError):r.private_root(unmarked,"resume")
                self.assertFalse((unmarked/"receiver.lock").exists())
                self.assertEqual((unmarked/"existing").read_bytes(),b"owner-data")
                root,lock=r.private_root(parent/"new","cold")
                os.close(lock)
                keep=root/"partial";keep.write_bytes(b"verified-part")
                root2,lock=r.private_root(root,"resume");os.close(lock)
                self.assertEqual(root2,root)
                self.assertEqual(keep.read_bytes(),b"verified-part")
                with self.assertRaises(r.Refused):r.private_root(root,"cold")
                with self.assertRaises(r.Refused):r.private_root(root,"resume",pin="0"*64)
                self.assertEqual(keep.read_bytes(),b"verified-part")
                target=parent/"private";target.write_bytes(b"synthetic")
                symlink=parent/"link";symlink.symlink_to(target)
                with self.assertRaises(OSError):r.private_fd(symlink,100)
        finally:os.umask(prior)


def actual(binary, binary_sha):
    assert r.sha(binary)==binary_sha
    with tempfile.TemporaryDirectory(prefix="bc-synthetic-reverse-") as t:
        root=Path(t);os.umask(0o077)
        weight=root/"synthetic.gguf";pin,size=fixture(weight)
        work=root/"source-work"
        env={"HOME":str(root),"PATH":str(root),"BURNCLOUD_P2P_UPLOAD_BPS":"1048576"}
        proc=subprocess.Popen([str(binary),"seed-once","--file",str(weight),"--sha256",pin,"--bytes",str(size),
                               "--bind-ip","127.0.0.1","--work-dir",str(work),"--seconds","60","--min-ready-seconds","15"],
                              env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        lock=fd=None
        try:
            ready=queue.Queue(maxsize=1)
            threading.Thread(target=lambda:ready.put(proc.stdout.readline()),daemon=True).start()
            receipt=json.loads(ready.get(timeout=20))
            assert receipt["seed_ready"] is True
            # Only new synthetic local grant, never read or return contents.
            fd=r.private_fd(work/"ticket.private",65536);st=os.fstat(fd)
            fingerprint=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            recv,lock=r.private_root(root/"receiver","cold",pin,size)
            recv_env={"HOME":str(recv),"PATH":str(recv),"BURNCLOUD_MODELS":str(recv/"models"),
                       "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                       "BURNCLOUD_HOST":"127.0.0.1:0","BURNCLOUD_P2P":"receive-direct","BURNCLOUD_P2P_PARALLELISM":"6"}
            # Short test-only interruption cannot pass the public 300-second gate.
            partial=r.attempt(binary,recv_env,fd,fingerprint,False,False,10,pin,size,probe=True)
            assert partial["result"]=="observed",partial
            try:r.probe_gate(partial["samples"],"cold",size)
            except r.Refused:pass
            else:raise AssertionError("short probe became WAN acceptance")
            reused=partial["samples"][-1]["peer_bytes"]
            assert 4*1024**2<=reused<size,partial
            full=r.attempt(binary,recv_env,fd,fingerprint,False,False,40,pin,size)
            assert full["result"]=="pass" and full["verified"] is True and full["route_proven"] is True and full["origin_bytes"]==0 and full["reused_bytes"]>=reused and full["peer_bytes"]>0 and full["direct_bytes"]==full["peer_bytes"] and full["relay_bytes"]==full["unknown_bytes"]==0 and full["performance"]["result"]=="pass" and full["performance"]["long_window_proven"] is False and len(full["samples"])>=2,full
            assert (recv/"models"/"blobs"/("sha256-"+pin)).is_file()
            print(json.dumps({"result":"pass","scope":"real isolated synthetic loopback reverse receiver, not WAN/GPU","probe_peer_bytes":reused,"full_peer_bytes":full["peer_bytes"],"full_reused_bytes":full["reused_bytes"],"full_origin_bytes":full["origin_bytes"],"full_sha":True,"full_direct_route_proven":full["route_proven"],"full_direct_bytes":full["direct_bytes"],"full_unknown_bytes":full["unknown_bytes"],"full_performance":full["performance"],"full_samples":len(full["samples"]),"short_probe_refused":True,"binary_sha256":binary_sha}))
        finally:
            if fd is not None:os.close(fd)
            if lock is not None:os.close(lock)
            r.stop(proc)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--binary",type=Path)
    p.add_argument("--binary-sha256")
    a=p.parse_args()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():raise SystemExit(1)
    if a.binary:
        assert a.binary_sha256
        actual(a.binary.resolve(strict=True),a.binary_sha256)
