#!/usr/bin/env python3
"""No firewall or real network operations: simulated runner controls only."""
import copy
import json
from pathlib import Path
import tempfile
import sys
import subprocess
import time
import unittest

import wan_relay_scope as scope
import test_wan_relay_proof


def snapshot(ctx, count=0, *, uid=1001, rule_handle=3):
    name = scope.table_name(ctx)
    def match(key, op, right):
        return {"match": {"left": {"meta": {"key": key}}, "op": op, "right": right}}
    return {"nftables": [{"metainfo": {}},
        {"table": {"family": "inet", "name": name, "handle": 1}},
        {"chain": {"family": "inet", "table": name, "name": "egress", "handle": 2,
                   "type": "filter", "hook": "output", "prio": -100, "policy": "accept"}},
        {"rule": {"family": "inet", "table": name, "chain": "egress", "handle": rule_handle,
                  "expr": [match("skuid", "==", uid), match("oifname", "!=", "lo"),
                           match("l4proto", "==", 17), {"counter": {"packets": count, "bytes": count*24}},
                           {"drop": None}]}}]}


class FakeNft:
    def __init__(self, ctx):
        self.ctx = ctx
        self.exists = False
        self.count = 0
        self.rule_handle = 3
        self.created = self.deleted = 0

    def __call__(self, *args, payload=None):
        if args == ("-j", "list", "tables"):
            rows = snapshot(self.ctx)["nftables"][:2] if self.exists else [{"metainfo": {}}]
            return json.dumps({"nftables": rows}).encode()
        if args == ("-f", "-"):
            assert not self.exists and payload == scope.proof.rule_spec(self.ctx, 1001).encode()
            self.created += 1
            self.exists = True
            return b""
        if args[:4] == ("-j", "-nn", "-a", "list"):
            assert self.exists
            return json.dumps(snapshot(self.ctx, self.count, rule_handle=self.rule_handle)).encode()
        if args[:3] == ("delete", "table", "inet"):
            assert self.exists and args[3] == scope.table_name(self.ctx)
            self.deleted += 1
            self.exists = False
            return b""
        raise AssertionError(args)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        f = test_wan_relay_proof.RelayOnlyTests()
        f.setUp()
        self.ctx = f.ctx
        self.env = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                        RUNNER_OS="Linux", GITHUB_REPOSITORY="burncloud/node", GITHUB_RUN_ID="123",
                        GITHUB_RUN_ATTEMPT="1", GITHUB_SHA=self.ctx["candidate_source"])
        self.nft = FakeNft(self.ctx)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.marker = Path(tmp.name)/"scope.json"

    def enter(self, probe=None):
        def advance():
            self.nft.count += 1
        return scope.scoped_udp_block(self.ctx, ownership_path=self.marker, runner=self.nft, probe=probe or advance,
                                      local_dns=lambda: None, env=self.env, uid=1001)

    def test_success_and_cleanup(self):
        with self.enter() as receipt:
            self.nft.count += 3
        self.assertEqual(receipt["probe_packets"], 1)
        self.assertEqual(receipt["benchmark_packets"], 3)
        self.assertTrue(receipt["cleanup_verified"])
        self.assertEqual((self.nft.created, self.nft.deleted), (1, 1))
        self.assertFalse(self.marker.exists())

    def test_failed_probe_and_body_cleanup(self):
        with self.assertRaises(ValueError), self.enter(probe=lambda: None):
            self.fail("scope entered after a missing probe")
        self.assertEqual((self.nft.created, self.nft.deleted), (1, 1))
        with self.assertRaises(RuntimeError), self.enter():
            raise RuntimeError("synthetic benchmark failure")
        self.assertEqual((self.nft.created, self.nft.deleted), (2, 2))

    def test_rule_replaced_or_counter_regressed(self):
        with self.assertRaises(ValueError), self.enter():
            self.nft.rule_handle = 9
        with self.assertRaises(ValueError), self.enter():
            self.nft.count -= 1
        self.assertEqual((self.nft.created, self.nft.deleted), (2, 2))

    def test_never_touch_existing_or_nonhosted_table(self):
        self.nft.exists = True
        with self.assertRaises(ValueError), self.enter():
            self.fail("existing table was reused")
        self.assertEqual((self.nft.created, self.nft.deleted), (0, 0))
        self.nft.exists = False
        self.env["RUNNER_ENVIRONMENT"] = "self-hosted"
        with self.assertRaises(ValueError), self.enter():
            self.fail("self-hosted machine entered")
        self.assertEqual((self.nft.created, self.nft.deleted), (0, 0))

    def test_wrong_rule_snapshot_rejected(self):
        base = snapshot(self.ctx)
        for key, value in (("hook", "input"), ("prio", 10), ("policy", "drop")):
            s = copy.deepcopy(base)
            s["nftables"][2]["chain"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                scope.table_snapshot(json.dumps(s), self.ctx, 1001)
        for idx, value in ((0, {"match": {}}), (4, {"accept": None})):
            s = copy.deepcopy(base)
            s["nftables"][3]["rule"]["expr"][idx] = value
            with self.subTest(idx=idx), self.assertRaises(ValueError):
                scope.table_snapshot(json.dumps(s), self.ctx, 1001)

    def test_fallback_cleans_only_exact_owned_table(self):
        scope.w.write_new(self.marker, scope.w.encode(scope.ownership_record(self.ctx, 1001)))
        self.nft.exists = True
        scope.cleanup_owned(self.ctx, self.marker, runner=self.nft, env=self.env, uid=1001)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.nft.deleted, 1)
        scope.cleanup_owned(self.ctx, self.marker, runner=self.nft, env=self.env, uid=1001)
        self.assertEqual(self.nft.deleted, 1)
        self.nft.exists = True
        scope.w.write_new(self.marker, scope.w.encode({"unexpected": True}))
        with self.assertRaises(ValueError):
            scope.cleanup_owned(self.ctx, self.marker, runner=self.nft, env=self.env, uid=1001)
        self.assertEqual(self.nft.deleted, 1)

    def test_receiver_process_group_real_synthetic_child(self):
        rc=scope.run_receiver_group([sys.executable,"-c","import sys; assert sys.stdin.buffer.read()==b'local'; sys.exit(7)"],b"local",5)
        self.assertEqual(rc,7)
        with self.assertRaises(subprocess.TimeoutExpired):
            scope.run_receiver_group([sys.executable,"-c","import time; time.sleep(30)"],b"",.1)

    def test_receiver_group_timeout_stops_nested_synthetic_child(self):
        # Only our own short-lived process group; no network or privileged action.
        with tempfile.TemporaryDirectory() as d:
            marker=Path(d)/"child.json"
            code=("import subprocess,sys,time,json,pathlib; "
                  "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(15)']); "
                  "stat=pathlib.Path('/proc/'+str(p.pid)+'/stat').read_text().rsplit(')',1)[1].split(); "
                  "pathlib.Path(sys.argv[1]).write_text(json.dumps([p.pid,stat[19]])); "
                  "time.sleep(15)")
            with self.assertRaises(subprocess.TimeoutExpired):
                scope.run_receiver_group([sys.executable,"-c",code,str(marker)],b"",1)
            pid,start=json.loads(marker.read_text())
            deadline=time.monotonic()+2
            while time.monotonic()<deadline:
                try:
                    stat=(Path("/proc")/str(pid)/"stat").read_text().rsplit(")",1)[1].split()
                    if stat[19]!=start or stat[0] in ("Z","X"):
                        break
                except FileNotFoundError:
                    break
                time.sleep(.05)
            else:
                self.fail("original synthetic descendant still active after receiver timeout")

    def test_dns_requires_loopback_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"resolv.conf"
            p.write_text("nameserver 127.0.0.53\nnameserver ::1\n")
            scope.local_resolver_only(p)
            p.write_text("nameserver 127.0.0.53\nnameserver 8.8.8.8\n")
            with self.assertRaises(ValueError):
                scope.local_resolver_only(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
