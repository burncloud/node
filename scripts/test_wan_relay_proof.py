#!/usr/bin/env python3
"""Constructed controls only: these do not demonstrate a live network."""
import copy
import unittest

import wan_relay_proof as relay
import wan_report
import test_wan_report


class RelayOnlyTests(unittest.TestCase):
    def setUp(self):
        fixture = test_wan_report.ReportTests()
        fixture.setUp()
        self.ctx, self.sources, self.recv = fixture.ctx, fixture.s, fixture.recv
        self.ctx.update(mode="receive-relay", attempt=1, network_profile=relay.PROFILE)
        proof = self.recv["receiver"]
        proof.update(mode="receive-relay", receiver_parallelism=2,
                     receive_only_verified=True, receive_only_relay_allowed=True,
                     embedding_dimensions=384)
        for s in proof["sources"]:
            s.update(route="relay", last_route="relay",
                     sampled_route_bytes={"relay": s["bytes"], "direct": 0, "unknown": 0})
        self.receipt = dict(schema=1, context=self.ctx, profile=relay.PROFILE, uid=1001,
                            rule_sha256=relay.rule_digest(self.ctx, 1001), probe_packets=1,
                            benchmark_packets=8, rule_still_present=True, cleanup_verified=True)

    def verify(self, receiver=None, receipt=None):
        report = copy.deepcopy(self.recv if receiver is None else receiver)
        report["isolation"] = self.receipt if receipt is None else receipt
        return wan_report.verify(self.ctx, *self.sources, report)

    def test_positive_constructed_receipt(self):
        self.assertEqual(self.verify()["network_profile"], relay.PROFILE)
        self.assertEqual(self.verify()["verified_peer_bytes"], self.ctx["weight_size"])

    def test_owned_relay_pin_binds_all_three_report_bodies(self):
        pin="f"*64
        self.ctx["owned_relay_config_sha256"]=pin
        for raw in [*(x["source"] for x in self.sources),self.recv["receiver"]]:
            raw.update(owned_relay_config_sha256=pin,relay_policy="custom")
        report=self.verify()
        self.assertEqual(report["owned_relay_config_sha256"],pin)
        self.assertEqual(report["relay_policy"],"custom")
        for raw in [*(x["source"] for x in self.sources),self.recv["receiver"]]:
            raw["relay_policy"]="public"
            with self.assertRaises(ValueError):self.verify()
            raw["relay_policy"]="custom"
            raw["owned_relay_config_sha256"]="0"*64
            with self.assertRaises(ValueError):self.verify()
            raw["owned_relay_config_sha256"]=pin
            del raw["owned_relay_config_sha256"]
            with self.assertRaises(ValueError):self.verify()
            raw["owned_relay_config_sha256"]=pin
        # No pin in context is not evidence of an authorized custom relay.
        del self.ctx["owned_relay_config_sha256"]
        with self.assertRaises(ValueError):self.verify()

    def test_owned_relay_pin_rejected_without_exact_restricted_hosted_context(self):
        self.ctx["owned_relay_config_sha256"]="f"*64
        for key,value in (("mode","receive-direct"),("run",0),("attempt",2),
                          ("network_profile","unrestricted"),("owned_relay_config_sha256","bad")):
            bad=dict(self.ctx,**{key:value})
            with self.subTest(key=key),self.assertRaises(ValueError):wan_report.w.context(bad)

    def test_direct_and_unknown_route_rejected(self):
        for route in ("direct", "unknown"):
            bad = copy.deepcopy(self.recv)
            item = bad["receiver"]["sources"][0]
            item.update(route=route, last_route=route,
                        sampled_route_bytes={"relay": 0, "direct": 0, "unknown": 0})
            item["sampled_route_bytes"][route] = item["bytes"]
            with self.subTest(route=route), self.assertRaises(ValueError):
                self.verify(receiver=bad)

    def test_one_direct_byte_rejected(self):
        bad = copy.deepcopy(self.recv)
        item = bad["receiver"]["sources"][0]
        item.update(route="mixed", last_route="relay",
                    sampled_route_bytes={"relay": item["bytes"] - 1, "direct": 1, "unknown": 0})
        with self.assertRaises(ValueError):
            self.verify(receiver=bad)

    def test_missing_probe_or_cleanup_rejected(self):
        for key, value in (("probe_packets", 0), ("probe_packets", True),
                           ("benchmark_packets", -1), ("cleanup_verified", False),
                           ("rule_still_present", False), ("rule_sha256", "0"*64),
                           ("uid", 0), ("profile", "allow-relay")):
            bad = copy.deepcopy(self.receipt)
            bad[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.verify(receipt=bad)

    def test_wrong_run_or_missing_isolation_rejected(self):
        bad = copy.deepcopy(self.receipt)
        bad["context"]["run"] += 1
        with self.assertRaises(ValueError):
            self.verify(receipt=bad)
        with self.assertRaises(ValueError):
            self.verify(receipt={})
        bad = copy.deepcopy(self.receipt)
        bad["context"]["attempt"] = True
        with self.assertRaises(ValueError):
            self.verify(receipt=bad)
        self.ctx["attempt"] = 2
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_root_no_local_and_scope_exact(self):
        spec = relay.rule_spec(self.ctx, 1001)
        self.assertIn("create table inet bcnode_relay_123_1", spec)
        self.assertIn('meta skuid 1001 oifname != "lo" meta l4proto udp counter drop', spec)
        for uid in (0, True, -1, "1001"):
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                relay.rule_spec(self.ctx, uid)
        self.ctx["run"] = 0
        with self.assertRaises(ValueError):
            relay.rule_spec(self.ctx, 1001)


if __name__ == "__main__":
    unittest.main(verbosity=2)
