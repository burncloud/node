"""Bounded redacted diagnostic/terminal envelope controls; no network."""
import base64
import copy
import json
import unittest
import wan_host as h
import wan_artifact as a

class HostDiagnostics(unittest.TestCase):
    def setUp(self):
        self.ctx={"repo":"burncloud/node","repository_id":1509643078,"run":123,"attempt":2,
                  "candidate_source":"a"*40,"candidate_run":456,"candidate_artifact":789,
                  "candidate_zip_sha256":"b"*64,"candidate_archive_sha256":"c"*64,
                  "binary_sha256":"d"*64,"weight_sha256":"e"*64,"weight_size":45949216,"mode":"receive-direct"}
    def ticket(self,addrs):
        raw=json.dumps({"addr":{"id":"synthetic","addrs":addrs},"cap":"f"*64,"content":{}}).encode()
        return "burncloud1_"+base64.urlsafe_b64encode(raw).decode().rstrip("=")
    def test_route_categories_never_contain_address_or_capability(self):
        ticket=self.ticket([{"Ip":"127.0.0.1:1234"},{"Ip":"10.0.0.1:345"},{"Ip":"8.8.8.8:222"},
                            {"Ip":"[::1]:999"},{"Ip":"[2606:4700::1111]:99"},{"Relay":"https://example.invalid"},
                            {"Ip":"not-an-ip:1234"},{"unknown":"secret"}])
        self.assertEqual(h.ticket_route_counts(ticket),{"loopback":2,"non_global":1,"global":2,"relay":1,"unknown":2})
        self.assertNotIn("8.8.8.8",str(h.ticket_route_counts(ticket)))
        self.assertEqual(h.ticket_route_counts("bad")["unknown"],1)
        self.assertEqual(h.ticket_route_counts(self.ticket([{"Ip":"10.0.0.1:0"}]))["unknown"],1)
        self.assertEqual(h.ticket_route_counts(self.ticket([{"Ip":"127.0.0.1:8"}]*65))["unknown"],1)
    def test_child_receipt_exact_schema_and_types(self):
        good={"schema":2,"result":"inconclusive","phase":"transfer","reason":"no_reachable_peer_piece_table",
              "http_status":400,"peer_bytes_observed":0,
              "observation":{"scope":"fetch_reply","last_stage":"finding peers","terminal_state":"interrupted","endpoint_initialized":True,
                  "poll_samples":100,"receiver_parallelism":2,"max_retries":2,"process_before_cleanup":"running","transfer_elapsed_ms":120000}}
        self.assertEqual(h.validate_child_diagnostic(good,100),good)
        for key,bad in (("phase","raw-address"),("reason","burncloud1_secret"),("http_status",False),
                        ("peer_bytes_observed",101),("schema",True),("result","pass")):
            with self.subTest(key=key),self.assertRaises(ValueError):h.validate_child_diagnostic({**good,key:bad},100)
        with self.assertRaises(ValueError):h.validate_child_diagnostic({**good,"url":"secret"},100)
        for key,bad in (("scope","private URL"),("last_stage","burncloud1_secret"),("terminal_state","secret"),("endpoint_initialized",1),
                        ("poll_samples",65536),("receiver_parallelism",17),("max_retries",True),("process_before_cleanup","private pid"),
                        ("transfer_elapsed_ms",86500001)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                h.validate_child_diagnostic({**good,"observation":{**good["observation"],key:bad}},100)
        with self.assertRaises(ValueError):h.validate_child_diagnostic({**good,"observation":{**good["observation"],"raw":"secret"}},100)
    def test_terminal_failure_is_bound_and_never_success_envelope(self):
        failed={"schema":1,"context":self.ctx,"kernel":"1"*64,
                "failure":h.fallback_diagnostic("receiver_process","rejected"),"ticket_route_counts":[]}
        self.assertTrue(a.validate_terminal_report(self.ctx,failed))
        self.assertNotIn("receiver",failed)
        good={"schema":1,"context":self.ctx,"kernel":"1"*64,"receiver":{"verified":True}}
        self.assertTrue(a.validate_terminal_report(self.ctx,good))
        for change in ({"context":{**self.ctx,"run":999}},{"kernel":"bad"},{"schema":True},
                       {"receiver":{"verified":True}},{"failure":{"result":"pass"}}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                a.validate_terminal_report(self.ctx,{**failed,**change})
        with self.assertRaises(ValueError):a.validate_terminal_report(self.ctx,{**good,"receiver":{"verified":False}})

if __name__=="__main__":unittest.main(verbosity=2)
