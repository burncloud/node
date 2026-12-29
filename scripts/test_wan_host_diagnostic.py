"""Bounded redacted diagnostic/terminal envelope controls; no network."""
import base64
import copy
import json
import unittest
import wan_host as h
import wan_artifact as a
import wan_route_observation as route_observation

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
        good={"schema":4,"result":"inconclusive","phase":"transfer","reason":"no_reachable_peer_piece_table",
              "http_status":400,"peer_bytes_observed":0,"accounting":None,
              "observation":{"scope":"fetch_reply","last_stage":"finding peers","terminal_state":"interrupted","endpoint_initialized":True,
                  "poll_samples":100,"receiver_parallelism":2,"max_retries":2,"process_before_cleanup":"running","transfer_elapsed_ms":120000,
                  "verified_progress_events":0,"first_verified_progress_ms":None,"last_verified_progress_ms":None,
                  "verified_peer_bytes_in_timed_polls":0,"time_since_last_verified_progress_ms":None}}
        self.assertEqual(h.validate_child_diagnostic(good,100),good)
        for key,bad in (("phase","raw-address"),("reason","burncloud1_secret"),("http_status",False),
                        ("peer_bytes_observed",101),("schema",True),("schema",3),("result","pass")):
            with self.subTest(key=key),self.assertRaises(ValueError):h.validate_child_diagnostic({**good,key:bad},100)
        with self.assertRaises(ValueError):h.validate_child_diagnostic({**good,"url":"secret"},100)
        for key,bad in (("scope","private URL"),("last_stage","burncloud1_secret"),("terminal_state","secret"),("endpoint_initialized",1),
                        ("poll_samples",65536),("receiver_parallelism",17),("max_retries",True),("process_before_cleanup","private pid"),
                        ("transfer_elapsed_ms",86500001)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                h.validate_child_diagnostic({**good,"observation":{**good["observation"],key:bad}},100)
        with self.assertRaises(ValueError):h.validate_child_diagnostic({**good,"observation":{**good["observation"],"raw":"secret"}},100)
    def test_partial_functional_proof_is_bounded_and_never_success(self):
        good={"schema":4,"result":"inconclusive","phase":"accounting","reason":"insufficient_verified_sources",
              "http_status":None,"peer_bytes_observed":100,
              "observation":{"scope":"postcondition","last_stage":"verifying sha256 digest","terminal_state":"success","endpoint_initialized":True,
                  "poll_samples":20,"receiver_parallelism":2,"max_retries":0,"process_before_cleanup":"running","transfer_elapsed_ms":9100,
                  "verified_progress_events":3,"first_verified_progress_ms":500,"last_verified_progress_ms":9000,
                  "verified_peer_bytes_in_timed_polls":100,"time_since_last_verified_progress_ms":100},
              "accounting":{"weight_verified":True,"peer_bytes":100,"origin_bytes":0,"reused_bytes":0,
                            "positive_source_count":1,"required_source_count":2,"sampled_route_bytes":{"direct":0,"relay":100,"unknown":0},
                            "embedding_dimensions":384,"receive_only_verified":True}}
        self.assertEqual(h.validate_child_diagnostic(good,100),good)
        for key,bad in (("verified_progress_events",21),("verified_progress_events",True),
                        ("first_verified_progress_ms",9001),("last_verified_progress_ms",9200),
                        ("verified_peer_bytes_in_timed_polls",101),("time_since_last_verified_progress_ms",101)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                h.validate_child_diagnostic({**good,"observation":{**good["observation"],key:bad}},100)
        for key,bad in (("positive_source_count",2),("peer_bytes",101),("weight_verified",1),
                        ("sampled_route_bytes",{"direct":0,"relay":99,"unknown":0}),
                        ("receive_only_verified",1),("origin_bytes",1),("embedding_dimensions",383)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                h.validate_child_diagnostic({**good,"accounting":{**good["accounting"],key:bad}},100)
        with self.assertRaises(ValueError):h.validate_child_diagnostic({**good,"accounting":None},100)

    def test_direct_route_assessment_is_not_a_connectivity_verdict(self):
        private={"loopback":0,"non_global":2,"global":0,"relay":0,"unknown":0}
        routes=[private.copy(),private.copy()]
        diag={"schema":4,"result":"inconclusive","phase":"transfer","reason":"no_reachable_peer_piece_table",
              "peer_bytes_observed":0,"observation":{"endpoint_initialized":True,"last_stage":"finding peers",
              "terminal_state":"interrupted","verified_progress_events":0,"verified_peer_bytes_in_timed_polls":0}}
        assess=route_observation.assessment
        self.assertEqual(assess("receive-direct",diag,routes),"no_global_direct_address_advertised")
        self.assertEqual(assess("direct",diag,routes),"no_global_direct_address_advertised")
        for mode in ("relay","receive-relay"):
            self.assertEqual(assess(mode,diag,routes),"not_established")
        for field in ("global","relay","unknown"):
            altered=copy.deepcopy(routes);altered[1][field]=1
            self.assertEqual(assess("receive-direct",diag,altered),"not_established")
        for change in ({"reason":"request_timeout"},{"peer_bytes_observed":1},{"peer_bytes_observed":False},
                       {"observation":{**diag["observation"],"verified_progress_events":1}},
                       {"observation":{**diag["observation"],"endpoint_initialized":False}}):
            self.assertEqual(assess("receive-direct",{**diag,**change},routes),"not_established")
        self.assertEqual(assess("receive-direct",diag,[]),"not_established")
        self.assertEqual(assess("receive-direct",diag,[private,{k:0 for k in private}]),"not_established")
        failed={"schema":1,"context":self.ctx,"kernel":"1"*64,"failure":diag,"ticket_route_counts":routes,
                "direct_route_assessment":"no_global_direct_address_advertised"}
        self.assertTrue(a.validate_terminal_report(self.ctx,failed))
        historic={k:v for k,v in failed.items() if k!="direct_route_assessment"}
        self.assertTrue(a.validate_terminal_report(self.ctx,historic))
        with self.assertRaises(ValueError):a.validate_terminal_report(self.ctx,{**failed,"direct_route_assessment":"not_established"})
        for bad in ({"global":True},{"global":65},{"global":-1},{"global":"raw-address"},{"address":"private"},
                    {"non_global":64,"loopback":1}):
            mutated=[private.copy(),{**private,**bad}]
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                a.validate_terminal_report(self.ctx,{**failed,"ticket_route_counts":mutated})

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
