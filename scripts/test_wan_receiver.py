"""Offline negative controls for receive-only proof; no real network or weights."""
import base64
import json
import io
import http.client
import http.server
import threading
import urllib.error
from pathlib import Path
import runpy
import tempfile
import unittest

r = runpy.run_path(str(Path(__file__).with_name("benchmark-peer-receiver.py")))
class ReceiveTests(unittest.TestCase):
    def test_capability_scan_rejects_ticket_raw_grant_binary_grant_and_files(self):
        cap = "abcd" * 16
        payload=base64.urlsafe_b64encode(json.dumps({"cap":cap}).encode()).decode().rstrip("=")
        ticket="burncloud1_"+payload
        secrets=r["receive_only_secrets"]([ticket])
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); self.assertTrue(r["inspect_receive_only_output"](p,secrets))
            f=p/"safe"; f.write_bytes(b"fixture"); self.assertTrue(r["inspect_receive_only_output"](p,secrets))
            for bad in (ticket.encode(),cap.encode(),bytes.fromhex(cap)):
                f.write_bytes(b"prefix"+bad+b"suffix")
                with self.assertRaises(RuntimeError):r["inspect_receive_only_output"](p,secrets)
            f.unlink()
            for reserved in ("state.json","identity.key","identity.port"):
                f=p/reserved;f.write_bytes(b"")
                with self.assertRaises(RuntimeError):r["inspect_receive_only_output"](p,secrets)
                f.unlink()
                f.mkdir()
                with self.assertRaises(RuntimeError):r["inspect_receive_only_output"](p,secrets)
                f.rmdir()
            f=p/"target";f.write_bytes(b"safe");(p/"link").symlink_to(f)
            with self.assertRaises(RuntimeError):r["inspect_receive_only_output"](p,secrets)

    def test_state_embedding_require_exact_valid_types(self):
        verify=r["verify_receive_only_status"]; good={"receive_only":True,"relay":False,"shares":[],"peers":[],"uploaded":0}
        verify(good)
        verify({**good,"relay":True},True)
        with self.assertRaises(RuntimeError):verify({**good,"relay":True},False)
        with self.assertRaises(RuntimeError):verify(good,True)
        for key,val in (("receive_only",1),("shares",[{}]),("peers",[{}]),("uploaded",False),("uploaded",1)):
            with self.subTest(key=key,val=val),self.assertRaises(RuntimeError):verify({**good,key:val})
        embed=r["verify_embedding"];self.assertEqual(embed({"embeddings":[[0.5]*384]}),384)
        for v in ([0]*384,[1]*383,[1]*383+[float("inf")],[False]*384):
            with self.assertRaises(RuntimeError):embed({"embeddings":[v]})

    def test_http_failure_reason_is_closed_and_body_never_returned(self):
        classify=r["classify_http_failure"]
        def err(body):
            return urllib.error.HTTPError("http://127.0.0.1:1/api/p2p/fetch",400,"error",{},io.BytesIO(body))
        self.assertEqual(classify(err(b'{"error":"no reachable peer provided the pinned piece table"}')),
                         "no_reachable_peer_piece_table")
        for body in (b'{"error":"burncloud1_sensitive-ticket"}',b'not-json',b'x'*5000,
                     b'{"error":"no reachable peer provided the pinned piece table: private address"}'):
            self.assertEqual(classify(err(body)),"http_error")
        with tempfile.TemporaryDirectory() as t:
            output=Path(t)/"diag.json";diag=r["Diagnostic"](output,100)
            diag.mark("transfer");diag.reason="no_reachable_peer_piece_table";diag.http_status=400
            diag.observe([{"peer_bytes":9},{"peer_bytes":True},{"peer_bytes":120},{"private":"secret"}])
            diag.write_failure()
            self.assertEqual(json.loads(output.read_text()),{"schema":4,"result":"inconclusive",
                "phase":"transfer","reason":"no_reachable_peer_piece_table","http_status":400,"peer_bytes_observed":9,"accounting":None,
                "observation":{"scope":"not_applicable","last_stage":"unknown","terminal_state":"none","endpoint_initialized":None,
                    "poll_samples":0,"receiver_parallelism":None,"max_retries":0,"process_before_cleanup":"not_started","transfer_elapsed_ms":None,
                    "verified_progress_events":0,"first_verified_progress_ms":None,"last_verified_progress_ms":None,
                    "verified_peer_bytes_in_timed_polls":0,"time_since_last_verified_progress_ms":None}})
            with self.assertRaises(FileExistsError):diag.write_failure()

    def test_closed_request_error_classifier_including_wrapped_timeouts(self):
        classify=r["classify_request_failure"]
        secret="burncloud1_secret-private-address"
        cases=[(TimeoutError(secret),"request_timeout"),
               (urllib.error.URLError(TimeoutError(secret)),"request_timeout"),
               (http.client.RemoteDisconnected(secret),"loopback_disconnected"),
               (ConnectionRefusedError(secret),"loopback_refused"),
               (urllib.error.URLError(ConnectionResetError(secret)),"loopback_reset"),
               (http.client.IncompleteRead(b"secret"),"loopback_incomplete_response"),
               (json.JSONDecodeError(secret,"",0),"invalid_json_response"),
               (urllib.error.URLError(secret),"loopback_transport_error"),
               (RuntimeError(secret),"request_error")]
        for err, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(classify(err),expected)
                self.assertNotIn(secret,classify(err))

    def test_real_isolated_loopback_failure_types(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                if self.path=="/disconnect":
                    self.close_connection=True
                else:
                    self.send_response(200);self.end_headers();self.wfile.write(b"synthetic-invalid-json")
        server=http.server.HTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            host="http://127.0.0.1:"+str(server.server_port)
            for path, expected in (("/disconnect","loopback_disconnected"),("/invalid","invalid_json_response")):
                with self.assertRaises(Exception) as exc:r["request"](host,path,timeout=2)
                self.assertEqual(r["classify_request_failure"](exc.exception),expected)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_observation_retains_only_bounded_types_and_labels(self):
        diag=r["Diagnostic"](None,100)
        diag.observe_status({"node_id":"","active":[{"status":"finding peers","retries":2,"peer_bytes":0}]})
        self.assertIs(diag.node_initialized,False)
        self.assertEqual(diag.stage,"finding peers")
        diag.observe_status({"node_id":"a"*64,"active":[{"status":"downloading verified pieces","peer_bytes":9,"retries":4}]})
        self.assertIs(diag.node_initialized,True)
        diag.observe_status({"node_id":"burncloud1_private", "active":[{"status":"capability=secret", "peer_bytes":101,"retries":2**32}]})
        diag.observe_status({"node_id":"a"*64, "active":[], "last":{"status":"interrupted","peer_bytes":9,"retries":4}})
        diag.observe_process(-9)
        data=diag.failure_receipt();obs=data["observation"]
        self.assertEqual((obs["last_stage"],obs["terminal_state"],obs["poll_samples"],obs["max_retries"],obs["process_before_cleanup"]),("unknown","interrupted",4,4,"signaled"))
        self.assertIs(obs["endpoint_initialized"],True)
        self.assertEqual(data["peer_bytes_observed"],9)
        self.assertNotIn("secret",json.dumps(data))
        self.assertNotIn("a"*64,json.dumps(data))

    def test_timed_progress_distinguishes_stall_from_slow_transfer(self):
        def collect(final_ms):
            d=r["Diagnostic"](None,100)
            for time_ms,amount in ((0,0),(1000,4),(2000,4),(3000,2),(final_ms,8)):
                d.observe_status({"active":[{"peer_bytes":amount}]}, elapsed_ms=time_ms)
            d.transfer_elapsed_ms=120000
            d.observe_status({"last":{"peer_bytes":9}})  # untimed final snapshot
            return d.failure_receipt()
        stalled=collect(5000);slow=collect(119000)
        for data in (stalled,slow):
            self.assertEqual(data["peer_bytes_observed"],9)
            obs=data["observation"]
            self.assertEqual((obs["verified_progress_events"],obs["verified_peer_bytes_in_timed_polls"],
                              obs["first_verified_progress_ms"]),(2,8,1000))
        self.assertEqual(stalled["observation"]["time_since_last_verified_progress_ms"],115000)
        self.assertEqual(slow["observation"]["time_since_last_verified_progress_ms"],1000)

    def test_untimed_high_water_is_not_a_timed_progress_event(self):
        d=r["Diagnostic"](None,100)
        d.observe_status({"last":{"peer_bytes":80}})
        d.observe_status({"active":[]},elapsed_ms=1000)
        d.observe_status({"active":[{"peer_bytes":10}]},elapsed_ms=2000)
        d.transfer_elapsed_ms=3000
        data=d.failure_receipt()
        self.assertEqual(data["peer_bytes_observed"],80)
        obs=data["observation"]
        self.assertEqual((obs["verified_progress_events"],obs["first_verified_progress_ms"],
                          obs["verified_peer_bytes_in_timed_polls"]),(1,2000,10))

    def test_single_source_structural_proof_is_not_dual_source_acceptance(self):
        one={"status":"success","total":100,"completed":100,"peers":1,
             "sources":[{"node_id":"a"*64,"bytes":100,"sampled_route_bytes":{"direct":0,"relay":100,"unknown":0},
                         "route":"relay","last_route":"relay"}]}
        result=r["verified_accounting_observation"](one,100,2,2,"receive-relay")
        self.assertEqual((result["positive_source_count"],result["required_source_count"]),(1,2))
        self.assertEqual(result["sampled_route_bytes"],{"direct":0,"relay":100,"unknown":0})
        self.assertNotIn("a"*64,json.dumps(result))
        with self.assertRaises(RuntimeError):r["validate_sources"](one,100,2,2,"receive-relay")
        with self.assertRaises(RuntimeError):r["verified_accounting_observation"](one,100,2,2,"receive-direct")
        bad={**one,"sources":[{**one["sources"][0],"bytes":99}]}
        with self.assertRaises(RuntimeError):r["verified_accounting_observation"](bad,100,2,2,"receive-relay")

if __name__=="__main__":unittest.main(verbosity=2)
