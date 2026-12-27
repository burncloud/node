"""Offline negative controls for receive-only proof; no real network or weights."""
import base64
import json
import io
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
            self.assertEqual(json.loads(output.read_text()),{"schema":1,"result":"inconclusive",
                "phase":"transfer","reason":"no_reachable_peer_piece_table","http_status":400,"peer_bytes_observed":9})
            with self.assertRaises(FileExistsError):diag.write_failure()

if __name__=="__main__":unittest.main(verbosity=2)
