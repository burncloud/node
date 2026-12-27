"""Offline negative controls for receive-only proof; no real network or weights."""
import base64
import json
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
        verify=r["verify_receive_only_status"]; good={"receive_only":True,"shares":[],"peers":[],"uploaded":0}
        verify(good)
        for key,val in (("receive_only",1),("shares",[{}]),("peers",[{}]),("uploaded",False),("uploaded",1)):
            with self.subTest(key=key,val=val),self.assertRaises(RuntimeError):verify({**good,key:val})
        embed=r["verify_embedding"];self.assertEqual(embed({"embeddings":[[0.5]*384]}),384)
        for v in ([0]*384,[1]*383,[1]*383+[float("inf")],[False]*384):
            with self.assertRaises(RuntimeError):embed({"embeddings":[v]})

if __name__=="__main__":unittest.main(verbosity=2)
