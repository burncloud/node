#!/usr/bin/env python3
"""Offline synthetic redacted resident handoff controls. No real credentials."""
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import time
import unittest

M = runpy.run_path(str(Path(__file__).with_name("resident-cms-handoff.py")))
NOW = 2000000000
RECIPIENT = "a"*64
DIGESTS = ["b"*64,"c"*64]
CIPHER = b"synthetic-encrypted-placeholder-only"
IDS = ["1"*32,"2"*32]


def fixture(now=NOW):
    return {"result":"ok","grant_ids":IDS.copy(),"lease_seconds":600,
            "expires_at_utc":now+500,"recipient_sha256":RECIPIENT,
            "cipher_sha256":hashlib.sha256(CIPHER).hexdigest(),"cipher_bytes":len(CIPHER),
            "resource_digests":["sha256:"+x for x in DIGESTS],"scope":M["RECEIPT_SCOPE"]}


class Handoff(unittest.TestCase):
    def check(self, owner=None, cipher=CIPHER, recipient=RECIPIENT, digests=DIGESTS, minimum=120):
        return M["redacted"](json.dumps(fixture() if owner is None else owner).encode(),
                             cipher,recipient,digests,minimum,NOW)

    def test_exact_projection_excludes_every_private_field(self):
        r=self.check()
        self.assertEqual(set(r),{"schema","result","source_profile","scope","cipher_sha256",
                                 "cipher_bytes","recipient_public_sha256","resource_digests",
                                 "lease_seconds","expires_at_utc","checked_at_utc","minimum_remaining_seconds"})
        self.assertEqual(r["result"],"ready")
        self.assertEqual(r["resource_digests"],["sha256:"+x for x in DIGESTS])
        self.assertEqual(r["cipher_sha256"],hashlib.sha256(CIPHER).hexdigest())
        self.assertFalse(any(x in json.dumps(r) for x in IDS))
        owner=fixture();owner["resource_digests"]=["sha256:"+DIGESTS[0]]
        owner["grant_ids"]=IDS[:1]
        self.assertEqual(self.check(owner,digests=DIGESTS[:1])["resource_digests"],["sha256:"+DIGESTS[0]])

    def test_independent_pins_and_cipher_identity(self):
        for args in ({"recipient":"d"*64},{"digests":DIGESTS[:1]},
                     {"digests":[DIGESTS[0],DIGESTS[0]]},{"cipher":CIPHER+b"x"}):
            with self.subTest(args=args),self.assertRaises(ValueError):self.check(**args)
        for key,value in (("cipher_bytes",True),("cipher_sha256","0"*64),
                          ("resource_digests",["sha256:"+DIGESTS[0]]*2),
                          ("recipient_sha256","0"*64)):
            owner=fixture();owner[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(owner)

    def test_expiry_and_reserve_fail_closed(self):
        for key,value in (("expires_at_utc",NOW+119),("expires_at_utc",NOW+606),
                          ("expires_at_utc",False),("lease_seconds",7201),("lease_seconds",59)):
            owner=fixture();owner[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(owner)
        with self.assertRaises(ValueError):self.check(minimum=0)
        with self.assertRaises(ValueError):self.check(minimum=501)

    def test_reject_duplicate_unknown_or_private_fields_without_echo(self):
        for key,value in (("ticket","synthetic-plaintext-never-export"),("identity","synthetic-node"),
                          ("grant_ids",["1"*32,"1"*32]),("scope","wrong")):
            owner=fixture();owner[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(owner)
        raw=json.dumps(fixture()).replace('"result": "ok"','"result": "ok", "result": "ok"')
        with self.assertRaises(ValueError):M["redacted"](raw.encode(),CIPHER,RECIPIENT,DIGESTS,120,NOW)

    @unittest.skipIf(os.getuid()==0,"CLI requires non-root owner")
    def test_actual_cli_private_files_and_no_clobber(self):
        with tempfile.TemporaryDirectory(prefix="resident-handoff-controls-") as td:
            root=Path(td);owner=root/"owner.json";cipher=root/"sealed.cms";out=root/"ready.json"
            owner.write_text(json.dumps(fixture(int(time.time()))));owner.chmod(0o600)
            cipher.write_bytes(CIPHER);cipher.chmod(0o600)
            command=[sys.executable,str(Path(__file__).with_name("resident-cms-handoff.py")),
                     "--owner-receipt",str(owner),"--cipher",str(cipher),"--output",str(out),
                     "--expected-recipient-sha256",RECIPIENT,
                     "--expected-digest",DIGESTS[0],"--expected-digest",DIGESTS[1],
                     "--minimum-remaining-seconds","120"]
            def run(cmd=command):return subprocess.run(cmd,text=True,capture_output=True,timeout=10)
            first=run();self.assertEqual(first.returncode,0,first.stderr)
            self.assertEqual(json.loads(first.stdout),json.loads(out.read_text()))
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o600)
            self.assertFalse(any(i in first.stdout or i in out.read_text() for i in IDS))
            original=out.read_bytes()
            self.assertNotEqual(run().returncode,0);self.assertEqual(out.read_bytes(),original)
            other=root/"other.json"
            new=command.copy();new[new.index("--output")+1]=str(other)
            cipher.chmod(0o644)
            result=run(new);self.assertNotEqual(result.returncode,0);self.assertFalse(other.exists())
            self.assertFalse(any(i in result.stderr for i in IDS))
            cipher.chmod(0o600)
            link=root/"link.cms";link.symlink_to(cipher)
            new[new.index("--cipher")+1]=str(link)
            self.assertNotEqual(run(new).returncode,0);self.assertFalse(other.exists())
            new[new.index("--cipher")+1]=str(cipher)
            owner.chmod(0o644)
            self.assertNotEqual(run(new).returncode,0);self.assertFalse(other.exists())
            self.assertEqual(cipher.read_bytes(),CIPHER)


if __name__=="__main__":
    unittest.main(verbosity=2)
