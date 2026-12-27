"""Private relay-config pinning controls; no public network/relay contact."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import benchmark_owned_relay as relay


class OwnedRelayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "relay.conf"
        self.raw = b"http://127.0.0.1:49387"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.pin = hashlib.sha256(self.raw).hexdigest()

    def test_explicit_pin_and_environment_boundary(self):
        config = relay.load(self.path, self.pin, "receive-relay")
        self.assertEqual(config, self.raw.decode())
        env = {relay.RELAY_ENV: "unapproved-ambient-value", "KEEP": "true"}
        relay.configured_env(env, None)
        self.assertEqual(env, {"KEEP": "true"})
        relay.configured_env(env, config)
        self.assertEqual(env[relay.RELAY_ENV], config)
        self.assertIsNone(relay.load(None, None, "direct"))

    def test_missing_mismatched_and_wrong_mode_rejected(self):
        for path, pin, mode in ((self.path,None,"relay"),(None,self.pin,"relay"),
                                (self.path,"0"*64,"relay"),(self.path,self.pin,"direct"),
                                (self.path,self.pin,"receive-direct")):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                relay.load(path,pin,mode)

    def test_nonprivate_symlink_hardlink_fifo_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): relay.load(self.path,self.pin,"relay")
        self.path.chmod(0o600)
        link = self.root/"symlink"
        link.symlink_to(self.path)
        with self.assertRaises(ValueError): relay.load(link,self.pin,"relay")
        hardlink = self.root/"hardlink"
        os.link(self.path,hardlink)
        with self.assertRaises(ValueError): relay.load(self.path,self.pin,"relay")
        hardlink.unlink()
        fifo = self.root/"fifo"
        os.mkfifo(fifo,0o600)
        with self.assertRaises(ValueError): relay.load(fifo,self.pin,"relay")

    def test_invalid_size_and_control_characters_rejected_without_disclosure(self):
        for raw in (b"",b"x"*4097,b"private\nsecret", b"private\x00secret", b"\xff"):
            self.path.write_bytes(raw)
            with self.assertRaises(ValueError) as caught:
                relay.load(self.path,hashlib.sha256(raw).hexdigest(),"relay")
            self.assertNotIn("secret",str(caught.exception))

    def test_policy_cannot_fall_back(self):
        config=relay.load(self.path,self.pin,"relay")
        relay.verify_policy({"relay":True,"relay_policy":"custom"},config)
        for bad in ({},{"relay":True,"relay_policy":"public"},{"relay":False,"relay_policy":"custom"},
                    {"relay":1,"relay_policy":"custom"},None):
            with self.assertRaises(ValueError):relay.verify_policy(bad,config)

    def test_host_cli_passes_file_not_private_url_and_requires_context_pin(self):
        import wan_host
        ctx={"mode":"receive-relay","owned_relay_config_sha256":self.pin}
        args=wan_host.owned_relay_args(ctx,self.path)
        self.assertEqual(args,["--owned-relay-config",str(self.path),"--owned-relay-sha256",self.pin])
        self.assertNotIn(self.raw.decode()," ".join(args))
        with self.assertRaises(ValueError):wan_host.owned_relay_args(ctx,None)
        with self.assertRaises(ValueError):wan_host.owned_relay_args({"mode":"receive-relay"},self.path)

    def test_both_entrypoints_reject_mismatched_pin_before_launch(self):
        # Nonexistent binary: the invalid config must be rejected before
        # binary launch, ticket creation, or receiver report.
        scripts=Path(__file__).resolve().parent
        hidden="private-placeholder-not-logged"
        self.path.write_text(hidden)
        for script,extra in (
            ("benchmark-peer-sender.py",["--fixture",str(self.root/"fixture"),"--ticket-file",str(self.root/"ticket")]),
            ("benchmark-peer-receiver.py",["--size","1","--diagnostic",str(self.root/"diagnostic")]),
        ):
            report=self.root/(script+".json")
            args=[sys.executable,str(scripts/script),"--binary",str(self.root/"missing"),"--binary-sha256","0"*64,
                  "--sha256","0"*64,"--mode","relay","--report",str(report),"--owned-relay-config",str(self.path),
                  "--owned-relay-sha256","0"*64,*extra]
            result=subprocess.run(args,input="",text=True,capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse(report.exists())
            self.assertFalse((self.root/"ticket").exists())
            self.assertNotIn(hidden,result.stdout+result.stderr)
        self.assertTrue((self.root/"diagnostic").is_file())


if __name__=="__main__":
    unittest.main(verbosity=2)
