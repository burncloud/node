"""No-network strict owner pin, private file, workflow wiring controls."""
import hashlib,os,re,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
import wan_owned_relay_config as c

SCRIPT=Path(c.__file__).resolve()
ROOT=SCRIPT.parents[1]

def pin(value):return hashlib.sha256(value.encode()).hexdigest()

class ConfigTests(unittest.TestCase):
    def test_exact_https_digest_only(self):
        good="https://relay.example.com/,https://backup.example.com:443/"
        self.assertEqual(c.validated_bytes(good,pin(good)),good.encode())
        with self.assertRaises(ValueError):c.validated_bytes(good,"a"*64)
        for value in ("http://relay.example.com/","https://localhost/","https://10.0.0.1/","https://127.0.0.1/",
                      "https://[::1]/","https://127.1/","https://127.0.0.01/","https://0x7f.0.0.1/",
                      "https://127.0x1/","https://test.local/","https://relay.example.com/a","https://user@relay.example.com/",
                      "https://relay.example.com/?token=secret","https://relay.example.com/#","https://relay.example.com/\n",
                      "https://relay.example.com/,https://relay.example.com/","https://relay.example.com:0/",
                      "https://relay.example.com:65536/","https://relay.example.com/%61","https://224.0.0.1/",
                      "https://relay.example.com:/","https://relay.example.com/,https://RELAY.example.com:443"):
            with self.subTest(value=value),self.assertRaises(ValueError):c.validated_bytes(value,pin(value))
    def test_missing_config_fails_closed_without_output(self):
        env=dict(os.environ);env.pop("BURNCLOUD_TEST_OWNED_RELAY_CONFIG",None)
        with tempfile.TemporaryDirectory() as t:
            output=Path(t)/"relay-urls"
            args=[sys.executable,str(SCRIPT),"--sha256","a"*64,"--output",str(output)]
            r=subprocess.run(args,env=env,capture_output=True);self.assertNotEqual(r.returncode,0);self.assertFalse(output.exists())
            env["BURNCLOUD_TEST_OWNED_RELAY_CONFIG"]="https://secret-owner.example/"
            r=subprocess.run(args,env=env,capture_output=True);self.assertNotEqual(r.returncode,0);self.assertFalse(output.exists());self.assertNotIn(b"secret-owner",r.stdout+r.stderr)
    def test_private_materialization_and_no_overwrite_or_log(self):
        value="https://owner-test.example.com/";env={**os.environ,"BURNCLOUD_TEST_OWNED_RELAY_CONFIG":value}
        with tempfile.TemporaryDirectory() as t:
            output=Path(t)/"relay-urls"
            args=[sys.executable,str(SCRIPT),"--sha256",pin(value),"--output",str(output)]
            r=subprocess.run(args,env=env,capture_output=True);self.assertEqual(r.returncode,0);self.assertNotIn(value.encode(),r.stdout+r.stderr)
            self.assertEqual(output.read_bytes(),value.encode());self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)
            r=subprocess.run(args,env=env,capture_output=True);self.assertNotEqual(r.returncode,0);self.assertEqual(output.read_bytes(),value.encode())
        with tempfile.TemporaryDirectory() as t:
            output=Path(t)/"relay-urls";target=Path(t)/"keep";target.write_text("keep");output.symlink_to(target)
            r=subprocess.run([sys.executable,str(SCRIPT),"--sha256",pin(value),"--output",str(output)],env=env,capture_output=True)
            self.assertNotEqual(r.returncode,0);self.assertEqual(target.read_text(),"keep")
    def test_nonprivate_destination_refused(self):
        value="https://owner-test.example.com/";env={**os.environ,"BURNCLOUD_TEST_OWNED_RELAY_CONFIG":value}
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);root.chmod(0o755)
            output=root/"relay-urls";r=subprocess.run([sys.executable,str(SCRIPT),"--sha256",pin(value),"--output",str(output)],env=env,capture_output=True)
            self.assertNotEqual(r.returncode,0);self.assertFalse(output.exists())
    def test_scope_wiring_no_config_in_audit_or_artifact(self):
        # Parse the bounded top-level job blocks without an extra YAML dependency.
        src=(ROOT/'.github/workflows/wan-smoke.yml').read_text()
        jobs={m.group(1):m.group(2) for m in re.finditer(r"(?ms)^  (select|source|receiver|audit):\n(.*?)(?=^  (?:select|source|receiver|audit):\n|\Z)",src)}
        self.assertEqual(set(jobs),{'select','source','receiver','audit'})
        self.assertIn("if: steps.request.outputs.owned_relay_config_sha256 != ''",jobs['select'])
        self.assertIn('python3 scripts/wan_owned_relay_config.py --sha256 "$OWNED_RELAY_SHA"',jobs['select'])
        self.assertNotIn('secrets.BURNCLOUD_TEST_OWNED_RELAY_CONFIG',jobs['audit'])
        for name in ('source','receiver'):
            block=jobs[name];self.assertEqual(block.count('secrets.BURNCLOUD_TEST_OWNED_RELAY_CONFIG'),1)
            self.assertIn("if: env.OWNED_RELAY_SHA != ''",block)
            self.assertIn('--output "$RUNNER_TEMP/wan-owner/relay-urls"',block)
            self.assertIn('--owned-relay-config "$RUNNER_TEMP/wan-owner/relay-urls"',block)
            self.assertIn('rm -f -- "$RUNNER_TEMP/wan-owner/relay-urls"',block)
            self.assertLess(block.index('Materialize exact authorized private relay configuration'),block.index('python3 scripts/wan_host.py'))
        for name in ('source','receiver','audit'):
            self.assertIn('--owned-relay-sha256 "$OWNED_RELAY_SHA"',jobs[name])
        self.assertNotIn('${{ secrets.BURNCLOUD_TEST_OWNED_RELAY_CONFIG }}', '\n'.join(line for line in src.splitlines() if not line.lstrip().startswith('BURNCLOUD_TEST_OWNED_RELAY_CONFIG:')))
        self.assertNotIn('path: ${{ runner.temp }}/wan-owner',src)

if __name__=='__main__':unittest.main(verbosity=2)
