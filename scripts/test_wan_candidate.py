import json,subprocess,tempfile,unittest
from pathlib import Path
import wan_candidate as c

class RequestTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.git("init");self.git("config","user.name","local test");self.git("config","user.email","test@example.invalid")
        (self.root/"README").write_text("base");self.commit("base")
    def git(self,*a):return subprocess.check_output(["git","-C",str(self.root),*a],text=True,stderr=subprocess.DEVNULL).strip()
    def commit(self,msg):self.git("add","-A");self.git("commit","-m",msg);return self.git("rev-parse","HEAD")
    def marker(self,request_id="wan-smoke-once",mode="relay",scope="synthetic-three-host-ci"):
        p=self.root/c.MARKER;p.parent.mkdir(exist_ok=True);p.write_text(json.dumps({"schema":1,"request_id":request_id,"scope":scope,"mode":mode}));return self.commit("request")
    def test_one_time_and_reused_id(self):
        sha=self.marker();self.assertEqual(c.authorize_request(sha,self.root)["mode"],"relay")
        (self.root/"README").write_text("unrelated");sha=self.commit("unrelated");self.assertIsNone(c.authorize_request(sha,self.root))
        (self.root/c.MARKER).unlink();sha=self.commit("delete")
        with self.assertRaises(ValueError):c.authorize_request(sha,self.root)
        sha=self.marker();self.assertIsNone(c.authorize_request(sha,self.root))
        sha=self.marker("wan-smoke-new","direct");self.assertEqual(c.authorize_request(sha,self.root)["mode"],"direct")
    def test_receive_direct_one_shot(self):
        sha=self.marker("wan-receive-next","receive-direct")
        self.assertEqual(c.authorize_request(sha,self.root)["mode"],"receive-direct")
        sha=self.marker("wan-receive-next","relay")
        self.assertIsNone(c.authorize_request(sha,self.root))
    def test_receive_relay_requires_distinct_one_shot_id(self):
        sha=self.marker("wan-direct-old","receive-direct")
        self.assertEqual(c.authorize_request(sha,self.root)["mode"],"receive-direct")
        sha=self.marker("wan-direct-old","receive-relay")
        self.assertIsNone(c.authorize_request(sha,self.root))
        sha=self.marker("wan-receive-relay-new","receive-relay")
        self.assertEqual(c.authorize_request(sha,self.root)["mode"],"receive-relay")
    def test_relay_only_requires_explicit_new_id_and_correct_mode(self):
        scope="synthetic-three-host-ci-relay-only"
        sha=self.marker("wan-direct-old","receive-relay")
        self.assertEqual(c.authorize_request(sha,self.root)["scope"],"synthetic-three-host-ci")
        sha=self.marker("wan-direct-old","receive-relay",scope)
        self.assertIsNone(c.authorize_request(sha,self.root))
        sha=self.marker("wan-relay-scoped","receive-relay",scope)
        self.assertEqual(c.authorize_request(sha,self.root)["scope"],scope)
        sha=self.marker("wan-relay-invalid","receive-direct",scope)
        with self.assertRaises(ValueError):c.authorize_request(sha,self.root)
    def owned_marker(self,request_id="wan-owned-relay-once",**changes):
        j={"schema":2,"request_id":request_id,"scope":c.OWNED_SCOPE,"mode":"receive-relay",c.OWNED_PIN:"a"*64}
        j.update(changes)
        p=self.root/c.MARKER;p.parent.mkdir(exist_ok=True);p.write_text(json.dumps(j));return self.commit("owned request")
    def test_owned_scope_requires_pin_and_cannot_repeat(self):
        old=self.marker("wan-prior-relay","receive-relay","synthetic-three-host-ci-relay-only")
        self.assertEqual(c.authorize_request(old,self.root)["schema"],1)
        sha=self.owned_marker();self.assertEqual(c.authorize_request(sha,self.root)[c.OWNED_PIN],"a"*64)
        sha=self.owned_marker(**{c.OWNED_PIN:"b"*64});self.assertIsNone(c.authorize_request(sha,self.root))
    def test_owned_schema_upgrade_cannot_replay_and_output_pin_only(self):
        self.marker("wan-existing-relay","receive-relay","synthetic-three-host-ci-relay-only")
        sha=self.owned_marker("wan-existing-relay")
        self.assertIsNone(c.authorize_request(sha,self.root))
        sha=self.owned_marker("wan-owned-distinct")
        result=subprocess.check_output(["python3",str(Path(c.__file__).resolve()),"authorize","--source",sha,"--cwd",str(self.root)],text=True)
        self.assertEqual(result.splitlines(),["enabled=true","mode=receive-relay","network_profile=receiver-nonloopback-udp-blocked-v1","owned_relay_config_sha256="+"a"*64])

    def test_owned_marker_cannot_fallback_or_expose_url(self):
        for i,invalid in enumerate(({"mode":"direct"},{"schema":1},{"scope":"synthetic-three-host-ci-relay-only"},
                                    {c.OWNED_PIN:"https://relay.example/"},{c.OWNED_PIN:True},{"url":"https://relay.example/"})):
            with self.subTest(invalid=invalid):
                sha=self.owned_marker(f"owned-invalid-{i}",**invalid)
                # Invalid historical markers conservatively block subsequent authorizations as well.
                with self.assertRaises(ValueError):c.authorize_request(sha,self.root)

    def test_invalid_mode_and_wrong_checkout(self):
        sha=self.marker(mode="unrestricted")
        with self.assertRaises(ValueError):c.authorize_request(sha,self.root)
        with self.assertRaises(ValueError):c.authorize_request("0"*40,self.root)
    def test_same_id_mode_change_does_not_repeat(self):
        sha=self.marker();self.assertTrue(c.authorize_request(sha,self.root))
        sha=self.marker(mode="direct");self.assertIsNone(c.authorize_request(sha,self.root))

    def test_normal_merge_and_symlink_rejected(self):
        self.git("branch","baseline")
        self.git("checkout","-b","candidate")
        self.marker("wan-merge-once","relay")
        self.git("checkout","baseline")
        self.git("merge","--no-ff","candidate","-m","normal merge")
        sha=self.git("rev-parse","HEAD");self.assertEqual(c.authorize_request(sha,self.root)["request_id"],"wan-merge-once")
        p=self.root/c.MARKER; p.unlink(); p.symlink_to(self.root/"README")
        sha=self.commit("symlink marker")
        with self.assertRaises(ValueError):c.authorize_request(sha,self.root)

if __name__=="__main__":unittest.main(verbosity=2)
