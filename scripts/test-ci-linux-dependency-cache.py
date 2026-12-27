"""CI-only negative controls: artifact integrity, producer trust, cache inputs."""
import copy
import importlib.util
import io
import json
import sys
import unittest
from unittest.mock import patch
import zipfile
from pathlib import Path

spec=importlib.util.spec_from_file_location("cache_policy",Path(__file__).with_name("ci-linux-dependency-cache.py"))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
SOURCE="5"*40
BASE="6"*40
TREE="7"*40
REPO=1509643078
RUN=123
FP="a"*64
INPUT={"schema":p.SCHEMA,"fingerprint":FP,"toolchain_fingerprint":"c"*64,"inputs":{"Cargo.lock":"d"*64}}
NAME=p.ARTIFACT_PREFIX+FP


def fixture():
    key=f"{p.KEY_PREFIX}{FP}-{SOURCE}-{RUN}-1"
    m={"schema":p.SCHEMA,"repo_id":REPO,"source_sha":SOURCE,"source_tree":TREE,
       "run_id":RUN,"run_attempt":1,"input":copy.deepcopy(INPUT),"cache_key":key,
       "archive_bytes":455600283,"archive_sha256":"e"*64}
    a={"name":NAME,"expired":False,"workflow_run":{"id":RUN,"repository_id":REPO,"head_repository_id":REPO,"head_branch":"main","head_sha":SOURCE}}
    r={"id":RUN,"run_attempt":1,"repository":{"id":REPO},"head_repository":{"id":REPO},
       "head_sha":SOURCE,"head_branch":"main","path":".github/workflows/check.yml","event":"push","conclusion":"success"}
    c={"status":"ahead","base_commit":{"sha":SOURCE},"merge_base_commit":{"sha":SOURCE}}
    return m,a,r,c,key


class CachePolicy(unittest.TestCase):
    def test_trusted_ancestor(self):
        m,a,r,c,key=fixture()
        self.assertEqual(p.validate_provenance(m,a,r,c,REPO,BASE,INPUT),key)

    def test_reject_untrusted(self):
        mutations=[
            (0,"schema","wrong"),(0,"source_sha","8"*40),(0,"source_tree","not-tree"),
            (0,"repo_id",999),(0,"run_id",999),(0,"run_attempt",2),(0,"cache_key","wrong"),
            (0,"archive_bytes",p.MAX_BYTES+1),(0,"archive_sha256","not-hash"),
            (0,"input",{"fingerprint":"f"*64}),(1,"name","other"),(1,"expired",True),
            (2,"event","pull_request"),(2,"path",".github/workflows/other.yml"),
            (2,"conclusion","failure"),(2,"head_branch","feature"),(2,"head_sha","9"*40),
            (2,"head_repository",{"id":999}),(3,"status","diverged"),
            (3,"merge_base_commit",{"sha":"9"*40}),
        ]
        for pos,k,v in mutations:
            with self.subTest(pos=pos,key=k):
                values=list(fixture()[:4])
                values[pos][k]=v
                with self.assertRaises(ValueError): p.validate_provenance(*values,REPO,BASE,INPUT)

    def test_original_receipt_artifact(self):
        m,a,*_=fixture()
        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w") as z:
            z.writestr("cache-receipt.json",json.dumps(m))
        raw=buffer.getvalue()
        a.update(size_in_bytes=len(raw),digest="sha256:"+p.digest(raw))
        self.assertEqual(p.manifest_from_zip(raw,a,NAME),m)
        for field,wrong in (("digest","sha256:"+"0"*64),("size_in_bytes",1),("expired",True)):
            broken={**a,field:wrong}
            with self.assertRaises(ValueError):p.manifest_from_zip(raw,broken,NAME)

    def test_bad_layout_and_duplicate_json(self):
        m,a,*_=fixture()
        for wrong in ("../cache-receipt.json","other.json"):
            buffer=io.BytesIO()
            with zipfile.ZipFile(buffer,"w") as z:z.writestr(wrong,json.dumps(m))
            raw=buffer.getvalue();a.update(size_in_bytes=len(raw),digest="sha256:"+p.digest(raw))
            with self.assertRaises(ValueError):p.manifest_from_zip(raw,a,NAME)
        with self.assertRaises(ValueError):p.checked_json_bytes(b'{"a":1,"a":2}')

    def test_exact_main_cache_rejects_known_shadow_or_incomplete_listing(self):
        key=fixture()[-1]
        main={"key":key,"ref":"refs/heads/main"}
        with patch.object(p,"gh",return_value={"total_count":1,"actions_caches":[main]}):
            self.assertTrue(p.exact_main_cache("burncloud/node",key))
        with patch.object(p,"gh",return_value={"total_count":2,"actions_caches":[main,{"key":key,"ref":"refs/pull/123/merge"}]}):
            self.assertFalse(p.exact_main_cache("burncloud/node",key))
        with patch.object(p,"gh",return_value={"total_count":2,"actions_caches":[main]}):
            with self.assertRaises(ValueError):p.exact_main_cache("burncloud/node",key)
        with patch.object(p,"gh",return_value={"total_count":1,"actions_caches":[{"key":key+"-prefix","ref":"refs/heads/main"}]}):
            self.assertFalse(p.exact_main_cache("burncloud/node",key))

    def test_current_input_includes_build_configuration(self):
        captured=p.inputs("c"*64)
        self.assertEqual(captured["schema"],p.SCHEMA)
        self.assertTrue(p.exact_hex(captured["fingerprint"],64))
        self.assertIn("Cargo.toml",captured["inputs"])
        self.assertIn("Cargo.lock",captured["inputs"])
        self.assertIn("deploy/portable-build/Dockerfile",captured["inputs"])
        self.assertNotEqual(captured["fingerprint"],p.inputs("d"*64)["fingerprint"])


if __name__=="__main__":
    unittest.main(verbosity=2)
