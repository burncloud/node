"""CI-only negative controls: artifact integrity, producer trust, cache inputs."""
import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile
from pathlib import Path

sys.dont_write_bytecode=True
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

    def test_actual_prepare_emits_complete_trusted_outputs_and_verify_consumes_them(self):
        m,*_=fixture()
        payload=b"synthetic dependency bytes; no executable"
        m["archive_bytes"]=len(payload)
        m["archive_sha256"]=p.digest(payload)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            out=root/"github-output"
            env={"GITHUB_OUTPUT":str(out),"GITHUB_REPOSITORY":"burncloud/node",
                 "GITHUB_REPOSITORY_ID":str(REPO)}
            with patch.dict(os.environ,env,clear=False),patch.object(p,"inputs",return_value=INPUT),patch.object(p,"discover",return_value=m):
                p.prepare(SimpleNamespace(root=str(root),toolchain="c"*64,base=BASE,mode="pr"))
            values=dict(line.split("=",1) for line in out.read_text().splitlines())
            self.assertEqual(values,{"restore":"true","publish":"false","cache_key":m["cache_key"],
                                     "receipt_sha256":p.file_digest(root/"trusted-receipt.json"),
                                     "archive_sha256":m["archive_sha256"]})
            self.assertTrue(out.read_text().endswith("restore=true\n"))
            (root/"dependency.tar.zst").write_bytes(payload)
            trusted={"TRUSTED_RECEIPT_SHA256":values["receipt_sha256"],
                     "TRUSTED_ARCHIVE_SHA256":values["archive_sha256"],
                     "TRUSTED_CACHE_KEY":values["cache_key"]}
            with patch.dict(os.environ,trusted,clear=False):
                p.verify_restore(SimpleNamespace(root=str(root)))
            for k in trusted:
                with patch.dict(os.environ,{**trusted,k:""},clear=False):
                    with self.assertRaises(ValueError): p.verify_restore(SimpleNamespace(root=str(root)))

    def test_invalid_output_record_never_leaves_partial_restore(self):
        key=fixture()[-1]
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"github-output"
            out.write_text("unchanged=existing\n")
            valid={"cache_key":key,"receipt_sha256":"a"*64,"archive_sha256":"b"*64,
                   "publish":"false","restore":"true"}
            broken=[{**valid,name:value} for name,value in [
                ("receipt_sha256","wrong"),("archive_sha256","a"*63),
                ("cache_key","bad-key"),("restore","true\nother=true"),
                ("unexpected","true"),("publish","true")]]
            broken += [{k:v for k,v in valid.items() if k!=missing} for missing in valid]
            broken += [{"publish":"false","restore":"true"}]
            for record in broken:
                with self.subTest(record=record),patch.dict(os.environ,{"GITHUB_OUTPUT":str(out)},clear=False):
                    with self.assertRaises(ValueError):
                        p.emit_outputs(record)
                self.assertEqual(out.read_text(),"unchanged=existing\n")

    def test_cold_prepare_and_publish_exact_output_record(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            out=root/"github-output"
            env={"GITHUB_OUTPUT":str(out),"GITHUB_REPOSITORY":"burncloud/node",
                 "GITHUB_REPOSITORY_ID":str(REPO)}
            with patch.dict(os.environ,env,clear=False),patch.object(p,"inputs",return_value=INPUT),patch.object(p,"discover",return_value=None):
                p.prepare(SimpleNamespace(root=str(root),toolchain="c"*64,base=BASE,mode="main"))
            self.assertEqual(dict(line.split("=",1) for line in out.read_text().splitlines()),
                             {"publish":"true","restore":"false"})
            out.write_text("")
            payload=b"synthetic bounded dependency archive"
            (root/"dependency.tar.zst").write_bytes(payload)
            env.update(GITHUB_EVENT_NAME="push",GITHUB_REF="refs/heads/main",GITHUB_SHA=SOURCE,
                       GITHUB_RUN_ID=str(RUN),GITHUB_RUN_ATTEMPT="1")
            with patch.dict(os.environ,env,clear=False),patch.object(p,"git",side_effect=[SOURCE,TREE]):
                p.publish_receipt(SimpleNamespace(root=str(root)))
            values=dict(line.split("=",1) for line in out.read_text().splitlines())
            self.assertEqual(values,{"key":fixture()[-1],"artifact_name":NAME,"ready":"true"})
            m=json.loads((root/"cache-receipt.json").read_text())
            self.assertEqual(m["archive_sha256"],p.digest(payload))

    def test_real_dynamic_readback_import_leaves_no_bytecode(self):
        # Use a subprocess with bytecode writes enabled by default. Actual
        # import must not modify the checkout (the old loader did).
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for file in ("ci-linux-dependency-cache.py","verify-uploaded-candidate.py"):
                shutil.copyfile(Path(__file__).with_name(file),root/file)
            env=dict(os.environ)
            env.pop("PYTHONDONTWRITEBYTECODE",None)
            subprocess.run([sys.executable,"-c",
                "import runpy; m=runpy.run_path('ci-linux-dependency-cache.py'); assert m['load_readback']().NoRedirect"],
                cwd=root,env=env,check=True)
            self.assertEqual({x.name for x in root.iterdir()},{"ci-linux-dependency-cache.py","verify-uploaded-candidate.py"})

    def test_workflow_consumers_require_success_and_clean_checkout(self):
        workflow=(Path(__file__).resolve().parent.parent/".github/workflows/check.yml").read_text()
        def step(name):
            return workflow.split("      - name: "+name+"\n",1)[1].split("\n      - ",1)[0]
        for name in ("Restore exact trusted dependency archive (PR only)",
                     "Verify and extract dependency-only cache, else cold build",
                     "Snapshot cold main dependencies without product binaries (optional)"):
            self.assertIn("steps.deps_probe.outcome == 'success'",step(name))
        self.assertIn("steps.deps_restore.outcome == 'success'",step("Verify and extract dependency-only cache, else cold build"))
        for name in ("Save exact bounded dependency archive from verified cold main","Publish tiny provenance receipt (main only)"):
            self.assertIn("steps.deps_snapshot.outcome == 'success'",step(name))
        self.assertIn("steps.deps_save.outcome == 'success'",step("Publish tiny provenance receipt (main only)"))
        self.assertIn("git status --porcelain --untracked-files=all",step("Require exact clean checkout after optional cache steps"))
        self.assertLess(workflow.index("Require exact clean checkout after optional cache steps"),workflow.index("cargo build --locked --release --timings"))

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
