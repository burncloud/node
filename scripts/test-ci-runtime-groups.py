#!/usr/bin/env python3
"""Synthetic routing test: stubs exercise shell group control, NEVER real inference."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT=Path(__file__).with_name("ci-runtime-acceptance.sh").resolve()
GROUPS={
 "core":["test-cpu-isa.py","test-sdk-acceptance.py"],
 "browser":["test-peer-error-ui.py","test-ui.py","test-ui-peer.py","test-owner-consent-controls.js","test-smart-ui.py","test-owner-ui.py"],
 "resilience":["test-runtime-resilience.py","verify-continuity-journal.py","test-smart-deploy.py","test-owner-admission.py","test-router-worker.py","test-worker-embedding-recovery.py","test-rust-pilot.py"],
}
ALL=[*GROUPS["core"],*GROUPS["browser"][:3],*GROUPS["resilience"],*GROUPS["browser"][3:]]
STUB=r'''
import os,sys,pathlib,json
from pathlib import Path
name=Path(sys.argv[0]).name
a=sys.argv[1:]
log=Path(os.environ["STUB_LOG"])
def record(value):
    with log.open("a") as f:f.write(value+"\n")
if name=="curl":
    Path(a[a.index("-o")+1]).write_text("synthetic fixture")
elif name=="sha256sum":
    if a==["-c"]:sys.stdin.read()
elif name=="tar":
    target=Path(a[a.index("-C")+1]);archive=Path(a[a.index("-xzf")+1])
    (target/archive.name.removesuffix(".tar.gz")).mkdir(parents=True)
elif name in ("python","python3"):
    if a[:2]==["-m","venv"]:
        bin=Path(a[2])/"bin";bin.mkdir(parents=True);(bin/"python").symlink_to(Path(os.environ["STUB_PYTHON"]))
    elif a and (Path(a[0]).name.startswith("test-") or Path(a[0]).name=="verify-continuity-journal.py"):
        record(Path(a[0]).name)
    if a==["-"]:sys.stdin.read()
elif name=="node":
    if a!=["scripts/test-owner-consent-controls.js"]:raise SystemExit("unexpected synthetic Node command")
    record(Path(a[0]).name)
elif name=="docker":
    if "infer" in a:record("synthetic-docker-infer")
elif name=="burncloud":
    print("burncloud 0.3.2")
'''
class TestGroups(unittest.TestCase):
    def execute(self,group):
        with tempfile.TemporaryDirectory(prefix="synthetic-ci-group-") as tmp:
            r=Path(tmp);bin=r/"bin";bin.mkdir()
            code=("#!"+sys.executable+"\n"+STUB)
            for name in ("curl","sha256sum","tar","cmp","python3","node","docker","google-chrome","qemu-x86_64-static"):
                p=bin/name;p.write_text(code);p.chmod(0o755)
            b=r/"target"/"release";b.mkdir(parents=True);p=b/"burncloud";p.write_text(code);p.chmod(0o755)
            (r/"dist").mkdir();(r/"dist"/"burncloud-node-0.3.2-linux-x86_64.tar.gz").touch()
            (r/"dist-runtime").mkdir();(r/"dist-runtime"/"burncloud-node-0.3.2-linux-x86_64-runtime.tar.gz").touch()
            log=r/"stub-log";log.touch()
            # Stubs are isolated unit-test controls, never installed into the real runner.
            env={"BURNCLOUD_TEST_OFFICIAL_BUNDLE":str(r/"synthetic-engine"),"PATH":str(bin)+":"+os.defpath,"RUNNER_TEMP":str(r),"STUB_LOG":str(log),"STUB_PYTHON":str(bin/"python3")}
            proc=subprocess.run(["bash",str(SCRIPT),group],cwd=r,env=env,text=True,capture_output=True,timeout=30)
            return proc,log.read_text().splitlines()
    def test_each_group_routes_exact_expected_commands(self):
        for group,expected in GROUPS.items():
            with self.subTest(group=group):
                proc,lines=self.execute(group)
                self.assertEqual(proc.returncode,0,proc.stderr)
                self.assertEqual([v for v in lines if v!="synthetic-docker-infer"],expected)
                self.assertEqual(lines.count("synthetic-docker-infer"),2 if group=="core" else 0)
    def test_main_all_retains_serial_order(self):
        proc,lines=self.execute("all")
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual([v for v in lines if v!="synthetic-docker-infer"],ALL)
        self.assertEqual(lines.count("synthetic-docker-infer"),2)
    def test_unknown_group_rejected_before_any_commands(self):
        proc,lines=self.execute("not-a-group")
        self.assertNotEqual(proc.returncode,0)
        self.assertEqual(lines,[])
if __name__=="__main__":unittest.main(verbosity=2)
