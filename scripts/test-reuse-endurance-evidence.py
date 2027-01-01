"""Offline fail-closed CPU endurance dedupe controls; no network or real soak."""
import copy
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import runpy
import unittest
from unittest import mock
import tempfile
import zipfile
import hashlib
import os
import re
import subprocess
import sys
import textwrap

m = runpy.run_path(str(Path(__file__).with_name("reuse-endurance-evidence.py")))


def fixture():
    base={"version":"0.3.2","source_sha":"a"*40,"ci_run_id":"11","binary_sha256":"b"*64,
          "archive_sha256":"c"*64,"packaging_tree":"clean","result":"bytes-verified"}
    old={"artifact_id":"42","artifact_sha256":"d"*64,"candidate":base,"original_three_files_byte_identical":True}
    new=copy.deepcopy(old);new["candidate"].update(source_sha="e"*40,ci_run_id="12",archive_sha256="f"*64)
    burst={"success":2,"expected_503":14}
    report={"result":"pass","candidate":copy.deepcopy(base),
            "fixtures":{"chat_sha256":m["CHAT"],"embed_sha256":m["EMBED"]},
            "host":{"system":"Linux","machine":"x86_64","logical_cpus":4},
            "overload":{"runtime_version":"0.3.2","metadata_responsive":True,"recovery_real_inference":True,
                        "explicit_gpu_request_rejected":True,"explicit_cpu_vram_zero":True,
                        **{k:copy.deepcopy(burst) for k in ("native","openai","anthropic")}},
            "soak":{"duration_s":2701.1,"requested_seconds":2700,"concurrency":4,"errors":0,
                    "post_soak_weight_verification":True,"post_restart_real_inference":True,
                    "requests":{"text":{"success":100,"p95_ms":10},"embedding":{"success":90,"p95_ms":12}}}}
    return old,report,new


class Reuse(unittest.TestCase):
    def test_identical_runtime_different_source_archive_reused(self):
        old,report,new=fixture()
        a,b=m["validate_actual"](old,report,new)
        self.assertNotEqual(a["source_sha"],b["source_sha"]);self.assertEqual(a["binary_sha256"],b["binary_sha256"])

    def test_changed_runtime_or_invalid_candidate_never_reused(self):
        for key,val in (("binary_sha256","0"*64),("version","0.3.3"),("source_sha","bad"),("packaging_tree","dirty")):
            old,report,new=fixture();new["candidate"][key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):m["validate_actual"](old,report,new)

    def test_incomplete_or_false_pass_rejected(self):
        for key,val in (("duration_s",2699.9),("errors",1),("errors",False),("concurrency",2),
                        ("post_restart_real_inference",False),("post_soak_weight_verification",False)):
            old,report,new=fixture();report["soak"][key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):m["validate_actual"](old,report,new)
        old,report,new=fixture();report["soak"]["requests"]["embedding"]["success"]=0
        with self.assertRaises(ValueError):m["validate_actual"](old,report,new)
        old,report,new=fixture();report["result"]="reused-identical-runtime-not-new-soak"
        with self.assertRaises(ValueError):m["validate_actual"](old,report,new)

    def test_prior_raw_zip_exact(self):
        old,report,_=fixture()
        with tempfile.TemporaryDirectory() as d:
            z=Path(d)/"actual.zip"
            with zipfile.ZipFile(z,"w") as f:
                f.writestr("endurance-readback.json",json.dumps(old))
                f.writestr("endurance-report.json",json.dumps(report))
            self.assertEqual(m["read_zip"](z,z.stat().st_size,hashlib.sha256(z.read_bytes()).hexdigest()),(old,report))
            with self.assertRaises(ValueError):m["read_zip"](z,z.stat().st_size,"0"*64)
            with zipfile.ZipFile(z,"a") as f:f.writestr("extra",b"x")
            with self.assertRaises(ValueError):m["read_zip"](z,z.stat().st_size,hashlib.sha256(z.read_bytes()).hexdigest())

    def test_workflow_selection_cancellation_failure_and_age(self):
        old,report,new=fixture()
        actual=m["find_reuse"]
        g=actual.__globals__
        now=datetime.now(timezone.utc)
        def run(rid, conclusion="success", age=0):
            return {"id":rid,"path":m["WORKFLOW"],"name":"Main candidate endurance (CPU)",
                    "head_sha":"a"*40,"head_branch":"main","event":"workflow_run",
                    "status":"completed","conclusion":conclusion,
                    "created_at":(now-timedelta(days=age)).isoformat(),
                    "repository":{"id":99,"full_name":"burncloud/node"},
                    "head_repository":{"id":99,"full_name":"burncloud/node"}}
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);z=d/"actual.zip"
            with zipfile.ZipFile(z,"w") as f:
                f.writestr("endurance-readback.json",json.dumps(old))
                f.writestr("endurance-report.json",json.dumps(report))
            sha=hashlib.sha256(z.read_bytes()).hexdigest()
            artifact={"id":51,"name":m["NAME"],"expired":False,"size_in_bytes":z.stat().st_size,
                      "digest":"sha256:"+sha,"workflow_run":{"id":42,"head_sha":"a"*40,
                      "repository_id":99,"head_repository_id":99}}
            def execute(runs, art=artifact, scoped=False):
                def api(repo,suffix,token,helper):
                    if "actions/workflows/" in suffix:return {"workflow_runs":runs}
                    if "actions/runs/42/artifacts" in suffix:return {"total_count":1,"artifacts":[art]}
                    raise AssertionError("unexpected prior artifact request")
                def fetch(endpoint,token,aid,rid,digest,target,name):
                    self.assertEqual((aid,rid,digest),("51","42",sha));target.write_bytes(z.read_bytes())
                def scoped_bind(run,before,repo,token,helper,force_original=False):
                    self.assertTrue(force_original)
                    return "exact_main_original_independently_rebound"
                def scoped_journal(run,before,report,target,repo,token,helper):
                    self.assertEqual(target.read_bytes(),z.read_bytes())
                    return {"artifact_id":77,"artifact_sha256":"4"*64,"samples":123,"journal_tip_sha256":"5"*64}
                extra=({"bind_prior_source":scoped_bind,"verify_prior_continuity":scoped_journal}
                       if scoped else {})
                with mock.patch.dict(g,{"api":api,
                                        "same_contract":lambda *_:("a"*64,m["PR_ONLY_TRANSITION_ID"] if scoped else None),
                                        "verify_packaged_harness":lambda *_:None,**extra}),mock.patch.object(
                        runpy,"run_path",return_value={"fetch_exact":fetch}):
                    return actual(new,d,"burncloud/node","mock-token","100")
            result=execute([run(43,"cancelled"),run(42)])
            self.assertEqual(result["ignored_cancelled_run_ids"],[43])
            self.assertEqual(result["prior_endurance_run_id"],42)
            scoped=execute([run(42)],scoped=True)
            self.assertEqual(scoped["audited_ci_transition"],m["PR_ONLY_TRANSITION_ID"])
            self.assertEqual(scoped["prior_source_binding"],"exact_main_original_independently_rebound")
            self.assertEqual(scoped["prior_continuity"]["artifact_id"],77)
            self.assertIsNone(execute([run(43,"failure"),run(42)]))
            self.assertIsNone(execute([run(43,"timed_out"),run(42)]))
            self.assertIsNone(execute([run(42,age=8)]))
            bad=copy.deepcopy(artifact);bad["workflow_run"]["head_repository_id"]=100
            with self.assertRaises(ValueError):execute([run(42)],bad)

    def test_automatic_wrapper_head_can_advance_only_with_verified_original_source(self):
        old,report,current=fixture()
        source=old["candidate"]["source_sha"];wrapper=current["candidate"]["source_sha"]
        run={"event":"workflow_run","head_sha":wrapper,"repository":{"id":99}}
        source_run={"id":11,"name":"Rust","path":".github/workflows/check.yml","event":"push",
                    "status":"completed","conclusion":"success","head_branch":"main","head_sha":source,
                    "run_attempt":1,"repository":{"id":99,"full_name":"burncloud/node"},
                    "head_repository":{"id":99,"full_name":"burncloud/node"}}
        artifact={"id":42,"name":"burncloud-node-linux-x86_64","expired":False,
                  "digest":"sha256:"+old["artifact_sha256"],
                  "workflow_run":{"id":11,"head_sha":source,"head_branch":"main",
                                  "repository_id":99,"head_repository_id":99}}
        bind=m["bind_prior_source"];g=bind.__globals__
        real_run_path=runpy.run_path

        def execute(outer=run, metadata=source_run, asset=artifact, *, ancestry=0, original=None, force_original=False):
            def api(repo,suffix,token,helper):
                if suffix=="actions/runs/11":return metadata
                if suffix.startswith("actions/runs/11/artifacts?"):return {"total_count":1,"artifacts":[asset]}
                raise AssertionError("unexpected API")
            def fetch(endpoint,token,aid,rid,digest,target):
                self.assertEqual((aid,rid,digest),("42","11",old["artifact_sha256"]))
                target.write_bytes(b"synthetic exact candidate")
            def load(path):
                if Path(path).name=="verify-release-candidate.py":
                    return {"verify_artifact":lambda *args: old["candidate"] if original is None else original}
                return real_run_path(path)
            with mock.patch.dict(g,{"api":api}),mock.patch.object(
                    subprocess,"run",return_value=mock.Mock(returncode=ancestry)),mock.patch.object(
                    runpy,"run_path",side_effect=load):
                return bind(outer,old,"burncloud/node","mock-token",{"fetch_exact":fetch},force_original=force_original)

        self.assertEqual(execute(),"triggering_rust_artifact_independently_rebound")
        self.assertEqual(execute(outer={**run,"head_sha":source}),"wrapper_head_matches_candidate")
        self.assertEqual(execute(outer={**run,"head_sha":source},force_original=True),"exact_main_original_independently_rebound")
        with self.assertRaises(ValueError):execute(outer={**run,"head_sha":source},force_original=True,asset={**artifact,"id":43})
        for altered in ({**run,"event":"workflow_dispatch"},{**run,"head_sha":"bad"}):
            with self.assertRaises(ValueError):execute(outer=altered)
        with self.assertRaises(ValueError):execute(ancestry=1)
        for key,v in (("head_sha","0"*40),("id",12),("event","pull_request"),("conclusion","failure"),
                      ("run_attempt",2),("repository",{"id":5,"full_name":"burncloud/node"})):
            with self.subTest(key=key),self.assertRaises(ValueError):
                execute(metadata={**source_run,key:v})
        for mutated in ({**artifact,"id":43},{**artifact,"digest":"sha256:"+"0"*64},
                        {**artifact,"workflow_run":{**artifact["workflow_run"],"head_sha":wrapper}},
                        {**artifact,"workflow_run":{**artifact["workflow_run"],"repository_id":100,"head_repository_id":100}}):
            with self.assertRaises(ValueError):execute(asset=mutated)
        with self.assertRaises(ValueError):execute(original={**old["candidate"],"binary_sha256":"0"*64})

    def test_audited_ci_transition_is_exact_and_not_generic_exemption(self):
        validate=m["audited_transition"];g=validate.__globals__
        base=m["AUDITED_TRANSITION_BASE"];new="9"*40
        expected=m["AUDITED_OBJECTS"];policy=m["POLICY_PATHS"]
        all_paths=sorted(set(expected)|policy)
        def execute(paths=all_paths, mutated=None, previous=base):
            def git(*args):
                self.assertEqual(args[:4],("diff","--name-only","--no-renames","-z"))
                return ("\x00".join(paths)+"\x00").encode()
            def tracked(commit,path):
                if path in policy:return ("100644","1"*64)
                value=expected[path][int(commit==new)]
                if mutated is not None and (commit,path)==mutated[:2]:return mutated[2]
                return value
            with mock.patch.dict(g,{"git":git,"tracked_object":tracked}):
                return validate(previous,new)
        self.assertEqual(execute(),m["AUDITED_TRANSITION_ID"])
        for paths in (all_paths[:-1],all_paths+["src/main.rs"],all_paths+[all_paths[0]]):
            with self.assertRaises(ValueError):execute(paths=paths)
        with self.assertRaises(ValueError):execute(previous="0"*40)
        for path in (".github/workflows/check.yml","scripts/package-linux.sh","scripts/ci-runtime-acceptance.sh",
                     "scripts/benchmark_owned_relay.py"):
            expected_new=expected[path][1]
            for wrong in (None,(expected_new[0],"0"*64),("100755" if expected_new[0]=="100644" else "100644",expected_new[1])):
                with self.subTest(path=path,wrong=wrong),self.assertRaises(ValueError):
                    execute(mutated=(new,path,wrong))
        with self.assertRaises(ValueError):execute(mutated=(base,".github/workflows/check.yml",("100644","0"*64)))

    def test_pr_only_step_contract_does_not_ignore_main_or_job_header(self):
        raw=(Path(__file__).resolve().parent.parent / m["PR_ONLY_CHECK"]).read_bytes()
        header=m["PR_ONLY_HEADER"].encode()
        added=b"      - name: Synthetic additional isolated PR acceptance\n        run: echo synthetic\n"
        modified=raw.replace(header,header+added,1)
        self.assertNotEqual(raw,modified)
        self.assertEqual(m["main_check_contract"](raw),m["main_check_contract"](modified))
        f=m["main_check_contract"]
        # A change to the main artifact producer or gate cannot disappear
        # into the skipped PR-only contract.
        for altered in (
            modified.replace(b"  linux-cpu-candidate:\n",b"  linux-cpu-candidate:\n    continue-on-error: true\n",1),
            modified.replace(b'test "$PRODUCER" = success',b'test "$PRODUCER" = skipped',1),
            modified+b"  new-main-job:\n    runs-on: ubuntu-24.04\n",
        ):
            with self.subTest(altered=altered[-80:]):self.assertNotEqual(f(raw),f(altered))
        for altered in (
            modified.replace(header,header.replace(b"github.event_name == 'pull_request'",b"always()"),1),
            modified.replace(header,header.replace(b"actions: read",b"actions: write"),1),
            modified.replace(header,header+b"    outputs:\n      fake: x\n",1),
            modified.replace(added,b"      - name: Alias\n        run: *shared\n",1),
            modified.replace(added,b"      - name: Anchor\n        run: &shared echo x\n",1),
            modified.replace(added,b"      - name: Merge\n        <<: {run: x}\n",1),
            modified.replace(added,b"      - name: Tab\n        run:\tx\n",1),
            modified.replace(added,b"      - name: Tag\n        run: !custom echo x\n",1),
            modified.replace(added,b"      - name: Unicode break\n        run: x\xe2\x80\xa8x\n",1),
            modified.replace(added,header+added,1),
        ):
            with self.subTest(altered=altered[-80:]),self.assertRaises(ValueError):f(altered)

    def test_pr_only_transition_requires_exact_mode_and_all_cpu_auxiliary_inputs(self):
        check=m["PR_ONLY_CHECK"]
        raw=(Path(__file__).resolve().parent.parent / check).read_bytes()
        header=m["PR_ONLY_HEADER"].encode()
        changed=raw.replace(header,header+b"      - name: Synthetic PR-only acceptance\n        run: echo x\n",1)
        validate=m["pr_only_ci_transition"];g=validate.__globals__
        old="a"*40;new="b"*40
        def execute(paths=(check,), changed_raw=changed, wrong_path=None, wrong_mode=False):
            def git(*args):
                self.assertEqual(args[0],"show")
                return raw if args[1]==old+":"+check else changed_raw
            def tracked(commit,path):
                if path==check:
                    content=raw if commit==old else changed_raw
                    return ("100755" if wrong_mode and commit==new else "100644",hashlib.sha256(content).hexdigest())
                return ("100644","9"*64 if path==wrong_path and commit==new else "8"*64)
            with mock.patch.dict(g,{"git":git,"tracked_object":tracked}):
                return validate(old,new,paths)
        self.assertEqual(execute(),m["PR_ONLY_TRANSITION_ID"])
        with self.assertRaises(ValueError):execute(paths=(check,"scripts/package-linux.sh"))
        with self.assertRaises(ValueError):execute(wrong_mode=True)
        for path in m["PR_ONLY_AUXILIARY"]:
            with self.subTest(path=path),self.assertRaises(ValueError):execute(wrong_path=path)
        with self.assertRaises(ValueError):execute(changed_raw=changed.replace(b'test "$PRODUCER" = success',b'test "$PRODUCER" = skipped',1))

    def test_scoped_exception_rebinds_original_continuity_artifact(self):
        old,report,_=fixture()
        report["external_engine"]={"kind":"synthetic"}
        run={"id":42,"head_sha":"a"*40,"repository":{"id":99}}
        check=m["verify_prior_continuity"];g=check.__globals__
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);prior=d/"prior.zip";journal=d/"journal.zip"
            report_bytes=json.dumps(report).encode()
            with zipfile.ZipFile(prior,"w") as z:
                z.writestr("endurance-report.json",report_bytes)
            journal_bytes=b'{"synthetic":true}\n'
            with zipfile.ZipFile(journal,"w") as z:
                z.writestr("external-engine-continuity.ndjson",journal_bytes)
            pin=hashlib.sha256(journal.read_bytes()).hexdigest()
            item={"id":51,"name":"official-external-engine-continuity","expired":False,
                  "size_in_bytes":journal.stat().st_size,"digest":"sha256:"+pin,
                  "workflow_run":{"id":42,"head_sha":"a"*40,"repository_id":99,"head_repository_id":99}}
            def execute(metadata=item, actual_report=report, bad_proof=False, missing=False):
                def api(repo,suffix,token,helper):
                    self.assertIn("actions/runs/42/artifacts?name=official-external-engine-continuity",suffix)
                    return {"total_count":0 if missing else 1,"artifacts":[] if missing else [metadata]}
                def fetch(endpoint,token,aid,rid,digest,target,name):
                    self.assertEqual((aid,rid,name),("51","42","official-external-engine-continuity"))
                    target.write_bytes(journal.read_bytes())
                def verify(j,r,seconds,manifest):
                    self.assertEqual(j.read_bytes(),journal_bytes)
                    self.assertEqual(r.read_bytes(),report_bytes)
                    self.assertEqual((seconds,manifest),(2700,old["candidate"]))
                    if bad_proof:raise ValueError("invalid chain")
                    return {"result":"pass","samples":123,"journal_tip_sha256":"7"*64}
                with mock.patch.dict(g,{"api":api}),mock.patch.object(runpy,"run_path",return_value={"verify":verify}):
                    return check(run,old,actual_report,prior,"burncloud/node","mock-token",{"fetch_exact":fetch})
            self.assertEqual(execute(),{"artifact_id":51,"artifact_sha256":pin,"samples":123,"journal_tip_sha256":"7"*64})
            with self.assertRaises(ValueError):execute(missing=True)
            with self.assertRaises(ValueError):execute(bad_proof=True)
            with self.assertRaises(ValueError):execute(metadata={**item,"digest":"sha256:"+"0"*64})
            with self.assertRaises(ValueError):execute(metadata={**item,"workflow_run":{**item["workflow_run"],"repository_id":100}})
            with self.assertRaises(ValueError):execute(actual_report={**report,"external_engine":None})
            with self.assertRaises(ValueError):execute(actual_report={**report,"scope":"changed"})

    def test_new_dockerfile_build_input_cannot_bypass_strict_gate(self):
        self.assertIn("deploy/portable-build/Dockerfile",m["BUILD_INPUTS"])
        self.assertIn("scripts/ci-runtime-acceptance.sh",m["WORKFLOW_INPUTS"])
        self.assertIn("scripts/ci-acceptance-gate.py",m["WORKFLOW_INPUTS"])

    def test_queue_key_and_recheck_fail_closed(self):
        workflow=(Path(__file__).resolve().parent.parent/m["WORKFLOW"]).read_text()
        def snippet(name):
            step=workflow.split("      - name: "+name+"\n",1)[1].split("      - name:",1)[0]
            match=re.search(r"python3 - <<'PY'[^\n]*\n(.*?)\n {10}PY",step,re.S)
            self.assertIsNotNone(match)
            return textwrap.dedent(match.group(1))
        select=snippet("Bind automatic queue key to verified executable bytes")
        recheck=snippet("Independently re-read original exact-ID ZIP after waiting")
        previous,report,current=fixture()
        with tempfile.TemporaryDirectory() as td:
            temp=Path(td);env={**os.environ,"RUNNER_TEMP":td,
                              "SOURCE_SHA":current["candidate"]["source_sha"],
                              "SOURCE_RUN_ID":current["candidate"]["ci_run_id"],
                              "EXPECTED_BINARY_SHA":current["candidate"]["binary_sha256"]}
            def execute(code,value,overrides=None):
                (temp/"endurance-readback.json").write_text(json.dumps(value))
                return subprocess.run([sys.executable,"-c",code],env={**env,**(overrides or {})},
                                      capture_output=True,text=True,timeout=5)
            result=execute(select,current)
            self.assertEqual(result.returncode,0)
            self.assertEqual(result.stdout,"binary_sha256="+env["EXPECTED_BINARY_SHA"]+"\n")
            self.assertEqual(execute(recheck,current).returncode,0)
            for key,value in (("source_sha","0"*40),("ci_run_id","999"),("binary_sha256","forged\nother_key=unsafe"),
                              ("packaging_tree","dirty"),("result","not-verified")):
                bad=copy.deepcopy(current);bad["candidate"][key]=value
                with self.subTest(key=key):
                    result=execute(select,bad)
                    self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout,"")
            bad=copy.deepcopy(current);bad["original_three_files_byte_identical"]=False
            self.assertNotEqual(execute(select,bad).returncode,0)
            self.assertNotEqual(execute(recheck,bad).returncode,0)
            self.assertNotEqual(execute(recheck,current,{"EXPECTED_BINARY_SHA":"0"*64}).returncode,0)
            self.assertNotEqual(execute(recheck,current,{"SOURCE_RUN_ID":"999"}).returncode,0)

    def test_daily_queue_and_manual_both_run_fresh(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / m["WORKFLOW"]).read_text()
        extended = (root / ".github/workflows/extended-candidate-endurance.yml").read_text()
        for text in (workflow, extended):
            self.assertIn("needs: select-key", text)
            self.assertIn("cron: '17 18 * * *'", text)
            self.assertIn("  workflow_dispatch:", text)
            self.assertNotIn("  workflow_run:", text)
            self.assertNotIn("github.event.workflow_run", text)
            self.assertIn("cancel-in-progress: false", text)
            self.assertIn('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]', text)
            self.assertIn('[ "$GITHUB_EVENT_NAME" = schedule ]', text)
            self.assertIn("SOURCE_SHA: ${{ needs.select-key.outputs.source_sha }}", text)
            self.assertIn("SOURCE_RUN_ID: ${{ needs.select-key.outputs.source_run_id }}", text)
            self.assertNotIn("steps.reuse.outputs.enabled", text)
        self.assertIn("format('daily-{0}', needs.select-key.outputs.binary_sha256)", workflow)
        self.assertIn("format('manual-{0}', github.run_id)", workflow)
        self.assertIn("cancel-in-progress: false\n      queue: max", workflow)
        self.assertIn("--seconds 2700 --concurrency 4", workflow)
        self.assertIn("--seconds 14400 --concurrency 4", extended)

    def test_daily_resolver_exact_main_history(self):
        root = Path(__file__).resolve().parent.parent
        def shell(path):
            text = path.read_text()
            start = text.index("      - name: Resolve the exact latest successful main Rust candidate\n")
            run = text[start:].split("        run: |\n", 1)[1]
            lines = []
            for line in run.splitlines():
                if line and not line.startswith("          "):
                    break
                lines.append(line[10:] if line else "")
            return "\n".join(lines) + "\n"
        resolver = shell(root / m["WORKFLOW"])
        self.assertEqual(resolver, shell(root / ".github/workflows/extended-candidate-endurance.yml"))
        subprocess.run(["bash", "-n"], input=resolver, text=True, check=True)
        with tempfile.TemporaryDirectory() as dr:
            p = Path(dr)
            repo = p / "repo"
            repo.mkdir()
            (repo / "scripts").mkdir()
            (repo / "scripts/select-endurance-artifact.py").write_bytes(
                (root / "scripts/select-endurance-artifact.py").read_bytes())
            def git(*cmd):
                return subprocess.check_output(["git", *cmd], cwd=repo, text=True,
                                               stderr=subprocess.DEVNULL).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            git("add", ".")
            git("commit", "-qm", "base")
            old = git("rev-parse", "HEAD")
            git("commit", "-qm", "green", "--allow-empty")
            green = git("rev-parse", "HEAD")
            git("commit", "-qm", "unverified head", "--allow-empty")
            head = git("rev-parse", "HEAD")
            git("commit", "-qm", "later queued", "--allow-empty")
            future = git("rev-parse", "HEAD")
            git("checkout", "-q", head)
            scratch, bin_dir = p / "temp", p / "bin"
            scratch.mkdir()
            bin_dir.mkdir()
            gh = bin_dir / "gh"
            gh.write_text('#!/bin/sh\n[ "$1" = api ] || exit 20\ncase "$2" in *actions/workflows/check.yml/runs*|*actions/runs/*) cat "$MOCK_RESPONSE";; *) exit 21;; esac\n')
            gh.chmod(0o755)
            ident = {"full_name": "burncloud/node", "id": 12}
            def run(i, sha, **kw):
                return dict({"id": i, "name": "Rust", "path": ".github/workflows/check.yml",
                             "event": "push", "status": "completed", "conclusion": "success",
                             "head_branch": "main", "head_sha": sha, "run_attempt": 1,
                             "repository": ident, "head_repository": ident}, **kw)
            def execute(event, response, wanted=None, request="", sha=head):
                f, output, env_file = p / "response", p / "out", p / "env"
                f.write_text(json.dumps(response))
                output.write_text("")
                env_file.write_text("")
                env = dict(os.environ, PATH=str(bin_dir)+":"+os.environ["PATH"],
                           MOCK_RESPONSE=str(f), GITHUB_EVENT_NAME=event, GITHUB_REPOSITORY="burncloud/node",
                           GITHUB_SHA=sha, REQUESTED_RUN=request, GITHUB_OUTPUT=str(output),
                           GITHUB_ENV=str(env_file), RUNNER_TEMP=str(scratch))
                result = subprocess.run(["bash", "-e", "-c", resolver], cwd=repo, env=env,
                                        text=True, capture_output=True, timeout=10)
                if wanted is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(output.read_text(), "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    rid, selected = wanted
                    self.assertEqual(output.read_text(), f"source_run_id={rid}\nsource_sha={selected}\n")
                    self.assertEqual(env_file.read_text(), f"SOURCE_RUN_ID={rid}\nSOURCE_SHA={selected}\n")
            cases = [
                ("schedule", {"workflow_runs": [run(200, future), run(100, old), run(99, green)]}, (99, green), ""),
                ("schedule", {"workflow_runs": [run(99, green), run(120, green), run(200, old)]}, (120, green), ""),
                ("schedule", {"workflow_runs": [run(100, head), run(99, green)]}, (100, head), ""),
                ("schedule", {"workflow_runs": [run(200, future)]}, None, ""),
                ("schedule", {"workflow_runs": []}, None, ""),
                ("schedule", {"workflow_runs": [run(100, green, event="pull_request")]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, green, conclusion="failure")]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, green, head_repository={"full_name": "other/node", "id": 13})]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, green, path=".github/workflows/other.yml")]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, "x"*40)]}, None, ""),
                ("workflow_dispatch", run(100, old), None, "100"),
                ("workflow_dispatch", run(100, green), None, "100"),
                ("workflow_dispatch", run(100, head), (100, head), "100"),
                ("workflow_dispatch", run(100, head, run_attempt=2), None, "100"),
                ("workflow_dispatch", run(100, head, run_attempt=True), None, "100"),
                ("workflow_dispatch", run(100, head, run_attempt=None), None, "100"),
                ("workflow_dispatch", {k: v for k, v in run(100, head).items() if k != "run_attempt"}, None, "100"),
                ("workflow_dispatch", run(100, head, run_attempt="1"), None, "100"),
                ("schedule", {"workflow_runs": [run(100, head, run_attempt=2), run(99, green)]}, (99, green), ""),
                ("schedule", {"workflow_runs": [run(100, head, run_attempt=2)]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, head, run_attempt=False)]}, None, ""),
                ("schedule", {"workflow_runs": [run(100, head, run_attempt=None)]}, None, ""),
                ("schedule", {"workflow_runs": [{k: v for k, v in run(100, head).items() if k != "run_attempt"}]}, None, ""),
                ("workflow_dispatch", run(100, future), None, "100"),
                ("workflow_dispatch", run(100, head), None, "101"),
                ("workflow_dispatch", run(100, old), None, "1/../../"),
                ("workflow_dispatch", run(100, head, head_branch="release/test"), None, "100"),
                ("workflow_run", run(100, old), None, "100"),
            ]
            for i, case in enumerate(cases):
                with self.subTest(case=i):
                    execute(*case)
            execute("schedule", {"workflow_runs": [run(100, green)]}, None, sha="a"*40)

    def test_actual_execution_contract_not_reuse_policy(self):
        workflow=(Path(__file__).resolve().parent.parent/m["WORKFLOW"]).read_bytes()
        old=workflow.replace(b"        if: steps.reuse.outputs.enabled != 'true'\n",b"")
        self.assertEqual(m["contract"](old),m["contract"](workflow))
        with self.assertRaises(ValueError):m["contract"](workflow.replace(b"--seconds 2700",b"--seconds 30"))
        with self.assertRaises(ValueError):m["contract"](workflow.replace(b"ubuntu-24.04",b"ubuntu-22.04"))


if __name__=="__main__":
    unittest.main(verbosity=2)
