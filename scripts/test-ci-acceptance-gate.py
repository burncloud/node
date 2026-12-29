#!/usr/bin/env python3
"""Pure metadata controls; synthetic jobs are not actual CI execution."""
import copy
from pathlib import Path
import runpy
import unittest

g=runpy.run_path(str(Path(__file__).with_name("ci-acceptance-gate.py")))
HEAD="a"*40
RUN=12345

def job(name,attempt=1,job_id=1):
    return {"name":name,"run_id":RUN,"run_attempt":attempt,"head_sha":HEAD,
            "status":"completed","conclusion":"success","id":job_id,
            "steps":[{"name":label,"status":"completed","conclusion":"success"} for label in g["EXPECTED"][name]]}

class GateTests(unittest.TestCase):
    def setUp(self):
        self.data={"jobs":[job(n,job_id=i) for i,n in enumerate(g["EXPECTED"],1)]}
        self.data["total_count"]=len(self.data["jobs"])
    def verify(self,x=None,attempt=1,transition=False):
        return g["verify"](self.data if x is None else x,RUN,attempt,HEAD,transition)
    def test_exact_five(self):
        self.assertEqual(len(self.verify()["jobs"]),5)
    def test_missing_or_truncated(self):
        d=copy.deepcopy(self.data);d["jobs"].pop()
        with self.assertRaises(ValueError):self.verify(d)
        d["total_count"]-=1
        with self.assertRaises(ValueError):self.verify(d)
    def test_duplicate_and_cross_run(self):
        d=copy.deepcopy(self.data);d["jobs"].append(d["jobs"][0]);d["total_count"]+=1
        with self.assertRaises(ValueError):self.verify(d)
        for key,value in (("run_id",RUN+1),("head_sha","b"*40),("run_attempt",2)):
            d=copy.deepcopy(self.data);d["jobs"][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.verify(d)
    def test_failed_skipped_cancelled_newest_cell(self):
        for conclusion in ("failure","skipped","cancelled"):
            d=copy.deepcopy(self.data);d["jobs"][1]["conclusion"]=conclusion
            with self.subTest(conclusion=conclusion),self.assertRaises(ValueError):self.verify(d)
    def test_missing_or_skipped_required_step(self):
        for status in ("skipped","failure",None):
            d=copy.deepcopy(self.data)
            if status is None:d["jobs"][2]["steps"].pop()
            else:d["jobs"][2]["steps"][0]["conclusion"]=status
            with self.subTest(status=status),self.assertRaises(ValueError):self.verify(d)
    def test_official_engine_required_for_producer_and_each_cell(self):
        for i, candidate in enumerate(self.data["jobs"]):
            for result in ("skipped", "failure", "missing"):
                d=copy.deepcopy(self.data)
                steps=d["jobs"][i]["steps"]
                target=next(s for s in steps if s["name"]==g["OFFICIAL_ENGINE"])
                if result=="missing":steps.remove(target)
                else:target["conclusion"]=result
                with self.subTest(job=candidate["name"],result=result),self.assertRaises(ValueError):
                    self.verify(d)
    def test_legacy_native_steps_cannot_substitute_external_engine_proof(self):
        d=copy.deepcopy(self.data)
        d["jobs"][0]["steps"]=[s for s in d["jobs"][0]["steps"]
            if s["name"] not in {g["OFFICIAL_ENGINE"],"Require no embedded llama.cpp or native GPU dependency"}]
        for label in ("Verify actual native CPU baseline in release CMake cache","Record bounded native CPU build timing"):
            d["jobs"][0]["steps"].append({"name":label,"status":"completed","conclusion":"success"})
        with self.assertRaises(ValueError):self.verify(d)
    def test_explicit_frozen_transition_required(self):
        with self.assertRaises(ValueError):self.verify(transition=True)
        self.data["jobs"][-1]["steps"].append({"name":"Download frozen previous candidate for 0.3.2 transition","status":"completed","conclusion":"success"})
        self.assertEqual(self.verify(transition=True)["result"],"pass")
    def test_partial_rerun_reuses_only_current_successful_prior_cells(self):
        d=copy.deepcopy(self.data)
        name="linux-pr-acceptance (core)"
        nxt=job(name,attempt=2,job_id=99);d["jobs"].append(nxt);d["total_count"]+=1
        self.assertEqual(self.verify(d,attempt=2)["jobs"][name],99)
        nxt["conclusion"]="failure"
        with self.assertRaises(ValueError):self.verify(d,attempt=2)
    def test_new_producer_must_not_reuse_older_consumer_cells(self):
        d=copy.deepcopy(self.data);d["jobs"].append(job("linux-cpu-candidate",attempt=2,job_id=99));d["total_count"]+=1
        with self.assertRaises(ValueError):self.verify(d,attempt=2)

if __name__=="__main__":unittest.main(verbosity=2)
