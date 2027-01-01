#!/usr/bin/env python3
"""Synthetic negative controls for receipt consistency, never physical proof."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

V = runpy.run_path(str(Path(__file__).with_name("verify-native-shared-gpu.py")))
CHAT, ENGINE, MEMBERS = V["CHAT"], V["ENGINE"], V["MEMBERS"]


def fixture():
    d = {"index": 0, "name": "Synthetic RTX fixture", "driver": "fixture-driver",
         "compute_capability": "8.6", "total_mib": 12288, "used_mib": 980}
    g = {"source": "windows-wddm-process-dedicated", "dedicated_bytes": 3000000000}
    binding = {"readiness_sha256": "e"*64, "response_binding_sha256": "e"*64,
               "request_attempt_sha256": "f"*64, "response_attempt_sha256": "f"*64,
               "serving_profile_sha256": "sha256:"+"d"*64}
    usage = {"input": 26, "output": 7, "total": 33, "sampled_output": 8, "engine_stop_type": "eos", "fixed_answer": '{"answer": 56}'}
    j = {"usage": usage, "wall_ms": 301.1, "gpu_memory": g, "binding": binding}
    sse = copy.deepcopy(j)
    sse["binding"]["request_attempt_sha256"] = sse["binding"]["response_attempt_sha256"] = "a"*64
    sse["usage"]["fixed_answer"] = '{\n  "answer":56\n}'
    s = {k: True for k in ("closed_by_default", "unauthenticated_refused", "owner_api_isolated",
         "wrong_pin_refused", "owner_pause_refused", "warmup_and_refusals_excluded", "gpu_residency_proven",
         "fixed_answer_json_sse_pass", "strict_gpu_and_pin_required", "authenticated_readiness_heads_match",
         "closed_readiness_binding_absent", "unload_proven", "device_baseline_restored")}
    s.update(result="pass", scope=V["SUBSCOPE"], wrong_pin_admission_delta=0,
             placement={"model":"cuda-pilot-chat", "weight_sha256":CHAT, "gpu_layers":37,"total_layers":37,
                        "process_id": 12345,"gpu_memory":g,"device":{**d,"used_mib":3825}},
             json=j, sse=sse, owner_guarded_thermal_limit_c=75, observed_temperatures_c=[61,62,63],
             owner_terminal_counters={"jobs":2,"input":52,"output":16,"embedding_jobs":0,"embedding_input":0})
    return {"result":"pass","scope":V["SCOPE"],"source_sha":"b"*40,"binary_sha256":"c"*64,"version":"0.3.2",
            "shared_worker_only":True,"shared_worker_phase":"complete","chat_profile":"qwen3-4b-q4km",
            "weights":{"chat":CHAT},"unload_proven":True,"synthetic_fixture_removed":True,
            "engine":{"kind":"official-llama.cpp","tag":"b13799","backend":"cuda13","executable_sha256":ENGINE,
                      "bundle_verified":True,"verified_cuda_members":[{"name":n,"bytes":b,"sha256":h} for n,(b,h) in MEMBERS.items()]},
            "device_before":d,"device_after":{**d,"used_mib":981},"shared_worker":s,
            "start_utc":"2027-01-01T00:00:00.1234567Z","end_utc":"2027-01-01T00:00:15.1234567Z"}


class Controls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="synthetic-shared-receipt-")
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"synthetic.json"
        self.expected={"source_sha":"b"*40,"binary_sha256":"c"*64,"gpu_name":"Synthetic RTX fixture",
                       "driver":"fixture-driver","thermal_limit_c":75}
    def check(self, record, expected=None, raw=None):
        raw=json.dumps(record).encode() if raw is None else raw
        self.path.write_bytes(raw)
        return V["verify"](self.path, {**self.expected,"report_sha256":hashlib.sha256(raw).hexdigest(),**(expected or {})})
    def test_valid_synthetic_only(self):
        r=self.check(fixture())
        self.assertEqual(r["result"],"receipt-consistent")
        self.assertFalse(r["independent_physical_attestation"])
        self.assertFalse(r["router_probe_authorization"])
        self.assertEqual((r["input_tokens"],r["visible_output_tokens"],r["sampled_output_tokens"]),(52,14,16))
    def test_negative_controls(self):
        cases=[
          (("result",),"fail"),
          (("shared_worker_only",),1),
          (("shared_worker_phase",),"physical-sse"),
          (("source_sha",),"d"*40),
          (("binary_sha256",),"e"*64),
          (("weights","chat"),"e"*64),
          (("synthetic_fixture_removed",),False),
          (("engine","backend"),"cpu"),
          (("engine","bundle_verified",),False),
          (("engine","verified_cuda_members",1,"sha256"),"f"*64),
          (("engine","verified_cuda_members",0,"bytes"),1),
          (("device_after","used_mib"),1109),
          (("device_after","driver"),"wrong"),
          (("shared_worker","placement","gpu_layers"),36),
          (("shared_worker","placement","process_id"),True),
          (("shared_worker","json","gpu_memory","dedicated_bytes"),0),
          (("shared_worker","sse","gpu_memory","source"),"self-estimate"),
          (("shared_worker","strict_gpu_and_pin_required"),False),
          (("shared_worker","owner_guarded_thermal_limit_c"),76),
          (("shared_worker","observed_temperatures_c",2),75),
          (("shared_worker","owner_terminal_counters","output"),14),
          (("shared_worker","owner_terminal_counters","jobs"),3),
          (("shared_worker","wrong_pin_admission_delta"),True),
          (("shared_worker","json","usage","fixed_answer"),'{"answer":"56"}'),
          (("shared_worker","sse","usage","fixed_answer"),'<think>x</think>{"answer":56}'),
          (("shared_worker","json","usage","fixed_answer"),'{"answer":56,"answer":56}'),
          (("shared_worker","json","usage","total"),34),
          (("shared_worker","sse","usage","engine_stop_type"),"limit"),
          (("shared_worker","json","binding","response_binding_sha256"),"1"*64),
          (("shared_worker","sse","binding","response_attempt_sha256"),"1"*64),
          (("shared_worker","sse","binding","serving_profile_sha256"),"sha256:"+"2"*64),
          (("shared_worker","sse","wall_ms"),float("inf")),
          (("shared_worker","closed_readiness_binding_absent"),False),
          (("end_utc",),"2027-01-01T00:00:00.2234567Z"),
        ]
        for path,value in cases:
            with self.subTest(path=path):
                r=fixture();node=r
                for k in path[:-1]:node=node[k]
                node[path[-1]]=value
                with self.assertRaises((ValueError,KeyError,TypeError,OverflowError)):
                    self.check(r)
        r=fixture()
        r["shared_worker"]["sse"]["binding"]["request_attempt_sha256"]=r["shared_worker"]["sse"]["binding"]["response_attempt_sha256"]="f"*64
        with self.assertRaises(ValueError):self.check(r)
        r=fixture()
        del r["shared_worker"]["sse"]["binding"]
        with self.assertRaises(ValueError):self.check(r)
        r=fixture();r["failure_stage"]="owned-process-cleanup"
        with self.assertRaises(ValueError):self.check(r)
        raw=json.dumps(fixture()).encode().replace(b'"result": "pass"',b'"result": "fail", "result": "pass"',1)
        with self.assertRaises(ValueError):self.check(None, raw=raw)
        with self.assertRaises(ValueError):self.check(fixture(),expected={"report_sha256":"0"*64})


if __name__ == "__main__":
    unittest.main()
