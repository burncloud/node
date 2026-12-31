#!/usr/bin/env python3
"""Verify one completed owner-authorized physical 24h GPU receipt offline.

No device control, network, model download, or release/production SLA claim.
The SHA chain detects gaps and changes relative to the final receipt: it is
not a signature or independent hardware attestation by itself.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import pathlib as P
import re
import tempfile

CHAT = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
EMBED = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"
SCOPE = "incomplete physical GPU observation, not a release or pass"
DAY = 86400


def need(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    need(path.is_file() and not path.is_symlink(), "expected regular receipt file")
    raw = path.read_bytes()
    need(len(raw) <= 65536, "receipt exceeds bounded size")
    return raw


def obj(raw):
    def pairs(rows):
        d = {}
        for k, v in rows:
            need(k not in d, "duplicate JSON key")
            d[k] = v
        return d
    d = json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))
    need(isinstance(d, dict), "expected JSON object")
    return d


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def positive_int(value):
    return type(value) is int and value > 0


def stamp(value):
    d = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(d.tzinfo is not None, "timestamp missing zone")
    return d


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(report_path, root, expected):
    raw_report = regular(report_path)
    need(digest(raw_report) == expected["report_sha256"], "independent final report hash mismatch")
    r = obj(raw_report)
    e = r["endurance"]
    need(r["result"] == e["result"] == "pass" and e["durability_evidence_requested"] is True,
         "not a completed explicit durability run")
    need(r["scope"] == "native Windows isolated 24-hour physical GPU durability; no WAN, concurrent production SLA or release claim",
         "wrong final report scope")
    need(r["chat_profile"] == "qwen3-4b-q4km" and r["weights"] == {"chat": CHAT, "embed": EMBED},
         "wrong independently pinned weights")
    need(r["engine"]["kind"] == "official-llama.cpp" and r["engine"]["tag"] == "b13799" and r["engine"]["backend"] == "cuda13",
         "wrong external engine")
    binding = {"source_sha": r["source_sha"], "binary_sha256": r["binary_sha256"],
               "chat_sha256": CHAT, "embedding_sha256": EMBED, "engine_sha256": r["engine"]["executable_sha256"]}
    need(all(binding[k] == expected[k] for k in ("source_sha", "binary_sha256", "engine_sha256")),
         "independent candidate or engine pin mismatch")
    for k, v in binding.items():
        need(isinstance(v, str) and re.fullmatch("[0-9a-f]{"+("40" if k=="source_sha" else "64")+"}",v),
             "invalid pinned identity")
    need(r["chat"]["gpu_layers"] == r["chat"]["total_layers"] == 37 and
         r["embedding"]["gpu_layers"] == r["embedding"]["total_layers"] == 7 and r["embedding"]["dimensions"] == 384,
         "full GPU placement or vector dimensions not proven")
    need(r["unload_proven"] is True and e["unload_proven"] is True and e["unload_pending"] is False,
         "owned unload not proven")
    answer = r["product_answer"]
    need(answer["result"] == "pass" and all(answer[k] is True for k in (
        "raw_json_correct","final_answer_correct","non_thinking_observed","hard_thinking_control","gpu_residency_proven")) and
        answer["thinking_marker_visible"] is False and answer["separate_thinking_present"] is False,
        "correct non-thinking product answer not proven")
    need(e["requested_seconds"] == DAY and finite(e["elapsed_seconds"]) and e["elapsed_seconds"] >= DAY and
         finite(e["wall_seconds"]) and abs(e["wall_seconds"]-e["elapsed_seconds"]) <= 2.5,
         "24-hour uninterrupted timing not proven")
    count=e["checkpoints"];limit=e["thermal_limit_c"]
    need(type(count) is int and math.ceil(DAY/75)<=count<=2000 and type(limit) is int and 60<=limit<=85,
         "invalid coverage or thermal guard")
    preflight=r["durability_thermal_preflight"]
    need(type(preflight["temperature_c"]) is int and 0<=preflight["temperature_c"]<limit,
         "owner thermal preflight missing")
    need(root.is_dir() and not root.is_symlink(), "expected own checkpoint directory")
    expected=[root/f"checkpoint-{i:04d}.json" for i in range(1,count+1)]
    need(sorted(p.name for p in root.iterdir()) == sorted(p.name for p in expected), "missing or extra checkpoint")
    start=stamp(e["start_utc"]);prior=None;chain="0"*64;max_gap=0.0
    for i,path in enumerate(expected,1):
        raw=regular(path);q=obj(raw)
        need(q["schema"]==1 and q["scope"]==SCOPE and q["requested_seconds"]==DAY and q["sequence"]==i and
             q["previous_sha256"]==chain and all(q[k]==v for k,v in binding.items()),
             "checkpoint identity or chain mismatch")
        elapsed=q["elapsed_seconds"]
        need(finite(elapsed) and elapsed>0 and abs((stamp(q["observed_utc"])-start).total_seconds()-elapsed)<=5,
             "checkpoint time differs from uninterrupted wall clock")
        gap=elapsed-(prior["elapsed_seconds"] if prior else 0)
        need(0<gap<=75, "checkpoint gap exceeds bound")
        max_gap=max(max_gap,gap)
        for k in ("cycles","output_tokens","embedding_tokens","gpu_samples","device_peak_mib",
                  "chat_min_dedicated_bytes","embed_min_dedicated_bytes"):
            need(positive_int(q[k]), "invalid physical GPU counter")
        need(type(q["temperature_c"]) is int and type(q["temperature_peak_c"]) is int and
             0<=q["temperature_c"]<=q["temperature_peak_c"]<limit,
             "owner thermal guard not proven")
        need(finite(q["thermal_sample_elapsed_seconds"]) and 0<=q["thermal_sample_elapsed_seconds"]<=elapsed and
             elapsed-q["thermal_sample_elapsed_seconds"]<=30 and finite(q["maximum_thermal_gap_seconds"]) and
             0<=q["maximum_thermal_gap_seconds"]<=30, "stale physical thermal observation")
        for k in ("power_w","power_peak_w"):
            need(q[k] is None or (finite(q[k]) and 0<=q[k]<=1000),"invalid sampled power")
        if q["power_w"] is not None:
            need(q["power_peak_w"] is not None and q["power_w"]<=q["power_peak_w"],"power peak contradicts sample")
        if prior:
            for k in ("cycles","output_tokens","embedding_tokens"):
                need(q[k]>prior[k],"non-increasing completed work")
            need(q["gpu_samples"]>=prior["gpu_samples"] and
                 (gap<15 or q["gpu_samples"]>prior["gpu_samples"]) and
                 q["thermal_sample_elapsed_seconds"]>=prior["thermal_sample_elapsed_seconds"] and
                 q["maximum_thermal_gap_seconds"]>=prior["maximum_thermal_gap_seconds"],
                 "thermal or GPU sample coverage regressed")
            for k in ("device_peak_mib","temperature_peak_c"):
                need(q[k]>=prior[k],"peak observation regressed")
            for k in ("chat_min_dedicated_bytes","embed_min_dedicated_bytes"):
                need(q[k]<=prior[k],"minimum observation regressed")
            if prior["power_peak_w"] is not None:
                need(q["power_peak_w"] is not None and q["power_peak_w"]>=prior["power_peak_w"],"power peak regressed")
        chain=digest(raw);prior=q
    need(chain==e["checkpoint_chain_sha256"] and abs(prior["elapsed_seconds"]-e["elapsed_seconds"])<=0.0011,
         "final checkpoint binding or elapsed time differs")
    for k,out in (("cycles","completed_cycles"),("output_tokens","output_tokens"),("embedding_tokens","embedding_tokens"),
                  ("gpu_samples","gpu_samples"),("temperature_peak_c","temperature_peak_c"),("maximum_thermal_gap_seconds","maximum_thermal_gap_seconds"),("power_peak_w","power_peak_w"),
                  ("device_peak_mib","device_peak_mib"),("chat_min_dedicated_bytes","chat_min_dedicated_bytes"),
                  ("embed_min_dedicated_bytes","embed_min_dedicated_bytes")):
        need(prior[k]==e[out], "final checkpoint counters differ")
    need(e["chat_requests"]==e["embedding_requests"]==e["completed_cycles"] and
         e["embedding_vectors"]==2*e["completed_cycles"],"request accounting mismatch")
    return {"result":"pass","scope":"one isolated physical GPU 24-hour receipt only; no concurrent production SLA or WAN",
            "source_sha":binding["source_sha"],"binary_sha256":binding["binary_sha256"],
            "seconds":e["elapsed_seconds"],"checkpoints":count,"maximum_checkpoint_gap_seconds":round(max_gap,3),
            "cycles":e["completed_cycles"],"temperature_peak_c":e["temperature_peak_c"],"maximum_thermal_gap_seconds":e["maximum_thermal_gap_seconds"],
            "power_peak_w":e["power_peak_w"],"checkpoint_chain_sha256":chain,"final_report_sha256":digest(raw_report)}


def self_test():
    with tempfile.TemporaryDirectory(prefix="synthetic-durability-verifier-") as tmp:
        p=P.Path(tmp);root=p/"durability-checkpoints";root.mkdir()
        start=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc);chain="0"*64
        identity={"source_sha":"a"*40,"binary_sha256":"b"*64,"chat_sha256":CHAT,"embedding_sha256":EMBED,"engine_sha256":"c"*64}
        for i in range(1,1441):
            row={"schema":1,"scope":SCOPE,"sequence":i,"previous_sha256":chain,**identity,
                 "requested_seconds":DAY,"observed_utc":(start+dt.timedelta(seconds=60*i)).isoformat(),
                 "elapsed_seconds":60*i,"cycles":i*10,"output_tokens":i*640,"embedding_tokens":i*33,
                 "gpu_samples":i*4,"temperature_c":70,"temperature_peak_c":72,"thermal_sample_elapsed_seconds":60*i-1,"maximum_thermal_gap_seconds":15,"power_w":100.5,"power_peak_w":110.5,
                 "device_peak_mib":4000,"chat_min_dedicated_bytes":3000000000,"embed_min_dedicated_bytes":200000000}
            raw=json.dumps(row).encode();(root/f"checkpoint-{i:04d}.json").write_bytes(raw);chain=digest(raw)
        r={"result":"pass","scope":"native Windows isolated 24-hour physical GPU durability; no WAN, concurrent production SLA or release claim",
           "source_sha":identity["source_sha"],"binary_sha256":identity["binary_sha256"],"weights":{"chat":CHAT,"embed":EMBED},
           "chat_profile":"qwen3-4b-q4km","engine":{"kind":"official-llama.cpp","tag":"b13799","backend":"cuda13","executable_sha256":identity["engine_sha256"]},
           "chat":{"gpu_layers":37,"total_layers":37},"embedding":{"gpu_layers":7,"total_layers":7,"dimensions":384},
           "unload_proven":True,"durability_thermal_preflight":{"temperature_c":60,"power_w":10.0},"product_answer":{"result":"pass","raw_json_correct":True,"final_answer_correct":True,
            "non_thinking_observed":True,"hard_thinking_control":True,"gpu_residency_proven":True,
            "thinking_marker_visible":False,"separate_thinking_present":False},
           "endurance":{"result":"pass","durability_evidence_requested":True,"requested_seconds":DAY,"elapsed_seconds":DAY,"wall_seconds":DAY,
            "unload_proven":True,"unload_pending":False,"checkpoints":1440,"thermal_limit_c":83,"start_utc":start.isoformat(),
            "checkpoint_chain_sha256":chain,"completed_cycles":row["cycles"],"chat_requests":row["cycles"],"embedding_requests":row["cycles"],
            "embedding_vectors":2*row["cycles"],**{k:row[k] for k in ("output_tokens","embedding_tokens","gpu_samples","temperature_peak_c","maximum_thermal_gap_seconds","power_peak_w","device_peak_mib","chat_min_dedicated_bytes","embed_min_dedicated_bytes")}}}
        report=p/"gpu-pilot-report.json";report.write_text(json.dumps(r))
        expected={**identity,"report_sha256":digest(regular(report))}
        need(verify(report,root,expected)["result"]=="pass","valid synthetic chain refused")
        def reject():
            try:verify(report,root,{**expected,"report_sha256":digest(regular(report))})
            except (ValueError,KeyError,TypeError):return
            raise AssertionError("invalid fixture passed")
        f=root/"checkpoint-0002.json";original=f.read_bytes()
        f.write_bytes(original+b" ");reject();f.write_bytes(original)
        f.unlink();reject();f.write_bytes(original)
        r["endurance"]["checkpoint_chain_sha256"]="f"*64;report.write_text(json.dumps(r));reject()
        r["endurance"]["checkpoint_chain_sha256"]=chain;r["product_answer"]["raw_json_correct"]=False;report.write_text(json.dumps(r));reject()
        r["product_answer"]["raw_json_correct"]=True;r["endurance"]["unload_proven"]=False;report.write_text(json.dumps(r));reject()
        r["endurance"]["unload_proven"]=True;r["endurance"]["thermal_limit_c"]=72;report.write_text(json.dumps(r));reject()
        r["endurance"]["thermal_limit_c"]=83;report.write_text(json.dumps(r))
        try:verify(report,root,{**expected,"report_sha256":digest(regular(report)),"source_sha":"d"*40})
        except ValueError:pass
        else:raise AssertionError("wrong external source pin accepted")
        try:verify(report,root,{**expected,"report_sha256":"e"*64})
        except ValueError:pass
        else:raise AssertionError("wrong external report pin accepted")
        print("9 synthetic offline durability audit controls passed; no GPU")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--report",type=P.Path)
    p.add_argument("--checkpoints",type=P.Path)
    p.add_argument("--source-sha")
    p.add_argument("--binary-sha256")
    p.add_argument("--engine-sha256")
    p.add_argument("--report-sha256")
    a=p.parse_args()
    if a.self_test:
        self_test()
    else:
        need(a.report and a.checkpoints,"report and checkpoints required")
        expected={k:getattr(a,k) for k in ("source_sha","binary_sha256","engine_sha256","report_sha256")}
        for k,v in expected.items():
            need(isinstance(v,str) and re.fullmatch("[0-9a-fA-F]{"+("40" if k=="source_sha" else "64")+"}",v),
                 "independent source/binary/engine/report pins required")
            expected[k]=v.lower()
        print(json.dumps(verify(a.report,a.checkpoints,expected),indent=2))
