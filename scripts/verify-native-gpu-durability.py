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
DEFAULT_GPU_PROFILE = "rtx3060-12gb"
GPU_PROFILES = {
    DEFAULT_GPU_PROFILE: {"name": "NVIDIA GeForce RTX 3060", "compute_capability": "8.6", "total_mib": 12288, "driver": None, "thermal_limit_c": None},
    # Exact owner-selected configuration for this 3080 acceptance, not an assumption about all 3080s.
    "rtx3080-10gb-62147": {"name": "NVIDIA GeForce RTX 3080", "compute_capability": "8.6", "total_mib": 10240, "driver": "621.47", "thermal_limit_c": 75},
}
CUDA_MEMBERS = [{"name":"ggml-cuda.dll","bytes":218930688,"sha256":"1be63182a925a81e41cd1d42a511ede77665905c23e105f5b99e86519f0be605"},
                {"name":"cudart64_13.dll","bytes":551024,"sha256":"16ab35d8150b6105b7e49da264d360db4ece090157ad48d226c1dc7254136008"}]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def gpu_profile(expected):
    key = expected.get("gpu_profile", DEFAULT_GPU_PROFILE)
    need(isinstance(key, str) and key in GPU_PROFILES, "unknown independently selected GPU profile")
    return GPU_PROFILES[key]


def device_matches(d, profile):
    fields = {"index", "name", "driver", "compute_capability", "total_mib", "used_mib"}
    return (isinstance(d, dict) and set(d) == fields and type(d["index"]) is int and d["index"] == 0
            and d["name"] == profile["name"] and d["compute_capability"] == profile["compute_capability"]
            and type(d["total_mib"]) is int and d["total_mib"] == profile["total_mib"]
            and isinstance(d["driver"], str) and bool(d["driver"])
            and (profile["driver"] is None or d["driver"] == profile["driver"])
            and type(d["used_mib"]) is int and 0 <= d["used_mib"] <= profile["total_mib"])


def regular(path, limit=65536):
    need(path.is_file() and not path.is_symlink(), "expected regular receipt file")
    with path.open("rb") as f:
        raw=f.read(limit+1)
    need(len(raw) <= limit, "receipt exceeds bounded size")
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


CYCLE_FIELDS = {"cycle", "chat_end_ms", "chat_wall_ms", "chat_input_tokens",
                "chat_output_tokens", "chat_eval_ns", "embed_end_ms", "embed_wall_ms",
                "embed_input_tokens", "cycle_end_ms", "chat_gpu_layers", "embed_gpu_layers", "owned_engine_processes", "non_thinking_observed", "gpu"}
GPU_FIELDS = {"observed_ms", "temperature_c", "power_w", "chat_dedicated_bytes",
              "embed_dedicated_bytes", "device_used_mib"}


def approx(a, b, tolerance=0.002):
    return finite(a) and finite(b) and abs(a-b) <= tolerance


def measured_power(value):
    return value is None or (finite(value) and 0 <= value <= 1000)


class ObservationAudit:
    """Recompute the final and checkpoint totals from each completed request pair."""
    def __init__(self, initial, limit, total_mib=12288):
        need(isinstance(initial, dict) and set(initial) == {"observed_ms", "temperature_c", "power_w"},
             "initial thermal observation schema differs")
        need(finite(initial["observed_ms"]) and 0 <= initial["observed_ms"] <= 30000 and
             type(initial["temperature_c"]) is int and 0 <= initial["temperature_c"] < limit and
             measured_power(initial["power_w"]), "invalid initial thermal observation")
        self.limit = limit
        self.total_mib = total_mib
        self.thermal_ms = initial["observed_ms"]
        self.temperature = self.peak_temperature = initial["temperature_c"]
        self.power = self.peak_power = initial["power_w"]
        self.max_thermal_gap_ms = self.thermal_ms
        self.previous_ms = 0
        self.cycles = self.chat_input = self.output = self.embedding = self.samples = self.eval_ns = self.device_peak = 0
        self.chat_min = self.embed_min = None
        self.chat_wall = []
        self.embed_wall = []

    def add(self, row):
        need(isinstance(row, dict) and set(row) == CYCLE_FIELDS and
             type(row["cycle"]) is int and row["cycle"] == self.cycles+1,
             "missing, repeated or reordered request pair")
        for k in ("chat_end_ms","chat_wall_ms","embed_end_ms","embed_wall_ms","cycle_end_ms"):
            need(finite(row[k]) and row[k] > 0, "invalid request time")
        chat, embed, end = (row[k] for k in ("chat_end_ms","embed_end_ms","cycle_end_ms"))
        need(self.previous_ms < chat < embed <= end and
             chat-self.previous_ms <= 60000.002 and embed-chat <= 60000.002 and end-embed <= 60000.002 and
             row["chat_wall_ms"] <= chat-self.previous_ms+2 and row["embed_wall_ms"] <= embed-chat+2,
             "request timeline or duration differs")
        for k, maximum in (("chat_input_tokens",1024), ("chat_output_tokens",64),
                           ("embed_input_tokens",4096),("chat_eval_ns",60_000_000_000)):
            need(positive_int(row[k]) and row[k]<=maximum, "invalid per-request token counter")
        # The engine's decode time is contained in this same request's
        # independently measured HTTP wall time, not in another cycle.
        # Allow only the existing 2ms monotonic/rounding tolerance.
        need(row["chat_eval_ns"]/1_000_000 <= row["chat_wall_ms"]+2,
             "engine decode duration exceeds measured request wall time")
        need(row["chat_gpu_layers"] == 37 and row["embed_gpu_layers"] == 7 and row["owned_engine_processes"] == 2 and row["non_thinking_observed"] is True,
             "request pair GPU placement or owned process continuity differs")
        self.cycles += 1
        self.chat_input += row["chat_input_tokens"]
        self.output += row["chat_output_tokens"]
        self.embedding += row["embed_input_tokens"]
        self.eval_ns += row["chat_eval_ns"]
        self.chat_wall.append(row["chat_wall_ms"])
        self.embed_wall.append(row["embed_wall_ms"])
        self.previous_ms = end
        g = row["gpu"]
        if g is None:
            return
        need(isinstance(g, dict) and set(g) == GPU_FIELDS and finite(g["observed_ms"]) and
             embed <= g["observed_ms"] <= end and
             0 < g["observed_ms"]-self.thermal_ms <= 30000.002,
             "GPU observation cadence or request association differs")
        need(type(g["temperature_c"]) is int and 0 <= g["temperature_c"] < self.limit and
             measured_power(g["power_w"]) and all(positive_int(g[k]) for k in
             ("chat_dedicated_bytes","embed_dedicated_bytes","device_used_mib")) and
             g["device_used_mib"] <= self.total_mib and g["chat_dedicated_bytes"] <= self.total_mib*1024*1024 and
             g["embed_dedicated_bytes"] <= self.total_mib*1024*1024,
             "invalid per-sample GPU observation")
        self.samples += 1
        self.max_thermal_gap_ms = max(self.max_thermal_gap_ms,g["observed_ms"]-self.thermal_ms)
        self.thermal_ms = g["observed_ms"]
        self.temperature = g["temperature_c"]
        self.peak_temperature = max(self.peak_temperature,self.temperature)
        self.power = g["power_w"]
        if self.power is not None:
            self.peak_power = self.power if self.peak_power is None else max(self.peak_power,self.power)
        self.device_peak = max(self.device_peak,g["device_used_mib"])
        self.chat_min = g["chat_dedicated_bytes"] if self.chat_min is None else min(self.chat_min,g["chat_dedicated_bytes"])
        self.embed_min = g["embed_dedicated_bytes"] if self.embed_min is None else min(self.embed_min,g["embed_dedicated_bytes"])

    def checkpoint(self, q):
        rows = q["observations"]
        need(isinstance(rows,list) and 1 <= len(rows) <= 1000,"missing or oversized per-request observations")
        for row in rows:
            self.add(row)
        fields = {"cycles":self.cycles,"chat_input_tokens":self.chat_input,"output_tokens":self.output,"embedding_tokens":self.embedding,
                  "gpu_samples":self.samples,"temperature_c":self.temperature,"temperature_peak_c":self.peak_temperature,
                  "power_w":self.power,"power_peak_w":self.peak_power,"device_peak_mib":self.device_peak,
                  "chat_min_dedicated_bytes":self.chat_min,"embed_min_dedicated_bytes":self.embed_min}
        need(all(q[k] == value for k,value in fields.items()),"checkpoint totals differ from request/GPU observations")
        need(approx(q["elapsed_seconds"],self.previous_ms/1000) and
             approx(q["thermal_sample_elapsed_seconds"],self.thermal_ms/1000) and
             approx(q["maximum_thermal_gap_seconds"],self.max_thermal_gap_ms/1000),
             "checkpoint time differs from request/GPU observations")

    def final(self,e):
        def p95(values):
            return sorted(values)[math.ceil(0.95*len(values))-1]
        need(approx(e["chat_latency_p95_ms"],p95(self.chat_wall)) and
             approx(e["embedding_latency_p95_ms"],p95(self.embed_wall)) and
             approx(e["chat_decode_tokens_per_second"],self.output*1e9/self.eval_ns),
             "final latency or decode throughput differs from per-request observations")


def verify(report_path, root, expected):
    raw_report = regular(report_path)
    need(digest(raw_report) == expected["report_sha256"], "independent final report hash mismatch")
    r = obj(raw_report)
    profile = gpu_profile(expected)
    profile_key = expected.get("gpu_profile", DEFAULT_GPU_PROFILE)
    if profile_key != DEFAULT_GPU_PROFILE:
        need(r.get("d20_gpu_profile")==profile_key,"actual launcher did not record the explicitly selected D20 profile")
    e = r["endurance"]
    need(r["result"] == e["result"] == "pass" and e["durability_evidence_requested"] is True,
         "not a completed explicit durability run")
    need(r["scope"] == "native Windows isolated 24-hour physical GPU durability; no WAN, concurrent production SLA or release claim",
         "wrong final report scope")
    need(r["chat_profile"] == "qwen3-4b-q4km" and r["weights"] == {"chat": CHAT, "embed": EMBED},
         "wrong independently pinned weights")
    need(r["engine"]["kind"] == "official-llama.cpp" and r["engine"]["tag"] == "b13799" and r["engine"]["backend"] == "cuda13",
         "wrong external engine")
    need(r["engine"]["bundle_verified"] is True and r["engine"]["verified_cuda_members"] == CUDA_MEMBERS,
         "independent backend-specific CUDA member pins differ")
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
    need(r["unload_proven"] is True and e["unload_proven"] is True and e["unload_pending"] is False and
         e["device_baseline_restored"] is True, "owned unload not proven")
    before, after = r["device_before"], r["device_after"]
    device_fields = {"index","name","driver","compute_capability","total_mib","used_mib"}
    need(device_matches(before, profile) and device_matches(after, profile) and
         all(before[k] == after[k] for k in device_fields-{"used_mib"}) and
         after["used_mib"] <= before["used_mib"]+128,"independent device identity or unload baseline differs")
    if profile_key != DEFAULT_GPU_PROFILE:
        for placement in (r["chat"],r["embedding"]):
            d = placement["device"]
            need(device_matches(d,profile) and all(d[k] == before[k] for k in device_fields-{"used_mib"}),
                 "full-day model placement device differs")
    answer = r["product_answer"]
    need(answer["result"] == "pass" and all(answer[k] is True for k in (
        "raw_json_correct","final_answer_correct","non_thinking_observed","hard_thinking_control","gpu_residency_proven")) and
        answer["thinking_marker_visible"] is False and answer["separate_thinking_present"] is False,
        "correct non-thinking product answer not proven")
    need(e["requested_seconds"] == DAY and finite(e["elapsed_seconds"]) and e["elapsed_seconds"] >= DAY and
         finite(e["wall_seconds"]) and abs(e["wall_seconds"]-e["elapsed_seconds"]) <= 2.5,
         "24-hour uninterrupted timing not proven")
    count=e["checkpoints"];limit=e["thermal_limit_c"]
    need(type(count) is int and math.ceil(DAY/75)<=count<=2000 and type(limit) is int and 60<=limit<=80 and
         (profile["thermal_limit_c"] is None or limit == profile["thermal_limit_c"]),
         "invalid coverage or thermal guard")
    # Independent watchdog is additional to the request-loop GPU observations.
    # Require full-day coverage and proven cleanup of this anonymous owned job;
    # the final report's independently pinned SHA is not device attestation.
    need(r["durability_owned_job_started"] is True and r["durability_owned_job_empty"] is True,
         "owned Windows job containment or final cleanup unproven")
    watch=r["durability_independent_watchdog"]
    need(set(watch)=={"samples","elapsed_ms","max_gap_ms","last_sample_age_ms","peak_c","limit_c",
                      "ready","stopped","tripped","reason","termination_succeeded"} and
         watch["ready"] is True and watch["stopped"] is True and watch["tripped"] is False and
         watch["termination_succeeded"] is False and watch["reason"]=="none" and watch["limit_c"]==limit and
         all(type(watch[k]) is int for k in ("samples","elapsed_ms","max_gap_ms","last_sample_age_ms","peak_c","limit_c")) and
         watch["samples"]>=math.ceil(DAY/30) and watch["elapsed_ms"]>=e["elapsed_seconds"]*1000-2 and
         0<watch["max_gap_ms"]<=30000 and 0<=watch["last_sample_age_ms"]<=30000 and 0<=watch["peak_c"]<limit and
         watch["samples"]*watch["max_gap_ms"]+watch["last_sample_age_ms"]>=watch["elapsed_ms"],
         "independent watchdog coverage, trip state or owner threshold differs")
    preflight=r["durability_thermal_preflight"]
    need(type(preflight["temperature_c"]) is int and 0<=preflight["temperature_c"]<limit,
         "owner thermal preflight missing")
    need(root.is_dir() and not root.is_symlink(), "expected own checkpoint directory")
    expected=[root/f"checkpoint-{i:04d}.json" for i in range(1,count+1)]
    need(sorted(p.name for p in root.iterdir()) == sorted(p.name for p in expected), "missing or extra checkpoint")
    start=stamp(e["start_utc"]);prior=None;chain="0"*64;max_gap=0.0
    audit=ObservationAudit(e["initial_thermal"],limit,profile["total_mib"])
    for i,path in enumerate(expected,1):
        raw=regular(path, 524288);q=obj(raw)
        need(q["schema"]==2 and q["scope"]==SCOPE and q["requested_seconds"]==DAY and q["sequence"]==i and
             q["previous_sha256"]==chain and all(q[k]==v for k,v in binding.items()),
             "checkpoint identity or chain mismatch")
        elapsed=q["elapsed_seconds"]
        need(finite(elapsed) and elapsed>0 and abs((stamp(q["observed_utc"])-start).total_seconds()-elapsed)<=5,
             "checkpoint time differs from uninterrupted wall clock")
        gap=elapsed-(prior["elapsed_seconds"] if prior else 0)
        need(0<gap<=75, "checkpoint gap exceeds bound")
        max_gap=max(max_gap,gap)
        for k in ("cycles","chat_input_tokens","output_tokens","embedding_tokens","gpu_samples","device_peak_mib",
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
            for k in ("cycles","chat_input_tokens","output_tokens","embedding_tokens"):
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
        audit.checkpoint(q)
        chain=digest(raw);prior=q
    need(chain==e["checkpoint_chain_sha256"] and abs(prior["elapsed_seconds"]-e["elapsed_seconds"])<=0.0011,
         "final checkpoint binding or elapsed time differs")
    for k,out in (("cycles","completed_cycles"),("chat_input_tokens","chat_input_tokens"),("output_tokens","output_tokens"),("embedding_tokens","embedding_tokens"),
                  ("gpu_samples","gpu_samples"),("temperature_peak_c","temperature_peak_c"),("maximum_thermal_gap_seconds","maximum_thermal_gap_seconds"),("power_peak_w","power_peak_w"),
                  ("device_peak_mib","device_peak_mib"),("chat_min_dedicated_bytes","chat_min_dedicated_bytes"),
                  ("embed_min_dedicated_bytes","embed_min_dedicated_bytes")):
        need(prior[k]==e[out], "final checkpoint counters differ")
    need(e["chat_requests"]==e["embedding_requests"]==e["completed_cycles"] and
         e["embedding_vectors"]==2*e["completed_cycles"],"request accounting mismatch")
    audit.final(e)
    return {"result":"pass","scope":"one isolated physical GPU 24-hour receipt only; no concurrent production SLA or WAN",
            "source_sha":binding["source_sha"],"binary_sha256":binding["binary_sha256"],
            **({"gpu_profile":profile_key} if profile_key!=DEFAULT_GPU_PROFILE else {}),
            "seconds":e["elapsed_seconds"],"checkpoints":count,"maximum_checkpoint_gap_seconds":round(max_gap,3),
            "cycles":e["completed_cycles"],"independently_recomputed_request_pairs":audit.cycles,"independently_recomputed_gpu_samples":audit.samples,"watchdog_samples":watch["samples"],"watchdog_max_gap_ms":watch["max_gap_ms"],"owned_job_empty":True,"temperature_peak_c":e["temperature_peak_c"],"maximum_thermal_gap_seconds":e["maximum_thermal_gap_seconds"],
            "power_peak_w":e["power_peak_w"],"checkpoint_chain_sha256":chain,"final_report_sha256":digest(raw_report)}


def receipt_interval(report, requested):
    e=report["endurance"]
    start, work, end=(stamp(report["start_utc"]),stamp(e["start_utc"]),stamp(report["end_utc"]))
    need(all(t.utcoffset()==dt.timedelta(0) for t in (start,work,end)) and start<=work<end,
         "invalid UTC pilot or workload interval")
    elapsed=e["elapsed_seconds"];wall=e["wall_seconds"]
    need(type(e["requested_seconds"]) is int and e["requested_seconds"]==requested and
         finite(elapsed) and elapsed>=requested and finite(wall) and abs(wall-elapsed)<=2.5 and
         work+dt.timedelta(seconds=wall)<=end+dt.timedelta(seconds=2.5),
         "requested duration or recorded workload interval differs")
    return start,end


def verify_d20_baseline_thermal(e):
    thermal=e.get("d20_baseline_thermal")
    need(isinstance(thermal,dict) and set(thermal)=={"limit_c","independent_watchdog","observations","peak_c","maximum_gap_seconds"}
         and type(thermal["limit_c"]) is int and thermal["limit_c"]==75
         and thermal["independent_watchdog"] is False,
         "exact D20 75C baseline thermal evidence missing or falsely claims a watchdog")
    rows=thermal["observations"]
    need(isinstance(rows,list) and positive_int(e["gpu_samples"]) and len(rows)==e["gpu_samples"]+1,
         "baseline initial and periodic thermal samples do not match GPU sample count")
    previous=0;peak=0;gap=0
    for i,row in enumerate(rows):
        need(isinstance(row,dict) and set(row)=={"observed_seconds","temperature_c"},
             "invalid baseline thermal observation schema")
        at,temp=row["observed_seconds"],row["temperature_c"]
        need(finite(at) and previous<=at<=e["elapsed_seconds"] and (i==0 or at>previous)
             and type(temp) is int and 0<=temp<75, "invalid baseline thermal time or temperature")
        gap=max(gap,at-previous);peak=max(peak,temp);previous=at
    gap=max(gap,e["elapsed_seconds"]-previous)
    need(type(thermal["peak_c"]) is int and thermal["peak_c"]==peak
         and 0<gap<=30 and finite(thermal["maximum_gap_seconds"])
         and 0<thermal["maximum_gap_seconds"]<=30 and abs(thermal["maximum_gap_seconds"]-gap)<=0.001,
         "baseline measured thermal peak or sampling gap differs")


def paired_binding(baseline_path, report_path, expected, baseline_sha, baseline_approval, duration_approval):
    pins=(baseline_sha,expected["report_sha256"],baseline_approval,duration_approval)
    need(all(isinstance(p,str) and re.fullmatch("[0-9a-f]{64}",p) for p in pins) and len(set(pins))==4 and not set(pins).intersection({expected["binary_sha256"],expected["engine_sha256"]}),
         "two different original report hashes and two different independent owner approval record hashes required")
    baseline_raw=regular(baseline_path);duration_raw=regular(report_path)
    need(digest(baseline_raw)==baseline_sha and digest(duration_raw)==expected["report_sha256"],
         "independent original report hash mismatch")
    b=obj(baseline_raw);d=obj(duration_raw);e=b["endurance"]
    profile=gpu_profile(expected)
    total_mib=profile["total_mib"]
    need(device_matches(d["device_before"], profile), "full-day device differs from independently selected GPU")
    profile_key=expected.get("gpu_profile", DEFAULT_GPU_PROFILE)
    if profile_key != DEFAULT_GPU_PROFILE:
        need(all(receipt.get("d20_gpu_profile")==profile_key for receipt in (b,d)),
             "both actual launchers must record the independently selected D20 profile")
    need(b["result"]==e["result"]=="pass" and
         b["scope"]=="native Windows physical GPU pilot only, no WAN, production, durability or release claim" and
         e["scope"]=="continuous isolated physical GPU test; sequential text/embedding, not concurrent production SLA" and
         e.get("durability_evidence_requested",False) is False and b.get("product_answer_only",False) is False and b.get("shared_worker_only",False) is False,
         "expected a separate completed native 900-second pilot")
    for receipt in (b,d):
        need(receipt["source_sha"]==expected["source_sha"] and receipt["binary_sha256"]==expected["binary_sha256"] and
             receipt["weights"]=={"chat":CHAT,"embed":EMBED} and receipt["chat_profile"]=="qwen3-4b-q4km" and
             receipt["engine"]["kind"]=="official-llama.cpp" and receipt["engine"]["tag"]=="b13799" and
             receipt["engine"]["backend"]=="cuda13" and receipt["engine"]["executable_sha256"]==expected["engine_sha256"],
             "runs differ from independent frozen candidate, model or external engine pins")
    need(isinstance(b["version"],str) and re.fullmatch("[0-9]+\\.[0-9]+\\.[0-9]+",b["version"]) and b["version"]==d["version"],
         "candidate version differs")
    _,baseline_end=receipt_interval(b,900)
    duration_start,_=receipt_interval(d,DAY)
    need(e["elapsed_seconds"]<=1080 and baseline_end<=duration_start,
         "900-second and full-day runs are not independent ordered intervals")
    need(b["engine"].get("bundle_verified") is True and b["engine"].get("verified_cuda_members")==CUDA_MEMBERS,
         "baseline independent backend-specific CUDA member pins differ")
    fields={"index","name","driver","compute_capability","total_mib","used_mib"}
    device=b["device_before"];device_after=b["device_after"]
    for observation in (device,device_after,b["chat"]["device"],b["embedding"]["device"]):
        need(device_matches(observation, profile) and
             all(type(observation[k]) is type(d["device_before"][k]) and observation[k]==d["device_before"][k] for k in fields-{"used_mib"}),
             "baseline and full-day device observations differ")
    need(device_after["used_mib"]<=device["used_mib"]+128 and b["unload_proven"] is True and
         e["unload_proven"] is True and e["unload_pending"] is False,
         "baseline GPU unload or memory restoration unproven")
    for name,pin,layers in (("chat",CHAT,37),("embedding",EMBED,7)):
        placement=b[name]
        memory=placement["gpu_memory"]
        need(placement["weight_sha256"]==pin and type(placement["gpu_layers"]) is int and
             type(placement["total_layers"]) is int and placement["gpu_layers"]==placement["total_layers"]==layers and
             positive_int(placement["process_id"]) and set(memory)=={"source","dedicated_bytes"} and
             memory["source"] in ("nvidia-smi-process","windows-wddm-process-dedicated") and
             positive_int(memory["dedicated_bytes"]) and memory["dedicated_bytes"]<=total_mib*1024*1024,
             "baseline actual dedicated GPU placement differs")
    need(b["chat"]["process_id"]!=b["embedding"]["process_id"] and b["embedding"]["dimensions"]==384 and
         b["embedding"]["vectors"]==2 and positive_int(b["chat"]["output_tokens"]) and
         finite(b["chat"]["tokens_per_second"]) and b["chat"]["tokens_per_second"]>0,
         "baseline physical generation or embedding proof missing")
    cycles=e["completed_cycles"]
    need(positive_int(cycles) and e["chat_requests"]==e["embedding_requests"]==cycles and e["embedding_vectors"]==cycles*2 and
         positive_int(e["output_tokens"]) and e["output_tokens"]<=cycles*64 and positive_int(e["embedding_tokens"]) and
         positive_int(e["gpu_samples"]) and e["gpu_samples"]<=cycles and
         all(finite(e[k]) and e[k]>0 for k in ("chat_latency_p95_ms","embedding_latency_p95_ms","chat_decode_tokens_per_second")) and
         positive_int(e["device_peak_mib"]) and e["device_peak_mib"]<=total_mib and
         all(positive_int(e[k]) and e[k]<=total_mib*1024*1024 for k in ("chat_min_dedicated_bytes","embed_min_dedicated_bytes")),
         "baseline completed request or GPU evidence differs")
    if profile_key != DEFAULT_GPU_PROFILE:
        verify_d20_baseline_thermal(e)
    return {"baseline_report_sha256":baseline_sha,"baseline_approval_record_sha256":baseline_approval,
            "full_day_approval_record_sha256":duration_approval,"baseline_seconds":e["elapsed_seconds"],
            "baseline_completed_request_pairs":cycles,"baseline_reported_gpu_samples":e["gpu_samples"],
            "candidate_version":b["version"]}


def verify_pair(baseline_path, report_path, root, expected, baseline_sha, baseline_approval, duration_approval):
    binding=paired_binding(baseline_path,report_path,expected,baseline_sha,baseline_approval,duration_approval)
    full=verify(report_path,root,expected)
    return {"result":"pass",
            "scope":"same-candidate receipt consistency only; approval record digests are supplied references, not authentication; no physical attestation, signed installation, WAN or release approval",
            **binding,"baseline_scope":"reported native 900-second results; aggregate evidence, not independent per-request audit",
            "duration_evidence":full}


def self_test():
    with tempfile.TemporaryDirectory(prefix="synthetic-durability-verifier-") as tmp:
        p=P.Path(tmp);root=p/"durability-checkpoints";root.mkdir()
        start=dt.datetime(2026,1,1,tzinfo=dt.timezone.utc);chain="0"*64
        identity={"source_sha":"a"*40,"binary_sha256":"b"*64,"chat_sha256":CHAT,"embedding_sha256":EMBED,"engine_sha256":"c"*64}
        for i in range(1,1441):
            observations=[]
            for j in range(1,11):
                end=((i-1)*60+j*6)*1000
                gpu=None
                if j in (2,5,7,10):
                    gpu={"observed_ms":end-1000,"temperature_c":72 if j==2 else 70,
                         "power_w":110.5 if j==2 else 100.5,"chat_dedicated_bytes":3000000000,
                         "embed_dedicated_bytes":200000000,"device_used_mib":4000}
                observations.append({"cycle":(i-1)*10+j,"chat_end_ms":end-2000,"chat_wall_ms":1000,
                    "chat_input_tokens":25,"chat_output_tokens":64,"chat_eval_ns":640000000,
                    "embed_end_ms":end-1000,"embed_wall_ms":12,"embed_input_tokens":6 if j==10 else 3,
                    "cycle_end_ms":end,"chat_gpu_layers":37,"embed_gpu_layers":7,"owned_engine_processes":2,"non_thinking_observed":True,"gpu":gpu})
            row={"schema":2,"scope":SCOPE,"sequence":i,"previous_sha256":chain,**identity,
                 "requested_seconds":DAY,"observed_utc":(start+dt.timedelta(seconds=60*i)).isoformat(),
                 "elapsed_seconds":60*i,"cycles":i*10,"chat_input_tokens":i*250,"output_tokens":i*640,"embedding_tokens":i*33,
                 "gpu_samples":i*4,"temperature_c":70,"temperature_peak_c":72,"thermal_sample_elapsed_seconds":60*i-1,"maximum_thermal_gap_seconds":18,"power_w":100.5,"power_peak_w":110.5,
                 "device_peak_mib":4000,"chat_min_dedicated_bytes":3000000000,"embed_min_dedicated_bytes":200000000,
                 "observations":observations}
            raw=json.dumps(row).encode();(root/f"checkpoint-{i:04d}.json").write_bytes(raw);chain=digest(raw)
        r={"result":"pass","scope":"native Windows isolated 24-hour physical GPU durability; no WAN, concurrent production SLA or release claim",
           "source_sha":identity["source_sha"],"binary_sha256":identity["binary_sha256"],"weights":{"chat":CHAT,"embed":EMBED},
           "chat_profile":"qwen3-4b-q4km","engine":{"kind":"official-llama.cpp","tag":"b13799","backend":"cuda13","executable_sha256":identity["engine_sha256"],"bundle_verified":True,"verified_cuda_members":CUDA_MEMBERS},
           "chat":{"gpu_layers":37,"total_layers":37},"embedding":{"gpu_layers":7,"total_layers":7,"dimensions":384},
           "unload_proven":True,"durability_owned_job_started":True,"durability_owned_job_empty":True,
           "durability_independent_watchdog":{"samples":8642,"elapsed_ms":86420000,"max_gap_ms":10000,
               "last_sample_age_ms":0,"peak_c":72,"limit_c":80,"ready":True,"stopped":True,"tripped":False,"reason":"none","termination_succeeded":False},
           "device_before":{"index":0,"name":"NVIDIA GeForce RTX 3060","driver":"621.24","compute_capability":"8.6","total_mib":12288,"used_mib":978},"device_after":{"index":0,"name":"NVIDIA GeForce RTX 3060","driver":"621.24","compute_capability":"8.6","total_mib":12288,"used_mib":980},"durability_thermal_preflight":{"temperature_c":60,"power_w":10.0},"product_answer":{"result":"pass","raw_json_correct":True,"final_answer_correct":True,
            "non_thinking_observed":True,"hard_thinking_control":True,"gpu_residency_proven":True,
            "thinking_marker_visible":False,"separate_thinking_present":False},
           "endurance":{"result":"pass","durability_evidence_requested":True,"requested_seconds":DAY,"elapsed_seconds":DAY,"wall_seconds":DAY,
            "unload_proven":True,"unload_pending":False,"device_baseline_restored":True,"checkpoints":1440,"thermal_limit_c":80,"start_utc":start.isoformat(),
            "checkpoint_chain_sha256":chain,"initial_thermal":{"observed_ms":0,"temperature_c":60,"power_w":10.0},"chat_latency_p95_ms":1000,"embedding_latency_p95_ms":12,"chat_decode_tokens_per_second":100,"completed_cycles":row["cycles"],"chat_requests":row["cycles"],"embedding_requests":row["cycles"],
            "embedding_vectors":2*row["cycles"],**{k:row[k] for k in ("chat_input_tokens","output_tokens","embedding_tokens","gpu_samples","temperature_peak_c","maximum_thermal_gap_seconds","power_peak_w","device_peak_mib","chat_min_dedicated_bytes","embed_min_dedicated_bytes")}}}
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
        r["endurance"]["thermal_limit_c"]=80;report.write_text(json.dumps(r))
        try:verify(report,root,{**expected,"report_sha256":digest(regular(report)),"source_sha":"d"*40})
        except ValueError:pass
        else:raise AssertionError("wrong external source pin accepted")
        try:verify(report,root,{**expected,"report_sha256":"e"*64})
        except ValueError:pass
        else:raise AssertionError("wrong external report pin accepted")
        # Recompute a correct final file hash and chain tip after controlled
        # semantic tampering: a valid digest alone cannot prove request data.
        f=root/"checkpoint-1440.json"; original=f.read_bytes()
        def invalid_last(edit):
            bad=obj(original);edit(bad)
            changed=json.dumps(bad).encode();f.write_bytes(changed)
            r["endurance"]["checkpoint_chain_sha256"]=digest(changed)
            report.write_text(json.dumps(r));reject()
            f.write_bytes(original);r["endurance"]["checkpoint_chain_sha256"]=chain
        invalid_last(lambda q:q["observations"].pop(0))
        invalid_last(lambda q:q["observations"][1].update(cycle=q["observations"][0]["cycle"]))
        invalid_last(lambda q:q["observations"][-1].update(chat_output_tokens=63))
        # Rehash a semantically impossible final row AND reconcile the
        # self-declared throughput: a recomputed chain must still fail
        # because the decode timing cannot fit in its own request.
        old_rate=r["endurance"]["chat_decode_tokens_per_second"]
        r["endurance"]["chat_decode_tokens_per_second"]=(r["endurance"]["output_tokens"]*1e9/
            (14400*640000000-640000000+1003000000))
        invalid_last(lambda q:q["observations"][-1].update(chat_eval_ns=1003000000))
        r["endurance"]["chat_decode_tokens_per_second"]=old_rate
        # Also test the explicitly bounded clock tolerance directly.
        row=obj(original)["observations"][-1]
        def audit_walls(ns):
            test=ObservationAudit({"observed_ms":0,"temperature_c":60,"power_w":None},80)
            example={**row,"cycle":1,"chat_end_ms":2000,"embed_end_ms":3000,
                     "cycle_end_ms":4000,"chat_eval_ns":ns,"gpu":None}
            test.add(example)
        audit_walls(1002000000)
        try:audit_walls(1002000001)
        except ValueError:pass
        else:raise AssertionError("impossible per-request decode timing accepted")
        invalid_last(lambda q:q["observations"][-1].update(chat_gpu_layers=36))
        invalid_last(lambda q:q["observations"][-1].update(non_thinking_observed=False))
        invalid_last(lambda q:q["observations"][-1]["gpu"].update(temperature_c=83))
        invalid_last(lambda q:q["observations"][-1].update(gpu=None))
        invalid_last(lambda q:q.update(schema=1))
        invalid_last(lambda q:q["observations"][0].update(content="synthetic private text"))
        r["endurance"]["chat_latency_p95_ms"]=999;report.write_text(json.dumps(r));reject()
        r["endurance"]["chat_latency_p95_ms"]=1000;r["endurance"]["chat_decode_tokens_per_second"]=99
        report.write_text(json.dumps(r));reject()
        r["endurance"]["chat_decode_tokens_per_second"]=100;r["device_after"]["used_mib"]=1200
        report.write_text(json.dumps(r));reject()
        r["device_after"]["used_mib"]=980;r["engine"]["verified_cuda_members"]=CUDA_MEMBERS[:1]
        report.write_text(json.dumps(r));reject()
        r["engine"]["verified_cuda_members"]=CUDA_MEMBERS
        r["durability_owned_job_empty"]=False;report.write_text(json.dumps(r));reject()
        r["durability_owned_job_empty"]=True
        watch=r["durability_independent_watchdog"]
        watch["tripped"]=True;report.write_text(json.dumps(r));reject()
        watch["tripped"]=False;watch["samples"]=1;report.write_text(json.dumps(r));reject()
        watch["samples"]=8642;watch["max_gap_ms"]=30001;report.write_text(json.dumps(r));reject()
        watch["max_gap_ms"]=10000;watch["last_sample_age_ms"]=30001;report.write_text(json.dumps(r));reject()
        watch["last_sample_age_ms"]=0;watch["limit_c"]=79;report.write_text(json.dumps(r));reject()
        watch["limit_c"]=80;watch["reason"]="sensor-unavailable";report.write_text(json.dumps(r));reject()
        print("32 synthetic offline durability audit controls passed; no GPU")
        watch["reason"]="none"
        r.update(version="0.3.2", start_utc=(start-dt.timedelta(seconds=10)).isoformat(),
                 end_utc=(start+dt.timedelta(seconds=DAY+30)).isoformat())
        report.write_text(json.dumps(r))
        paired_expected={**expected,"report_sha256":digest(regular(report))}
        bstart=start-dt.timedelta(hours=1)
        b={k:r[k] for k in ("source_sha","binary_sha256","weights","chat_profile","version","device_before","device_after")}
        b.update(result="pass",scope="native Windows physical GPU pilot only, no WAN, production, durability or release claim",
                 start_utc=bstart.isoformat(),end_utc=(bstart+dt.timedelta(seconds=930)).isoformat(),unload_proven=True,
                 engine={k:r["engine"][k] for k in ("kind","tag","backend","executable_sha256","bundle_verified","verified_cuda_members")},
                 chat={"weight_sha256":CHAT,"gpu_layers":37,"total_layers":37,"process_id":1,"output_tokens":16,
                       "tokens_per_second":100,"gpu_memory":{"source":"nvidia-smi-process","dedicated_bytes":3000000000},
                       "device":r["device_before"]},
                 embedding={"weight_sha256":EMBED,"gpu_layers":7,"total_layers":7,"process_id":2,"dimensions":384,"vectors":2,
                            "gpu_memory":{"source":"windows-wddm-process-dedicated","dedicated_bytes":200000000},
                            "device":r["device_before"]},
                 endurance={"result":"pass","scope":"continuous isolated physical GPU test; sequential text/embedding, not concurrent production SLA",
                            "requested_seconds":900,"elapsed_seconds":901,"wall_seconds":901,
                            "start_utc":(bstart+dt.timedelta(seconds=10)).isoformat(),"completed_cycles":894,
                            "chat_requests":894,"embedding_requests":894,"embedding_vectors":1788,"output_tokens":57216,
                            "embedding_tokens":2682,"chat_latency_p95_ms":708,"embedding_latency_p95_ms":12.6,
                            "chat_decode_tokens_per_second":97.54,"gpu_samples":60,"device_peak_mib":4000,
                            "chat_min_dedicated_bytes":3000000000,"embed_min_dedicated_bytes":200000000,
                            "unload_proven":True,"unload_pending":False})
        baseline=p/"baseline.json";original_baseline=json.dumps(b).encode();baseline.write_bytes(original_baseline)
        baseline_sha=digest(original_baseline)
        approval_one,approval_two="d"*64,"e"*64
        need(verify_pair(baseline,report,root,paired_expected,baseline_sha,approval_one,approval_two)["result"]=="pass",
             "valid independent-duration fixture refused")
        def reject_pair(path=baseline,sha=baseline_sha,one=approval_one,two=approval_two):
            try:paired_binding(path,report,paired_expected,sha,one,two)
            except (ValueError,KeyError,TypeError):return
            raise AssertionError("invalid paired receipt binding passed")
        reject_pair(sha="f"*64)
        reject_pair(path=report,sha=paired_expected["report_sha256"])
        reject_pair(two=approval_one)
        reject_pair(one=baseline_sha)
        def invalid_baseline(edit):
            wrong=obj(original_baseline);edit(wrong);raw=json.dumps(wrong).encode();baseline.write_bytes(raw)
            reject_pair(sha=digest(raw));baseline.write_bytes(original_baseline)
        invalid_baseline(lambda q:q.update(binary_sha256="f"*64))
        invalid_baseline(lambda q:q.update(source_sha="f"*40))
        invalid_baseline(lambda q:q.update(version="0.3.1"))
        invalid_baseline(lambda q:q["engine"].update(executable_sha256="f"*64))
        invalid_baseline(lambda q:q["engine"].pop("verified_cuda_members"))
        invalid_baseline(lambda q:q["weights"].update(chat="f"*64))
        invalid_baseline(lambda q:q["endurance"].update(requested_seconds=DAY))
        invalid_baseline(lambda q:q["endurance"].update(elapsed_seconds=899,wall_seconds=899))
        invalid_baseline(lambda q:q["endurance"].update(completed_cycles=895))
        invalid_baseline(lambda q:q["chat"].update(gpu_layers=36))
        invalid_baseline(lambda q:q["embedding"].update(process_id=1))
        invalid_baseline(lambda q:q["device_before"].update(driver="other"))
        invalid_baseline(lambda q:q["device_after"].update(used_mib=4000))
        invalid_baseline(lambda q:q["endurance"].update(unload_proven=False))
        invalid_baseline(lambda q:q.update(end_utc=(start+dt.timedelta(seconds=1)).isoformat()))
        print("20 synthetic paired receipt controls passed (including existing full-day audit); no GPU or owner approval")
        # Explicit 3080 is a distinct synthetic profile. Never rewrite or
        # relabel original physical receipts; these are generated fixtures only.
        import copy
        r3080=copy.deepcopy(r); b3080=copy.deepcopy(b)
        r3080["d20_gpu_profile"]=b3080["d20_gpu_profile"]="rtx3080-10gb-62147"
        baseline_e=b3080["endurance"]
        thermal_rows=[{"observed_seconds":i*15,"temperature_c":60+i%3} for i in range(61)]
        baseline_e["d20_baseline_thermal"]={"limit_c":75,"independent_watchdog":False,"observations":thermal_rows,
            "peak_c":62,"maximum_gap_seconds":15}
        # Real native reports record the device for each model placement.
        for role in ("chat","embedding"):
            r3080[role]["device"]=copy.deepcopy(r3080["device_before"])
        for d in (r3080["device_before"],r3080["device_after"],b3080["device_before"],
                  b3080["device_after"],b3080["chat"]["device"],b3080["embedding"]["device"],
                  r3080["chat"]["device"],r3080["embedding"]["device"]):
            d.update(name="NVIDIA GeForce RTX 3080",driver="621.47",total_mib=10240)
        r3080["endurance"]["thermal_limit_c"]=75
        r3080["durability_independent_watchdog"]["limit_c"]=75
        full3080=p/"synthetic-full-3080.json";base3080=p/"synthetic-baseline-3080.json"
        full3080.write_text(json.dumps(r3080));base3080.write_text(json.dumps(b3080))
        pins3080={**paired_expected,"report_sha256":digest(regular(full3080)),"gpu_profile":"rtx3080-10gb-62147"}
        bs3080=digest(regular(base3080))
        need(verify_pair(base3080,full3080,root,pins3080,bs3080,approval_one,approval_two)["result"]=="pass",
             "valid independently selected 3080 rejected")
        def rejects(fn):
            try:fn()
            except (ValueError,KeyError,TypeError):return
            raise AssertionError("invalid 3080 profile accepted")
        rejects(lambda:verify(full3080,root,{k:v for k,v in pins3080.items() if k!="gpu_profile"}))
        rejects(lambda:verify_pair(baseline,full3080,root,pins3080,baseline_sha,approval_one,approval_two))
        rejects(lambda:verify(report,root,{**paired_expected,"gpu_profile":"rtx3080-10gb-62147"}))
        rejects(lambda:verify(full3080,root,{**pins3080,"gpu_profile":"unapproved"}))
        def wrong3080(edit):
            bad=copy.deepcopy(r3080);edit(bad);full3080.write_text(json.dumps(bad))
            rejects(lambda:verify(full3080,root,{**pins3080,"report_sha256":digest(regular(full3080))}))
            full3080.write_text(json.dumps(r3080))
        wrong3080(lambda q:q["device_before"].update(name="NVIDIA GeForce RTX 3080 Ti"))
        wrong3080(lambda q:q["device_before"].update(total_mib=12288))
        wrong3080(lambda q:q["device_before"].update(driver="621.24"))
        wrong3080(lambda q:q["device_before"].update(compute_capability="8.9"))
        wrong3080(lambda q:q["device_after"].update(used_mib=1200))
        wrong3080(lambda q:(q["endurance"].update(thermal_limit_c=80),q["durability_independent_watchdog"].update(limit_c=80)))
        wrong3080(lambda q:q["durability_independent_watchdog"].update(peak_c=75))
        wrong3080(lambda q:q["embedding"]["device"].update(driver="621.24"))
        wrong3080(lambda q:q.pop("d20_gpu_profile"))
        def wrong_base3080(edit):
            bad=copy.deepcopy(b3080);edit(bad);base3080.write_text(json.dumps(bad))
            rejects(lambda:paired_binding(base3080,full3080,pins3080,digest(regular(base3080)),approval_one,approval_two))
            base3080.write_text(json.dumps(b3080))
        wrong_base3080(lambda q:q["endurance"].update(device_peak_mib=10241))
        wrong_base3080(lambda q:q["chat"]["gpu_memory"].update(dedicated_bytes=10240*1024*1024+1))
        wrong_base3080(lambda q:q["embedding"]["device"].update(driver="621.24"))
        wrong_base3080(lambda q:q["endurance"].update(chat_min_dedicated_bytes=10240*1024*1024+1))
        wrong_base3080(lambda q:q.pop("d20_gpu_profile"))
        wrong_base3080(lambda q:q["endurance"].pop("d20_baseline_thermal"))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"].update(limit_c=80))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"].update(independent_watchdog=True))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"][1].update(temperature_c=75))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"][1].update(temperature_c="N/A"))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"][1].update(temperature_c=True))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"].pop(1))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"][1].update(observed_seconds=0))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"]["observations"][30].update(observed_seconds=800))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"].update(peak_c=61))
        wrong_base3080(lambda q:q["endurance"]["d20_baseline_thermal"].update(maximum_gap_seconds=31))
        # Keep ordered sample count and exact stated peak/gap; the >30s actual
        # gap still refuses even when the report's summary is recomputed.
        def wide_thermal_gap(q):
            t=q["endurance"]["d20_baseline_thermal"]
            for i,row in enumerate(t["observations"][:4]): row["observed_seconds"]=[0,31,32,45][i]
            t["maximum_gap_seconds"]=31
        wrong_base3080(wide_thermal_gap)
        def concealed_thermal_gap(q):
            wide_thermal_gap(q)
            q["endurance"]["d20_baseline_thermal"]["maximum_gap_seconds"]=30
        wrong_base3080(concealed_thermal_gap)
        sample=copy.deepcopy(obj(regular(root/"checkpoint-0001.json",524288))["observations"][1])
        sample.update(cycle=1)
        for field,invalid in (("device_used_mib",10241),("chat_dedicated_bytes",10240*1024*1024+1),
                              ("embed_dedicated_bytes",10240*1024*1024+1),("temperature_c",75)):
            bad=copy.deepcopy(sample);bad["gpu"][field]=invalid
            rejects(lambda:ObservationAudit({"observed_ms":0,"temperature_c":60,"power_w":None},75,10240).add(bad))
        print("36 synthetic 3080 profile controls passed; no GPU or owner approval")




if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--gpu-profile", choices=tuple(GPU_PROFILES), default=DEFAULT_GPU_PROFILE,
                   help="Independently authorized exact device profile, never selected by receipt")
    p.add_argument("--report",type=P.Path)
    p.add_argument("--checkpoints",type=P.Path)
    p.add_argument("--source-sha")
    p.add_argument("--binary-sha256")
    p.add_argument("--engine-sha256")
    p.add_argument("--report-sha256")
    p.add_argument("--baseline-report",type=P.Path)
    p.add_argument("--baseline-report-sha256")
    p.add_argument("--baseline-approval-sha256")
    p.add_argument("--durability-approval-sha256")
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
        expected["gpu_profile"]=a.gpu_profile
        pair=(a.baseline_report,a.baseline_report_sha256,a.baseline_approval_sha256,a.durability_approval_sha256)
        need(all(v is None for v in pair) or all(v is not None for v in pair),
             "paired mode requires baseline report, independent original SHA and both separate approval record SHA values")
        if a.baseline_report is None:
            result=verify(a.report,a.checkpoints,expected)
        else:
            result=verify_pair(a.baseline_report,a.report,a.checkpoints,expected,*(v.lower() for v in pair[1:]))
        print(json.dumps(result,indent=2))
