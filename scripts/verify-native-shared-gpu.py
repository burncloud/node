#!/usr/bin/env python3
"""Independently check consistency of a frozen native shared GPU pilot report.

This is NOT physical attestation, a trusted Router probe UUID, WAN, payment,
stronger execution evidence than was observed, or approval to deploy. The
expected source, binary, report SHA and owner-selected thermal limit must
come from the separately approved run and independent artifact records.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import sys

CHAT = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
ENGINE = "3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6"
MEMBERS = {
    "ggml-cuda.dll": (218930688, "1be63182a925a81e41cd1d42a511ede77665905c23e105f5b99e86519f0be605"),
    "cudart64_13.dll": (551024, "16ab35d8150b6105b7e49da264d360db4ece090157ad48d226c1dc7254136008"),
}
SCOPE = "native Windows authenticated loopback shared chat on physical GPU; not actual Router, WAN, billing, or release"
SUBSCOPE = "same-host authenticated shared chat, no Router, WAN, payment or delivery attestation"
VERIFIER_SCOPE = "receipt consistency only; not independent physical GPU attestation, Router probe authorization, WAN, billing, or release"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def uint(v, low=0, high=2**64 - 1):
    return type(v) is int and low <= v <= high


def hex_value(v, length=64):
    return type(v) is str and re.fullmatch("[0-9a-f]{%d}" % length, v) is not None


def require_keys(v, keys, message):
    need(type(v) is dict and set(v) == set(keys), message)


def unique(pairs):
    out = dict(pairs)
    need(len(out) == len(pairs), "duplicate JSON member")
    return out


def nonfinite(_):
    raise ValueError("nonfinite JSON value")


def read_report(report, expected):
    need(not report.is_symlink(), "report must be a regular original file")
    info = report.stat()
    need(stat.S_ISREG(info.st_mode) and 1 <= info.st_size <= 1_048_576, "report size or file type invalid")
    raw = report.read_bytes()
    need(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected, "original report SHA mismatch")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)


def device(v, name, driver):
    require_keys(v, ("index", "name", "driver", "compute_capability", "total_mib", "used_mib"), "invalid physical device observation")
    need(type(v["index"]) is int and v["index"] == 0 and v["name"] == name and v["driver"] == driver,
         "physical device name, driver or index mismatch")
    need(type(v["compute_capability"]) is str and re.fullmatch(r"[0-9]+\.[0-9]+", v["compute_capability"])
         and uint(v["total_mib"], 1, 1_048_576) and uint(v["used_mib"], 0, v["total_mib"]), "invalid device memory/capability observation")
    return v


def gpu_memory(v, total):
    require_keys(v, ("source", "dedicated_bytes"), "invalid process GPU memory observation")
    need(v["source"] in ("nvidia-smi-process", "windows-wddm-process-dedicated")
         and uint(v["dedicated_bytes"], 1, total * 1048576), "positive dedicated GPU memory not proven")


def terminal(v, total):
    require_keys(v, ("usage", "wall_ms", "gpu_memory", "binding"), "invalid shared request receipt")
    u = v["usage"]
    require_keys(u, ("input", "output", "total", "sampled_output", "engine_stop_type", "fixed_answer"), "invalid terminal usage fields")
    need(uint(u["input"], 1, 1_000_000) and uint(u["output"], 1, 64) and uint(u["sampled_output"], 1, 64)
         and uint(u["total"], 1, 1_000_064) and u["total"] == u["input"] + u["output"] and u["engine_stop_type"] in ("eos", "word"),
         "terminal count or stopped-completion mismatch")
    raw = u["fixed_answer"]
    need(type(raw) is str and len(raw.encode("utf-8")) <= 256
         and re.fullmatch(r'[ \t\r\n]*\{[ \t\r\n]*"answer"[ \t\r\n]*:[ \t\r\n]*56[ \t\r\n]*\}[ \t\r\n]*', raw) is not None,
         "fixed raw JSON answer differs or contains extra text")
    parsed = json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)
    need(type(parsed) is dict and set(parsed) == {"answer"} and type(parsed["answer"]) is int and parsed["answer"] == 56,
         "fixed synthetic arithmetic assertion failed")
    need(type(v["wall_ms"]) in (int, float) and math.isfinite(v["wall_ms"]) and 0 < v["wall_ms"] <= 180_500,
         "invalid actual request wall time")
    gpu_memory(v["gpu_memory"], total)
    b = v["binding"]
    require_keys(b, ("readiness_sha256", "response_binding_sha256", "request_attempt_sha256", "response_attempt_sha256", "serving_profile_sha256"),
                 "invalid redacted attempt binding fields")
    need(all(hex_value(b[k]) for k in ("readiness_sha256", "response_binding_sha256", "request_attempt_sha256", "response_attempt_sha256"))
         and type(b["serving_profile_sha256"]) is str and b["serving_profile_sha256"].startswith("sha256:") and hex_value(b["serving_profile_sha256"][7:])
         and b["readiness_sha256"] == b["response_binding_sha256"] and b["request_attempt_sha256"] == b["response_attempt_sha256"],
         "redacted readiness or attempt head binding mismatch")
    return u, b


def verify(report, expected):
    need(hex_value(expected["source_sha"], 40) and hex_value(expected["binary_sha256"]) and hex_value(expected["report_sha256"])
         and uint(expected["thermal_limit_c"], 50, 80) and type(expected["gpu_name"]) is str and bool(expected["gpu_name"])
         and type(expected["driver"]) is str and bool(expected["driver"]), "invalid independent expectation")
    r = read_report(report, expected["report_sha256"])
    need(type(r) is dict and r["result"] == "pass" and r["scope"] == SCOPE and r["shared_worker_only"] is True
         and r["shared_worker_phase"] == "complete" and r["chat_profile"] == "qwen3-4b-q4km"
         and r["source_sha"] == expected["source_sha"] and r["binary_sha256"] == expected["binary_sha256"]
         and r["version"] == "0.3.2"
         and r["weights"] == {"chat": CHAT} and r["unload_proven"] is True and r["synthetic_fixture_removed"] is True
         and not any(k in r for k in ("failure_stage", "failure_type", "endurance", "product_answer_only")), "frozen identity/mode/cleanup mismatch")
    e = r["engine"]
    need(e["kind"] == "official-llama.cpp" and e["tag"] == "b13799" and e["backend"] == "cuda13"
         and e["executable_sha256"] == ENGINE and e["bundle_verified"] is True, "verified official CUDA engine identity mismatch")
    members = e["verified_cuda_members"]
    need(type(members) is list and len(members) == len(MEMBERS), "CUDA-specific members not independently measured")
    seen = set()
    for m in members:
        require_keys(m, ("name", "bytes", "sha256"), "unknown CUDA member receipt schema")
        need(type(m["name"]) is str and m["name"] in MEMBERS and m["name"] not in seen and uint(m["bytes"], 1)
             and (m["bytes"], m["sha256"]) == MEMBERS[m["name"]], "pinned CUDA-specific member mismatch")
        seen.add(m["name"])
    b = device(r["device_before"], expected["gpu_name"], expected["driver"])
    a = device(r["device_after"], expected["gpu_name"], expected["driver"])
    s = r["shared_worker"]
    need(s["result"] == "pass" and s["scope"] == SUBSCOPE
         and all(s[k] is True for k in ("closed_by_default", "unauthenticated_refused", "owner_api_isolated", "wrong_pin_refused",
             "owner_pause_refused", "warmup_and_refusals_excluded", "gpu_residency_proven", "fixed_answer_json_sse_pass",
             "strict_gpu_and_pin_required", "authenticated_readiness_heads_match", "closed_readiness_binding_absent",
             "unload_proven", "device_baseline_restored")) and type(s["wrong_pin_admission_delta"]) is int and s["wrong_pin_admission_delta"] == 0,
         "required refusal, strict admission or unload proof missing")
    p = s["placement"]
    need(p["model"] == "cuda-pilot-chat" and p["weight_sha256"] == CHAT and uint(p["gpu_layers"], 37, 37)
         and uint(p["total_layers"], 37, 37) and uint(p["process_id"], 1, 2**32-1), "exact fixed Qwen full GPU placement mismatch")
    measured = device(p["device"], expected["gpu_name"], expected["driver"])
    need(all(d["compute_capability"] == b["compute_capability"] and d["total_mib"] == b["total_mib"] for d in (a, measured))
         and a["used_mib"] <= b["used_mib"] + 128, "device memory identity or unload baseline mismatch")
    gpu_memory(p["gpu_memory"], b["total_mib"])
    limit = s["owner_guarded_thermal_limit_c"]
    temperatures = s["observed_temperatures_c"]
    need(uint(limit, 50, 80) and limit == expected["thermal_limit_c"] and type(temperatures) is list and len(temperatures) == 3
         and all(uint(t, 0, limit-1) for t in temperatures), "owner selection or independent thermal samples failed")
    ju,jb = terminal(s["json"], b["total_mib"])
    su,sb = terminal(s["sse"], b["total_mib"])
    need(jb["readiness_sha256"] == sb["readiness_sha256"] and jb["serving_profile_sha256"] == sb["serving_profile_sha256"]
         and jb["request_attempt_sha256"] != sb["request_attempt_sha256"], "two requests did not bind the same readiness with distinct attempts")
    c = s["owner_terminal_counters"]
    require_keys(c, ("jobs", "input", "output", "embedding_jobs", "embedding_input"), "invalid final owner counter fields")
    need(all(uint(x, 0, 2_000_000) for x in c.values()) and c == {"jobs": 2, "input": ju["input"] + su["input"],
         "output": ju["sampled_output"] + su["sampled_output"], "embedding_jobs": 0, "embedding_input": 0}, "owner sampled counters do not reconcile")
    start = dt.datetime.fromisoformat(r["start_utc"].replace("Z", "+00:00"))
    end = dt.datetime.fromisoformat(r["end_utc"].replace("Z", "+00:00"))
    need(start.tzinfo is not None and end.tzinfo is not None and end > start and
         (end-start).total_seconds()*1000 + 1 >= s["json"]["wall_ms"] + s["sse"]["wall_ms"], "report wall clock contradicts actual requests")
    return {"result": "receipt-consistent", "scope": VERIFIER_SCOPE, "report_sha256": expected["report_sha256"],
            "source_sha": expected["source_sha"], "binary_sha256": expected["binary_sha256"], "fixed_answer_both": True,
            "gpu_layers": 37, "thermal_limit_c": limit, "temperature_peak_c": max(temperatures),
            "visible_output_tokens": ju["output"] + su["output"], "sampled_output_tokens": c["output"],
            "input_tokens": c["input"], "same_redacted_binding": True, "distinct_attempts": True,
            "independent_physical_attestation": False, "router_probe_authorization": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--binary-sha256", required=True)
    p.add_argument("--report-sha256", required=True)
    p.add_argument("--gpu-name", required=True)
    p.add_argument("--driver", required=True)
    p.add_argument("--thermal-limit-c", type=int, required=True)
    a = p.parse_args()
    try:
        result = verify(a.report, vars(a))
    except (ValueError, TypeError, KeyError, OverflowError, OSError, AttributeError, UnicodeError, RecursionError):
        # Never echo an arbitrary malformed report value or local path.
        print("refused: shared GPU report failed independent consistency checks", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
