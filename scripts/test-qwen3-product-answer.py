#!/usr/bin/env python3
"""Actual pinned Qwen3-4B product answer on the official CPU engine.

Independent isolated CPU semantic acceptance only. No GPU, WAN, performance,
durability, or release claim. Never log generated text or thinking content.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import time

MODEL_SHA = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
MODEL_BYTES = 2497280256
PROMPT = 'What is 7 times 8? Respond only with one JSON object having the numeric key "answer". No explanation.'
BASE = runpy.run_path(str(Path(__file__).with_name("test-runtime-resilience.py")))
require, Server = BASE["require"], BASE["Server"]


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    a = p.parse_args()
    binary = a.binary.resolve(strict=True)
    model = a.model.resolve(strict=True)
    manifest = json.loads(a.manifest.read_text())
    require(manifest["source_sha"] == a.source_sha and manifest["binary_sha256"] == sha(binary),
            "candidate source/binary pin mismatch")
    require(model.stat().st_size == MODEL_BYTES and sha(model) == MODEL_SHA,
            "unexpected pinned Qwen3-4B bytes")
    require(os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE") and not a.report.exists(),
            "official existing CPU bundle and fresh report required")
    with tempfile.TemporaryDirectory(prefix="qwen3-product-answer-", dir=os.environ.get("RUNNER_TEMP")) as td:
        server = Server(binary, Path(td), 1)
        try:
            server.start()
            require(server.external_engine is not None and server.external_engine["backend"] == "cpu",
                    "official CPU engine not verified")
            name = "qwen3-product:4b"
            server.install(name, model, MODEL_SHA)
            status, answer = server.request("/api/generate", {
                "model": name, "prompt": PROMPT, "think": False,
                "stream": False, "keep_alive": "2m",
                "options": {"num_gpu": 0, "num_predict": 128, "temperature": 0,
                            "seed": 0, "num_ctx": 1024, "num_thread": 4},
            }, timeout=180)
            require(status == 200 and isinstance(answer, dict) and answer.get("done") is True,
                    "product answer request incomplete")
            raw = answer.get("response")
            correct = isinstance(raw, str) and re.fullmatch(r'\{\s*"answer"\s*:\s*56\s*\}', raw.strip()) is not None
            marker = isinstance(raw, str) and re.search(r"</?think>", raw, re.I) is not None
            separate = bool(answer.get("thinking"))
            timings = all(type(answer.get(k)) is int and answer[k] > 0 for k in
                          ("eval_count", "eval_duration", "prompt_eval_count"))
            # Do not strip, repair or replace any generated content. The exact
            # original visible response must already satisfy the fixed answer.
            require(correct and not marker and not separate and timings,
                    "hard non-thinking product answer failed exact raw JSON or timing gate")
            resident = server.checked("/api/ps")["models"]
            require(len(resident) == 1 and resident[0]["digest"] == MODEL_SHA
                    and resident[0]["size_vram"] == 0 and len(server.engine_processes()) == 1,
                    "actual CPU model placement or process identity differs")
            server.checked("/api/generate", {"model":name, "keep_alive":0, "stream":False})
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if not server.checked("/api/ps")["models"] and not server.engine_processes():
                    break
                time.sleep(0.2)
            else:
                require(False, "owned CPU engine unload not demonstrated")
            proof = {"result":"pass", "scope":"actual pinned Qwen3-4B CPU product answer only; not GPU or WAN",
                     "source_sha":manifest["source_sha"], "binary_sha256":manifest["binary_sha256"],
                     "weight_sha256":MODEL_SHA,"weight_bytes":MODEL_BYTES,
                     "engine_tag":server.external_engine["tag"],"engine_backend":"cpu",
                     "engine_executable_sha256":server.external_engine["executable_sha256"],
                     "think_false_requested":True,"raw_json_correct":correct,
                     "thinking_marker_visible":marker,"separate_thinking_present":separate,
                     "output_tokens":answer["eval_count"],"actual_cpu_process_verified":True,
                     "unload_proven":True}
            with a.report.open("x") as f:
                json.dump(proof, f, sort_keys=True)
                f.write("\n")
            print("Actual Qwen3-4B hard non-thinking product answer PASS (CPU only)")
        finally:
            server.stop()


if __name__ == "__main__":
    main()
