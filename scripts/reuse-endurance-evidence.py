#!/usr/bin/env python3
"""Reuse only a recent trusted actual CPU soak for identical runtime bytes.

A reuse receipt is NOT a fresh soak or release approval. On missing evidence,
changed runtime/test contract, API errors, or malformed receipts, run the soak.
"""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timezone, timedelta
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import tarfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/main-candidate-endurance.yml"
HARNESS = "scripts/test-runtime-resilience.py"
NAME = "main-candidate-endurance-evidence"
SHA40 = re.compile("[0-9a-f]{40}")
SHA64 = re.compile("[0-9a-f]{64}")
CHAT = "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57"
EMBED = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"
FILES = {"endurance-readback.json", "endurance-report.json"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def integer(n, low=0):
    return type(n) is int and n >= low


def candidate(readback):
    c = readback["candidate"]
    require(readback["original_three_files_byte_identical"] is True
            and re.fullmatch("[1-9][0-9]*", readback["artifact_id"])
            and SHA64.fullmatch(readback["artifact_sha256"])
            and c["packaging_tree"] == "clean" and c["result"] == "bytes-verified"
            and SHA40.fullmatch(c["source_sha"]) and SHA64.fullmatch(c["binary_sha256"])
            and SHA64.fullmatch(c["archive_sha256"])
            and re.fullmatch("[1-9][0-9]*", c["ci_run_id"])
            and re.fullmatch("[0-9]+\\.[0-9]+\\.[0-9]+", c["version"]),
            "not an exact candidate readback")
    return c


def validate_actual(prior_readback, prior_report, current_readback):
    old = candidate(prior_readback)
    current = candidate(current_readback)
    require(prior_report["result"] == "pass" and prior_report["candidate"] == old
            and old["binary_sha256"] == current["binary_sha256"]
            and old["version"] == current["version"]
            and prior_report["fixtures"] == {"chat_sha256": CHAT, "embed_sha256": EMBED},
            "runtime bytes, fixtures or actual report differ")
    host = prior_report["host"]
    require(host["system"] == "Linux" and host["machine"] == "x86_64"
            and integer(host["logical_cpus"], 1), "wrong prior CPU platform")
    soak = prior_report["soak"]
    require(type(soak["duration_s"]) in (int, float) and math.isfinite(soak["duration_s"])
            and 2700 <= soak["duration_s"] <= 3600 and soak["requested_seconds"] == 2700
            and type(soak["requested_seconds"]) is int and soak["concurrency"] == 4
            and type(soak["concurrency"]) is int and type(soak["errors"]) is int and soak["errors"] == 0
            and soak["post_soak_weight_verification"] is True
            and soak["post_restart_real_inference"] is True, "not a complete successful 45-minute soak")
    for kind in ("text", "embedding"):
        r = soak["requests"][kind]
        require(integer(r["success"], 1) and type(r["p95_ms"]) in (int, float)
                and math.isfinite(r["p95_ms"]) and r["p95_ms"] > 0, "missing actual inference")
    overload = prior_report["overload"]
    require(overload["runtime_version"] == old["version"]
            and all(overload[key] is True for key in ("metadata_responsive", "recovery_real_inference",
                    "explicit_gpu_request_rejected", "explicit_cpu_vram_zero")),
            "missing overload/recovery evidence")
    for api in ("native", "openai", "anthropic"):
        require(integer(overload[api]["success"], 1) and integer(overload[api]["expected_503"], 1)
                and overload[api]["success"] + overload[api]["expected_503"] == 16,
                "incomplete overload API proof")
    return old, current


def read_zip(path, size, digest):
    require(path.stat().st_size == size and sha(path.read_bytes()) == digest, "prior artifact digest differs")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == 2 and set(names) == FILES
                and all(0 < i.file_size <= 65536 and not i.is_dir() for i in z.infolist())
                and z.testzip() is None, "wrong prior artifact layout")
        return tuple(json.loads(z.read(name)) for name in ("endurance-readback.json", "endurance-report.json"))


def contract(raw):
    # Compare only the actual execution step, not the new reuse/receipt logic.
    text = raw.decode("utf-8")
    require("runs-on: ubuntu-24.04" in text, "changed CPU runner platform")
    start = "      - name: Actual uninterrupted 45-minute inference and recovery\n"
    tail = "      - uses: actions/upload-artifact@v4\n"
    require(text.count(start) == 1, "ambiguous actual test step")
    block = text.split(start, 1)[1].split(tail, 1)[0]
    block = block.replace("        if: steps.reuse.outputs.enabled != 'true'\n", "")
    require("--seconds 2700 --concurrency 4" in block, "changed test duration/concurrency")
    return block


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=20, stderr=subprocess.DEVNULL)


def same_contract(old_sha, new_sha):
    require(SHA40.fullmatch(old_sha) and SHA40.fullmatch(new_sha)
            and git("rev-parse", "HEAD").decode().strip() == new_sha, "wrong source")
    require(subprocess.run(["git", "merge-base", "--is-ancestor", old_sha, new_sha], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode == 0,
            "unrelated previous source")
    old_harness = git("show", old_sha + ":" + HARNESS)
    require(old_harness == (ROOT / HARNESS).read_bytes()
            and contract(git("show", old_sha + ":" + WORKFLOW)) == contract((ROOT / WORKFLOW).read_bytes()),
            "test harness or actual workflow contract changed")
    for path in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
                 ".github/workflows/check.yml", "scripts/run-portable-build.sh", "scripts/package-linux.sh"):
        # Check the tracked path object, including the absent case, rather than
        # trusting a file left over in the runner workspace.
        require(git("ls-tree", old_sha, "--", path) == git("ls-tree", new_sha, "--", path),
                "runtime build/dependency/environment inputs changed")
    return sha(old_harness)


def api(repo, suffix, token, helper):
    endpoint = f"https://api.github.com/repos/{repo}/{suffix}"
    opener = urllib.request.build_opener(helper["NoRedirect"]())
    with helper["open_response"](opener, urllib.request.Request(endpoint, headers=helper["api_headers"](token))) as response:
        return json.loads(helper["read_bounded"](response, 2 * 1024 * 1024))


def verify_packaged_harness(dist, current):
    archive_name = f"burncloud-node-{current['version']}-linux-x86_64.tar.gz"
    archive = dist / archive_name
    require(archive.is_file() and not archive.is_symlink(), "missing verified original package")
    with archive.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == current["archive_sha256"],
                "current original package changed")
    member = archive_name.removesuffix(".tar.gz") + "/" + HARNESS
    with tarfile.open(archive, "r:gz") as tar:
        matches = [m for m in tar.getmembers() if m.name == member]
        require(len(matches) == 1 and matches[0].isfile() and 0 < matches[0].size <= 131072,
                "invalid packaged harness")
        with tar.extractfile(matches[0]) as f:
            require(f.read() == (ROOT / HARNESS).read_bytes(), "packaged harness differs from source")


def find_reuse(current_readback, dist, repo, token, current_id):
    helper = runpy.run_path(str(ROOT / "scripts/verify-uploaded-candidate.py"))
    current = candidate(current_readback)
    verify_packaged_harness(dist, current)
    require(re.fullmatch("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
            and re.fullmatch("[1-9][0-9]*", current_id) and token, "invalid CI identity")
    runs = api(repo, "actions/workflows/main-candidate-endurance.yml/runs?branch=main&status=completed&per_page=12", token, helper)
    cancelled = []
    for run in runs["workflow_runs"]:
        rid = run.get("id")
        if str(rid) == current_id:
            continue
        require(integer(rid, 1) and run["path"] == WORKFLOW and run["name"] == "Main candidate endurance (CPU)"
                and run["status"] == "completed" and run["head_branch"] == "main"
                and run["event"] in ("workflow_run", "workflow_dispatch")
                and run["repository"]["full_name"] == repo and run["head_repository"]["full_name"] == repo
                and run["repository"]["id"] == run["head_repository"]["id"], "wrong prior workflow")
        created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
        age = datetime.now(timezone.utc) - created
        if not timedelta(0) <= age <= timedelta(days=7):
            return None
        # Explicitly canceled work is incomplete, not an actual failing or
        # passing soak. Do not use its artifact even if one appeared. A prior
        # genuine identical-byte pass may still be reused (clearly labeled).
        if run["conclusion"] == "cancelled":
            cancelled.append(rid)
            continue
        # A more recent failure/timeout must never be masked by an older pass.
        if run["conclusion"] != "success":
            return None
        listing = api(repo, f"actions/runs/{rid}/artifacts?name={NAME}&per_page=10", token, helper)
        arts = listing["artifacts"]
        if listing["total_count"] == 0 and not arts:
            continue  # a successful reuse-only or skipped run has no actual receipt
        require(listing["total_count"] == 1 and len(arts) == 1, "ambiguous prior actual artifact")
        a = arts[0]
        require(a["name"] == NAME and a["expired"] is False and integer(a["id"], 1)
                and integer(a["size_in_bytes"], 1) and a["size_in_bytes"] <= 131072
                and re.fullmatch("sha256:[0-9a-f]{64}", a["digest"])
                and a["workflow_run"]["id"] == rid
                and a["workflow_run"]["head_sha"] == run["head_sha"]
                and a["workflow_run"]["head_repository_id"] == a["workflow_run"]["repository_id"]
                == run["repository"]["id"], "untrusted prior artifact")
        with tempfile.TemporaryDirectory(prefix="node-endurance-reuse-") as tmp:
            target = Path(tmp) / "previous.zip"
            helper["fetch_exact"](f"https://api.github.com/repos/{repo}/actions/artifacts/{a['id']}", token,
                                  str(a["id"]), str(rid), a["digest"][7:], target, NAME)
            before, report = read_zip(target, a["size_in_bytes"], a["digest"][7:])
        old, _ = validate_actual(before, report, current_readback)
        require(old["source_sha"] == run["head_sha"], "prior run source differs")
        harness_sha = same_contract(old["source_sha"], current["source_sha"])
        return {"schema": 1, "result": "reused-identical-runtime-not-new-soak",
                "current_candidate": current, "prior_candidate": old,
                "prior_endurance_run_id": rid, "prior_endurance_artifact_id": a["id"],
                "prior_endurance_artifact_sha256": a["digest"][7:],
                "harness_sha256": harness_sha, "duration_seconds": report["soak"]["duration_s"],
                "ignored_cancelled_run_ids": cancelled,
                "scope": "identical CPU executable/model/harness and prior actual 45-minute evidence; not a fresh soak or release approval"}
    return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--readback", type=Path, required=True)
    p.add_argument("--original", type=Path, required=True)
    p.add_argument("--receipt", type=Path, required=True)
    args = p.parse_args()
    require(not args.receipt.exists(), "receipt already exists")
    try:
        with redirect_stdout(sys.stderr):
            receipt = find_reuse(json.loads(args.readback.read_text()), args.original, os.environ["GITHUB_REPOSITORY"],
                                 os.environ["GITHUB_TOKEN"], os.environ["GITHUB_RUN_ID"])
    except Exception:
        # A failure never becomes a skipped passing soak; do not leak API URLs/token.
        receipt = None
    if receipt is None:
        print("enabled=false")
    else:
        with args.receipt.open("x") as f:
            json.dump(receipt, f, indent=2)
            f.write("\n")
        print("enabled=true")


if __name__ == "__main__":
    main()
