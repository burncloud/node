#!/usr/bin/env python3
"""Reject missing, skipped, failed, or cross-run PR acceptance matrix cells."""
import argparse
import json
import re
from pathlib import Path

HANDOFF = "Fetch exact same-run full and runtime-only artifacts by ID and SHA"
OFFICIAL_ENGINE = "Provision exact official external Linux CPU engine (no native compilation)"
GROUP_TEST = "Run assigned actual clean runtime test group (same extracted ELF)"
NEEDED = {
    "core": {HANDOFF, "Prepare pinned clean runtime container",
             "Install distro-signed QEMU user emulator for CPU profile acceptance", GROUP_TEST},
    "browser": {HANDOFF, GROUP_TEST, "Publish exact UI evidence", "Publish exact UI peer evidence",
                "Publish exact smart UI evidence", "Publish exact owner UI evidence"},
    "resilience": {HANDOFF, GROUP_TEST, "Publish exact Rust pilot evidence", "Publish exact Worker contract evidence"},
    "peer-systemd": {HANDOFF, "Real systemd user-manager smoke from exact runtime-only package (hosted VM)",
                     "Real loopback peer benchmark and isolated source lifecycle"},
}
PRODUCER = {
    "Prepare pinned Jammy build and clean runtime containers",
    "Require exact clean checkout after optional cache steps",
    "Run bash scripts/run-portable-build.sh cargo build --locked --release --timings",
    "Record bounded Rust control-plane build timing",
    "Require no embedded llama.cpp or native GPU dependency",
    OFFICIAL_ENGINE,
    "Run bash scripts/run-portable-build.sh cargo clippy --locked --release --all-targets -- -D warnings",
    "Run bash scripts/run-portable-build.sh cargo test --locked --release -- --test-threads=1",
    "Run bash scripts/run-portable-build.sh cargo doc --locked --release --no-deps",
    "Require portable ELF ABI ceilings on the actual built candidate",
    "Run python3 deploy/test-user.py target/release/burncloud",
    "Run bash scripts/package-linux.sh",
    "Run python3 scripts/test-package.py target/release/burncloud dist/burncloud-node-*-linux-x86_64.tar.gz",
    "Record release candidate identity (not approval)",
    "Build independent runtime-only candidate (no test tools)",
    "Verify candidate manifest and artifact layout",
    "Test bounded exact-ID artifact readback without credentials or network",
    "Verify exact just-uploaded ZIP and original three files (bounded readback)",
    "Verify exact just-uploaded runtime-only ZIP",
}
EXPECTED = {"linux-cpu-candidate": PRODUCER, **{f"linux-pr-acceptance ({key})": value | {OFFICIAL_ENGINE} for key,value in NEEDED.items()}}


def require(ok, message):
    if not ok: raise ValueError(message)


def verify(data, run, attempt, head, frozen_transition=False):
    require(type(run) is int and run>0 and type(attempt) is int and attempt>0
            and re.fullmatch(r"[0-9a-f]{40}",head),"invalid exact run/head")
    jobs=data.get("jobs")
    require(isinstance(jobs,list) and type(data.get("total_count")) is int and data["total_count"]==len(jobs)
            and len(jobs)<=100,"job list missing or truncated")
    latest={}
    seen=set()
    for job in jobs:
        name=job.get("name")
        if name not in EXPECTED:continue
        n=job.get("run_attempt")
        require(job.get("run_id")==run and type(n) is int and 1<=n<=attempt and job.get("head_sha")==head,
                "job from wrong run, attempt or PR head")
        require((name,n) not in seen,"duplicated matrix cell or producer attempt")
        seen.add((name,n))
        if name not in latest or latest[name]["run_attempt"]<n:latest[name]=job
    require(set(latest)==set(EXPECTED),"missing required matrix cell or producer")
    producer_attempt=latest["linux-cpu-candidate"]["run_attempt"]
    selected={}
    for name,job in latest.items():
        # Partial re-runs may keep a successful producer/cell, but a new
        # producer means every cell must validate its new artifact outputs.
        require(job["run_attempt"]>=producer_attempt and job.get("status")=="completed"
                and job.get("conclusion")=="success",
                "required latest job failed, skipped or predates the producer")
        steps=job.get("steps")
        require(isinstance(steps,list),"required job has no steps")
        required=set(EXPECTED[name])
        if frozen_transition and name=="linux-pr-acceptance (peer-systemd)":
            required.add("Download frozen previous candidate for 0.3.2 transition")
        for label in required:
            matches=[s for s in steps if s.get("name")==label]
            require(len(matches)==1 and matches[0].get("status")=="completed" and
                    matches[0].get("conclusion")=="success","required acceptance step missing, skipped or failed")
        selected[name]=job.get("id")
    require(all(type(i) is int and i>0 for i in selected.values())
            and len(set(selected.values()))==len(EXPECTED),"duplicated exact required job ID")
    return {"schema":1,"result":"pass","scope":"exact PR acceptance job gate","run":run,"attempt":attempt,
            "head":head,"jobs":selected}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jobs",type=Path,required=True);p.add_argument("--run",type=int,required=True)
    p.add_argument("--attempt",type=int,required=True);p.add_argument("--head",required=True)
    p.add_argument("--frozen-transition",action="store_true")
    a=p.parse_args()
    require(0<a.jobs.stat().st_size<=512*1024,"invalid jobs metadata size")
    print(json.dumps(verify(json.loads(a.jobs.read_text()),a.run,a.attempt,a.head,a.frozen_transition),indent=2))


if __name__=="__main__":main()
