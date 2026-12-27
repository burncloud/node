#!/usr/bin/env python3
"""Fail-closed exact same-run handoff of compiled CPU candidate to PR tests.

This receives the original full and runtime-only artifact ZIPs, never builds
or trusts a PR job name alone. Local mode is for offline fixture verification,
not CI acceptance. No runtime, GPU or release claim is made by this receipt.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
FULL_NAME = "burncloud-node-linux-x86_64"
RUNTIME_NAME = FULL_NAME + "-runtime"
SHA40 = re.compile(r"[0-9a-f]{40}")
SHA64 = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[1-9][0-9]*")
MAX_ZIP = 256 * 1024**2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identities(source, run, full_id, runtime_id, full_digest, runtime_digest):
    require(SHA40.fullmatch(source) and ID.fullmatch(run) and ID.fullmatch(full_id)
            and ID.fullmatch(runtime_id) and full_id != runtime_id
            and SHA64.fullmatch(full_digest) and SHA64.fullmatch(runtime_digest)
            and full_digest != runtime_digest, "invalid or duplicated handoff identity")


def manifest_from_full(raw, expected_digest):
    require(raw.is_file() and 0 < raw.stat().st_size <= MAX_ZIP and sha(raw) == expected_digest,
            "full outer ZIP size/digest differs")
    with zipfile.ZipFile(raw) as outer:
        items = outer.infolist()
        require(len(items) == 3 and len({i.filename for i in items}) == 3
                and "release-candidate.json" in outer.namelist(), "invalid full original layout")
        info = outer.getinfo("release-candidate.json")
        require(0 < info.file_size <= 8192, "invalid original manifest size")
        def unique(pairs):
            require(len(dict(pairs)) == len(pairs), "duplicate candidate manifest key")
            return dict(pairs)
        result = json.loads(outer.read(info), object_pairs_hook=unique)
    require(isinstance(result, dict)
            and isinstance(result.get("version"), str)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", result["version"])
            and isinstance(result.get("archive_sha256"), str)
            and SHA64.fullmatch(result["archive_sha256"]), "invalid original manifest identity")
    return result


def copy_members(raw, dest, limits):
    with zipfile.ZipFile(raw) as outer:
        items = outer.infolist()
        require(len(items) == len(limits) and {i.filename for i in items} == set(limits),
                "wrong original outer layout")
        for info in items:
            kind = stat.S_IFMT(info.external_attr >> 16)
            require(not info.is_dir() and kind in (0, stat.S_IFREG)
                    and 0 < info.file_size <= limits[info.filename],
                    "invalid original outer member")
            with outer.open(info) as src, (dest / info.filename).open("xb") as target:
                shutil.copyfileobj(src, target, length=1024**2)


def handoff(full, runtime, out, source, run, full_id, runtime_id, full_digest, runtime_digest):
    identities(source, run, full_id, runtime_id, full_digest, runtime_digest)
    require(not out.exists() and not out.is_symlink() and out.parent.is_dir(),
            "handoff requires a fresh output directory")
    metadata = manifest_from_full(full, full_digest)
    require(runtime.is_file() and 0 < runtime.stat().st_size <= MAX_ZIP and sha(runtime) == runtime_digest,
            "runtime outer ZIP size/digest differs")
    check_full = runpy.run_path(str(SCRIPTS / "verify-release-candidate.py"))["verify_artifact"]
    verified = check_full(full, full_digest, source, metadata["version"], metadata["archive_sha256"], run)
    require(verified == metadata, "original manifest differs after independent verification")
    version = verified["version"]
    full_archive = f"burncloud-node-{version}-linux-x86_64.tar.gz"
    runtime_archive = full_archive.replace(".tar.gz", "-runtime.tar.gz")
    check_runtime = runpy.run_path(str(SCRIPTS / "verify-runtime-package.py"))["verify_uploaded"]
    with tempfile.TemporaryDirectory(prefix=".candidate-handoff-", dir=out.parent) as temporary:
        stage = Path(temporary) / "prepared"
        stage.mkdir(mode=0o700)
        dist = stage / "dist"
        dist_runtime = stage / "dist-runtime"
        dist.mkdir()
        dist_runtime.mkdir()
        copy_members(full, dist, {full_archive: MAX_ZIP, full_archive + ".sha256": 4096,
                                 "release-candidate.json": 8192})
        copy_members(runtime, dist_runtime, {runtime_archive: 128*1024**2,
                                            runtime_archive + ".sha256": 4096})
        runtime_record = check_runtime(runtime, runtime_digest, dist_runtime, verified)
        binary_dir = stage / "target" / "release"
        binary_dir.mkdir(parents=True)
        binary = binary_dir / "burncloud"
        # Use only the already independently verified runtime regular member.
        with tarfile.open(dist_runtime / runtime_archive, "r:gz") as archive:
            with archive.extractfile(runtime_archive.removesuffix(".tar.gz") + "/burncloud") as src, binary.open("xb") as dst:
                shutil.copyfileobj(src, dst, length=1024**2)
        binary.chmod(0o755)
        require(sha(binary) == verified["binary_sha256"] == runtime_record["binary_sha256"],
                "handoff ELF digest mismatch")
        result = {
            "schema": 1, "result": "bytes-verified", "scope": "exact candidate handoff only",
            "source_sha": source, "run_id": run,
            "full_artifact_id": full_id, "full_zip_sha256": full_digest,
            "runtime_artifact_id": runtime_id, "runtime_zip_sha256": runtime_digest,
            "archive_sha256": verified["archive_sha256"],
            "runtime_archive_sha256": runtime_record["runtime_archive_sha256"],
            "binary_sha256": verified["binary_sha256"],
            "runtime_python_files": runtime_record["python_files"],
        }
        (stage / "handoff.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        require(not out.exists() and not out.is_symlink(), "handoff output appeared")
        stage.rename(out)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--full-zip", type=Path, help="offline fixture only")
    parser.add_argument("--runtime-zip", type=Path, help="offline fixture only")
    parser.add_argument("--source-sha")
    parser.add_argument("--run-id")
    parser.add_argument("--full-id")
    parser.add_argument("--runtime-id")
    parser.add_argument("--full-digest")
    parser.add_argument("--runtime-digest")
    args = parser.parse_args()
    pins = (args.source_sha, args.run_id, args.full_id, args.runtime_id, args.full_digest, args.runtime_digest)
    if args.full_zip is not None or args.runtime_zip is not None:
        require(args.full_zip is not None and args.runtime_zip is not None and all(pins),
                "offline fixture requires both raw ZIPs and exact pins")
        require(os.environ.get("GITHUB_ACTIONS") != "true", "offline fixture mode forbidden in hosted CI")
        result = handoff(args.full_zip, args.runtime_zip, args.out, *pins)
    else:
        require(not any(pins), "hosted handoff accepts only same-run environment identity")
        env = os.environ
        require(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
                and env.get("RUNNER_OS") == "Linux" and env.get("GITHUB_REPOSITORY") == "burncloud/node"
                and env.get("GITHUB_EVENT_NAME") == "pull_request", "only scoped hosted PR handoff")
        source, run, full_id, runtime_id, full_digest, runtime_digest = (
            env[k] for k in ("GITHUB_SHA","GITHUB_RUN_ID","FULL_ARTIFACT_ID","RUNTIME_ARTIFACT_ID",
                             "FULL_ARTIFACT_DIGEST","RUNTIME_ARTIFACT_DIGEST"))
        full_digest, runtime_digest = (x.removeprefix("sha256:") for x in (full_digest,runtime_digest))
        identities(source,run,full_id,runtime_id,full_digest,runtime_digest)
        actual = subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,timeout=10).strip()
        require(actual==source and bool(env.get("GITHUB_TOKEN")), "wrong exact source or missing scoped token")
        fetch = runpy.run_path(str(SCRIPTS / "verify-uploaded-candidate.py"))["fetch_exact"]
        with tempfile.TemporaryDirectory(prefix="node-ci-candidate-zips-") as tmp:
            full, runtime = Path(tmp)/"full.zip", Path(tmp)/"runtime.zip"
            for name, aid, digest, dest in ((FULL_NAME,full_id,full_digest,full),
                                            (RUNTIME_NAME,runtime_id,runtime_digest,runtime)):
                fetch(f"https://api.github.com/repos/burncloud/node/actions/artifacts/{aid}",env["GITHUB_TOKEN"],
                      aid,run,digest,dest,artifact_name=name)
            result=handoff(full,runtime,args.out,source,run,full_id,runtime_id,full_digest,runtime_digest)
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
