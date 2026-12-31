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


# Single reviewed test-only transition from the exact #59 main candidate.
# This is NOT a generic workflow/package exemption: every changed object
# other than the trusted policy/test itself must match the exact old/new
# SHA-256 and regular-file mode below, and the complete changed path set
# must match. A different transition requires fresh actual evidence.
AUDITED_TRANSITION_BASE = "a4eca5fa558ed7f36cf2228f3931d58b0e4600a1"
AUDITED_TRANSITION_ID = "node59-exact-ci-and-owned-relay-tools-transition-v1"
POLICY_PATHS = {"scripts/reuse-endurance-evidence.py", "scripts/test-reuse-endurance-evidence.py"}
AUDITED_OBJECTS = {
    '.github/workflows/check.yml': (('100644', '5c7df1bde7afa4a43b82a6e797698b61eb87e9bbb9e3fab65fb9a1805aad08af'), ('100644', '2df1a9cda2894c2452f3d92c48f08b57c89f683df6733872204861d783035ce4')),
    '.github/workflows/wan-offline.yml': (('100644', '5c399d240511b0ef6483b757584b1045df8abedb30a559345df0392696628625'), ('100644', '932eaa8fb7f3929e7609cf41a5524b4bbed272db7b705e2ea3bc2b5817f5bbd5')),
    '.github/workflows/wan-smoke.yml': (('100644', '4f4ed860cb653ad19c4e1b9a4dc112c54fc136010d56695d4e8317a93ab7837d'), ('100644', 'ca527de2769f3b237c309990896c07568e5d907ba7ce898da51359425d9ab56c')),
    'docs/p2p.md': (('100644', 'bb4fd2ede2bc9d0c1d0e8be72bdc3ce0de403b2d63e6aa8e3ee4e45b3ab626c3'), ('100644', '0f4d902d3ee3bde7b3d978a9e2d4e8aa61c37c790cb21af16cabc4269f668bce')),
    'scripts/benchmark-peer-receiver.py': (('100644', '7874aadacf3f05254f21306bce4206e9f4e0fc86db3bb2ca64114b81f6d9bc4b'), ('100644', '624a4fe91d419c35de1863fbb850ddd9a5b436e7c35d6b73d468da768ac67210')),
    'scripts/benchmark-peer-sender.py': (('100644', '415ed3310bd17f5cbf9c1e2447443f13c50c6bd67d37c651f21f399b2ce0ca4c'), ('100644', '4d3fe3a30d030f0156fcfb19c3938b5a6211e62e03e2b239e8b4f8eff81b8a93')),
    'scripts/benchmark_owned_relay.py': (None, ('100644', 'b334f365a4dc27702106d4d01b2aba04b226cf252b4a7d85b4858800099088b4')),
    'scripts/ci-acceptance-candidate.py': (None, ('100644', 'ea2527748bfcf83242229fe896f952df8b024bbef46ccdb0cb0ac7691cb03f18')),
    'scripts/ci-acceptance-gate.py': (None, ('100644', '91fbb90b6d5b77d1b54f9c0699068288fafd6c4f0c4c19767ea75f66f710218b')),
    'scripts/ci-runtime-acceptance.sh': (None, ('100755', '41a845e82738c4702c1009a8bb0b66a5d087d7e7970d4b0f3c5e49f30f9a5363')),
    'scripts/package-linux.sh': (('100755', '2dd93d587d5e46f1def70567c4ef660142fd8083be35c97c34d24f24043b3f0a'), ('100755', '2bd6a45a8815194d2a71d81e2d6b8393f21fc0672df18daee402cf7f9e6a0917')),
    'scripts/test-ci-acceptance-candidate.py': (None, ('100644', '83807e3f4815a28675b95ca52ce23a371c40e2ac14c61b5a37e216d66abff5ee')),
    'scripts/test-ci-acceptance-gate.py': (None, ('100644', 'f0fb3ec36ed8453f7fbabfce573efa78bee95b970a0d61b6687cac8d6bed8a4c')),
    'scripts/test-ci-runtime-groups.py': (None, ('100644', 'ed3cb4f6a9b70f8d03579b6983ae7c5e59f50e982cb345b7bbb963f578709c26')),
    'scripts/test-package.py': (('100644', 'eca068b089a9944715a20ec8b3d9335b5ae29b439d93191bf4bcf49b51a35d24'), ('100644', '57f3c0646c5fbcf37e087fcc386d8ee90992afecb6ef92afb7497ead79ea3d00')),
    'scripts/test_benchmark_owned_relay.py': (None, ('100644', '3f156f3e39011b826b473c6393400259f8b2620fa0d203b0b53ec6fd28f7a122')),
    'scripts/test_wan_relay_proof.py': (('100644', '34fb992ff27f52c93c5f4c922c3f60387eaf2a9aa722cde924c5dc0249b46b25'), ('100644', '268c296ff3b5e97cc54a242c573c0b0bcb966d7ca5f2cc8020aab00d67151440')),
    'scripts/test_wan_ticket.py': (('100644', 'd6143998698d681ada3a14e4d3db8dad3d2db3ef86c310afbc734b1b0c78eb7f'), ('100644', '27f287343ee6c2600fea36e8ba19e60232f0a504a2758617859f01573e65cadb')),
    'scripts/wan_candidate.py': (('100644', 'b95b0133ff45b084affa047ff8a1769012cbf5ae37e03a859979fcdd16ba012b'), ('100644', '5fe0a5d498474821da53e87baba5c15809f3b15f356800364aed264cd7d7052f')),
    'scripts/wan_host.py': (('100644', '88229db0255103caa74470a68aa9bd4d8df17454358c1b3dea7cf4ac7aa31010'), ('100644', '1699eeaec1088f1063fdf7928d3c19344e67fa6800965adb5e26adb018ce318c')),
    'scripts/wan_report.py': (('100644', '1830370475e72349e41c011584fec8c72a478129bb09ab2416045c94f63c2676'), ('100644', 'f5ae1d62f0756db5b8ef0a5669a4799a92de10fb3359dd3e3641ac2e297483dd')),
    'scripts/wan_ticket.py': (('100644', '055af952dd54c08c70225b6173ec5e68c592d542354fec7d857aea1da7bac61b'), ('100644', 'edeb126bfd0f56082394f23c3423c890c5eba1191556850cbc3201c669141ab8')),
}
BUILD_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
                "deploy/portable-build/Dockerfile", "scripts/run-portable-build.sh")
WORKFLOW_INPUTS = (".github/workflows/check.yml", "scripts/package-linux.sh",
                   "scripts/ci-runtime-acceptance.sh", "scripts/ci-acceptance-candidate.py",
                   "scripts/ci-acceptance-gate.py", "scripts/test-ci-acceptance-gate.py",
                   "scripts/test-ci-runtime-groups.py", "scripts/test-ci-acceptance-candidate.py")
# Only this reviewed PR job is provably skipped on a successful main push.
# Bind its full job header and every byte outside its steps. This does NOT
# exempt changes to the artifact producer, main acceptance gate, runner,
# workflow trigger, pins, CPU harness, or any other workflow input.
PR_ONLY_CHECK = ".github/workflows/check.yml"
PR_ONLY_TRANSITION_ID = "main-cpu-identical-pr-only-steps-v1"
PR_ONLY_HEADER = (
    "  linux-pr-acceptance:\n"
    "    name: linux-pr-acceptance (${{ matrix.group }})\n"
    "    if: github.event_name == 'pull_request'\n"
    "    needs: linux-cpu-candidate\n"
    "    permissions:\n"
    "      contents: read\n"
    "      actions: read\n"
    "    runs-on: ubuntu-24.04\n"
    "    timeout-minutes: 20\n"
    "    strategy:\n"
    "      fail-fast: false\n"
    "      matrix:\n"
    "        group: [core, browser, resilience, peer-systemd]\n"
    "    steps:\n"
)
PR_ONLY_AUXILIARY = (
    WORKFLOW, "scripts/provision-official-engine.py",
    "scripts/verify-continuity-journal.py", "scripts/select-endurance-artifact.py",
    "scripts/verify-uploaded-candidate.py", "scripts/verify-release-candidate.py",
    "scripts/verify-cpu-abi.py",
)
# Reject YAML cross-node features rather than trying to interpret them with a
# line-based contract. Shell && and != followed by whitespace are not aliases.
YAML_CROSS_NODE = re.compile(r"(?:^|[\s:\[\{,])(?:&(?!&(?=\s|$))|\*|!(?!=\s)|<<:)[^\s,\]\}]+", re.M)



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
    engine = prior_report.get("external_engine")
    if engine is not None:
        require(engine == {"kind":"official-llama.cpp","tag":"b13799","backend":"cpu","bundle_verified":True,
                           "gpu_device_enumerated":False,
                           "executable_sha256":"0f0dbec11687586f01f563437fb8f47766de3f138a0588487ad66457377d59d5",
                           "archive_sha256":"67be1aafc8f12ec0015e8b0d2a4021e7676229bf6056ed2087d7f29d1c484e7e"}
                and prior_report["soak"].get("external_engine") == engine
                and isinstance(prior_report["soak"].get("continuity"), dict),
                "external engine or actual process continuity proof missing")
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


def tracked_object(commit, path):
    row = git("ls-tree", commit, "--", path)
    if not row:
        return None
    match = re.fullmatch(rb"(100644|100755) blob [0-9a-f]{40}\t(.+)\n", row)
    require(match is not None and match.group(2).decode() == path, "unexpected tracked path type")
    return match.group(1).decode(), sha(git("show", commit + ":" + path))


def audited_transition(old_sha, new_sha):
    require(old_sha == AUDITED_TRANSITION_BASE, "not the exact audited previous source")
    raw = git("diff", "--name-only", "--no-renames", "-z", old_sha, new_sha, "--")
    paths = raw.decode("utf-8").split("\x00")
    require(paths[-1] == "" and len(paths) == len(set(paths)), "ambiguous changed path listing")
    require(set(paths[:-1]) == set(AUDITED_OBJECTS) | POLICY_PATHS,
            "changed paths differ from exact test-only review")
    for path, (old, new) in AUDITED_OBJECTS.items():
        require(tracked_object(old_sha, path) == old and tracked_object(new_sha, path) == new,
                "test-only transition object differs from reviewed bytes or mode")
    for path in POLICY_PATHS:
        require(tracked_object(old_sha, path) is not None and tracked_object(new_sha, path) is not None,
                "trusted policy or tests ceased to be regular files")
    return AUDITED_TRANSITION_ID


def main_check_contract(raw):
    """Keep exact watched main workflow bytes, minus only fixed PR job steps.

    This deliberately narrow textual contract accepts the repository's
    reviewed plain block layout, not general YAML. Unknown layouts, control
    characters, aliases/anchors/tags, job-level key changes, and unexpected
    indentation cause a fresh soak. All other bytes remain exact.
    """
    text = raw.decode("utf-8")
    require(not re.search(r"[\x00-\x09\x0b-\x1f\x7f\u0085\u2028\u2029\ufeff]", text)
            and not YAML_CROSS_NODE.search(text)
            and not re.search(r"(?m)^\s*<<\s*:", text)
            and not re.search(r"(?m)^(?:---|\.\.\.|%|\ufeff)", text)
            and text.count("\njobs:\n") == 1
            and text.count("\n  linux-pr-acceptance:\n") == 1
            and text.count(PR_ONLY_HEADER) == 1,
            "unrecognized Rust workflow layout")
    start = text.index(PR_ONLY_HEADER) + len(PR_ONLY_HEADER)
    tail = text[start:].splitlines(keepends=True)
    body_len = 0
    for line in tail:
        if line.strip() and not line.startswith("      "):
            break
        body_len += len(line)
    require(body_len > 0 and tail and tail[0].startswith("      - ")
            and start + body_len < len(text), "missing isolated PR steps")
    remainder = text[start + body_len:]
    require(re.match(r"(?:  #[^\n]*\n|\n)*  [a-z0-9-]+:\n", remainder) is not None,
            "unexpected PR job boundary")
    return text[:start] + "<PR-only steps omitted>\n" + remainder


def pr_only_ci_transition(old_sha, new_sha, changed):
    require(set(changed) == {PR_ONLY_CHECK}, "other CI input changed")
    old_obj = tracked_object(old_sha, PR_ONLY_CHECK)
    new_obj = tracked_object(new_sha, PR_ONLY_CHECK)
    require(old_obj is not None and new_obj is not None
            and old_obj[0] == new_obj[0] == "100644", "unexpected workflow object mode")
    old = git("show", old_sha + ":" + PR_ONLY_CHECK)
    new = git("show", new_sha + ":" + PR_ONLY_CHECK)
    require(old_obj[1] == sha(old) and new_obj[1] == sha(new)
            and main_check_contract(old) == main_check_contract(new),
            "main artifact or acceptance contract changed")
    for path in PR_ONLY_AUXILIARY:
        before = tracked_object(old_sha, path)
        after = tracked_object(new_sha, path)
        require(before is not None and before == after,
                "actual CPU provisioning/verification contract changed")
    return PR_ONLY_TRANSITION_ID


def same_contract(old_sha, new_sha):
    require(SHA40.fullmatch(old_sha) and SHA40.fullmatch(new_sha)
            and git("rev-parse", "HEAD").decode().strip() == new_sha, "wrong source")
    require(subprocess.run(["git", "merge-base", "--is-ancestor", old_sha, new_sha], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode == 0,
            "unrelated previous source")
    old_harness = git("show", old_sha + ":" + HARNESS)
    require(old_harness == git("show", new_sha + ":" + HARNESS) == (ROOT / HARNESS).read_bytes()
            and contract(git("show", old_sha + ":" + WORKFLOW)) == contract((ROOT / WORKFLOW).read_bytes())
            == contract(git("show", new_sha + ":" + WORKFLOW)),
            "test harness or actual workflow contract changed")
    for path in BUILD_INPUTS:
        require(git("ls-tree", old_sha, "--", path) == git("ls-tree", new_sha, "--", path),
                "runtime build/dependency/environment inputs changed")
    transition = None
    changed = [path for path in WORKFLOW_INPUTS
               if git("ls-tree", old_sha, "--", path) != git("ls-tree", new_sha, "--", path)]
    if changed:
        if old_sha == AUDITED_TRANSITION_BASE:
            transition = audited_transition(old_sha, new_sha)
        else:
            transition = pr_only_ci_transition(old_sha, new_sha, changed)
    return sha(old_harness), transition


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


def bind_prior_source(run, before, repo, token, helper, force_original=False):
    """The workflow_run wrapper may start at a newer default-branch commit.

    The actual job checked out the triggering successful Rust push, independently
    reread its artifact and recorded that candidate. Do not mistake the wrapper
    head for the tested source, nor trust an arbitrary source SHA in a report.
    A mismatch needs a verified main ancestor, exact triggering Rust run and
    immutable original candidate bytes. Manual dispatch still requires equality.
    """
    old = candidate(before)
    wrapper_head = run["head_sha"]
    require(isinstance(wrapper_head, str) and SHA40.fullmatch(wrapper_head), "invalid prior wrapper head")
    same_head = old["source_sha"] == wrapper_head
    if same_head and not force_original:
        return "wrapper_head_matches_candidate"
    if not same_head:
        require(run["event"] == "workflow_run" and
                subprocess.run(["git", "merge-base", "--is-ancestor", old["source_sha"], wrapper_head],
                               cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=20).returncode == 0,
                "prior source is not an ancestor of the automatic wrapper head")
    source_run = api(repo, f"actions/runs/{old['ci_run_id']}", token, helper)
    select = runpy.run_path(str(ROOT / "scripts/select-endurance-artifact.py"))
    select["verify_run"](source_run, old["ci_run_id"], old["source_sha"], repo)
    require(type(source_run.get("run_attempt")) is int and source_run["run_attempt"] == 1
            and source_run["repository"]["id"] == run["repository"]["id"],
            "prior original Rust run is not the same-repository first successful attempt")
    listing = api(repo, f"actions/runs/{old['ci_run_id']}/artifacts?name=burncloud-node-linux-x86_64&per_page=10",
                  token, helper)
    artifact_id, digest = select["select"](listing, old["ci_run_id"], old["source_sha"])
    require(str(artifact_id) == before["artifact_id"] and digest == "sha256:" + before["artifact_sha256"]
            and listing["artifacts"][0]["workflow_run"]["repository_id"] == run["repository"]["id"],
            "prior original candidate artifact identity differs")
    with tempfile.TemporaryDirectory(prefix="node-prior-source-readback-") as tmp:
        original = Path(tmp) / "original.zip"
        helper["fetch_exact"](f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}", token,
                              str(artifact_id), old["ci_run_id"], before["artifact_sha256"], original)
        verify = runpy.run_path(str(ROOT / "scripts/verify-release-candidate.py"))["verify_artifact"]
        verified = verify(original, before["artifact_sha256"], old["source_sha"], old["version"],
                          old["archive_sha256"], old["ci_run_id"])
        require(verified == old, "prior original manifest or executable differs from completed report")
    return ("exact_main_original_independently_rebound" if same_head
            else "triggering_rust_artifact_independently_rebound")


def verify_prior_continuity(run, before, report, prior_zip, repo, token, helper):
    """The new scope exception needs the original process-level CPU journal."""
    name = "official-external-engine-continuity"
    rid = run["id"]
    require(report.get("external_engine") is not None, "missing actual engine continuity")
    listing = api(repo, f"actions/runs/{rid}/artifacts?name={name}&per_page=10", token, helper)
    arts = listing["artifacts"]
    require(listing["total_count"] == 1 and len(arts) == 1, "ambiguous original continuity")
    a = arts[0]
    require(a["name"] == name and a["expired"] is False and integer(a["id"], 1)
            and integer(a["size_in_bytes"], 1) and a["size_in_bytes"] <= 16 * 1024 * 1024
            and re.fullmatch("sha256:[0-9a-f]{64}", a["digest"])
            and a["workflow_run"]["id"] == rid
            and a["workflow_run"]["head_sha"] == run["head_sha"]
            and a["workflow_run"]["head_repository_id"] == a["workflow_run"]["repository_id"]
            == run["repository"]["id"], "untrusted original continuity")
    with tempfile.TemporaryDirectory(prefix="node-prior-continuity-") as directory:
        path = Path(directory)
        archive = path / "continuity.zip"
        helper["fetch_exact"](
            f"https://api.github.com/repos/{repo}/actions/artifacts/{a['id']}", token,
            str(a["id"]), str(rid), a["digest"][7:], archive, name)
        require(archive.stat().st_size == a["size_in_bytes"]
                and sha(archive.read_bytes()) == a["digest"][7:], "original continuity ZIP differs")
        journal = path / "external-engine-continuity.ndjson"
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            require(len(entries) == 1 and entries[0].filename == journal.name
                    and not entries[0].is_dir() and 0 < entries[0].file_size <= 32 * 1024 * 1024
                    and z.testzip() is None, "invalid original continuity layout")
            journal.write_bytes(z.read(entries[0]))
        exact_report = path / "endurance-report.json"
        with zipfile.ZipFile(prior_zip) as z:
            data = z.read(exact_report.name)
            require(json.loads(data) == report, "original CPU report differs")
            exact_report.write_bytes(data)
        verify = runpy.run_path(str(ROOT / "scripts/verify-continuity-journal.py"))["verify"]
        proof = verify(journal, exact_report, 2700, candidate(before))
        require(proof["result"] == "pass" and integer(proof["samples"], 1)
                and SHA64.fullmatch(proof["journal_tip_sha256"]), "invalid original continuity proof")
    return {"artifact_id": a["id"], "artifact_sha256": a["digest"][7:],
            "samples": proof["samples"], "journal_tip_sha256": proof["journal_tip_sha256"]}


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
            harness_sha, transition = same_contract(old["source_sha"], current["source_sha"])
            scoped_pr_change = transition == PR_ONLY_TRANSITION_ID
            source_binding = bind_prior_source(run, before, repo, token, helper,
                                               force_original=scoped_pr_change)
            continuity = (verify_prior_continuity(run, before, report, target, repo, token, helper)
                          if scoped_pr_change else None)
        result = {"schema": 1, "result": "reused-identical-runtime-not-new-soak",
                "current_candidate": current, "prior_candidate": old,
                "prior_endurance_run_id": rid, "prior_endurance_artifact_id": a["id"],
                "prior_workflow_head_sha": run["head_sha"], "prior_source_binding": source_binding,
                "prior_endurance_artifact_sha256": a["digest"][7:],
                "harness_sha256": harness_sha, "duration_seconds": report["soak"]["duration_s"],
                "ignored_cancelled_run_ids": cancelled,
                "scope": "identical CPU executable/model/harness and prior actual 45-minute evidence; not a fresh soak or release approval"}
        if transition is not None:
            result["audited_ci_transition"] = transition
        if continuity is not None:
            result["prior_continuity"] = continuity
        return result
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
