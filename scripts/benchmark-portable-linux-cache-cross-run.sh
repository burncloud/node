#!/usr/bin/env bash
# Lab only: independent hosted runners, trusted same-run manifest, isolated
# public dependency cache. Product binary is always removed/relinked.
set -euo pipefail
phase="${1:?cold or warm}"
test "$phase" = cold || test "$phase" = warm
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REF:-}" = refs/heads/test/ci-cpu-target-cache-20261227
test "$(pwd -P)" = "$(realpath "$GITHUB_WORKSPACE")"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "${CACHE_KEY:?}" = "burncloud-node-cpu-crossrun-v1-$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e target && test ! -L target
root="${RUNNER_TEMP:?}/burncloud-cross-cache"
cargo_root="$RUNNER_TEMP/burncloud-crates"
archive="$root/dependency.tar.zst"
if [[ $phase == cold ]]; then
    test ! -e "$root"
    mkdir -p "$root/evidence"
else
    test "${EXACT_CACHE_HIT:-}" = true
    test -f "$archive" && test ! -L "$archive"
    test -f "$root/evidence/cache-manifest.json"
fi
source_sha=$(git rev-parse HEAD)
source_tree=$(git rev-parse 'HEAD^{tree}')
lock=$(sha256sum Cargo.lock | cut -d' ' -f1)
manifest=$(sha256sum Cargo.toml | cut -d' ' -f1)
boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -d' ' -f1)
chat=f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57
embed=797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662
stamp() { python3 -c 'import time; print(time.monotonic_ns())'; }
seconds() { python3 - "$1" "$2" <<'PY'
import sys
print(round((int(sys.argv[2])-int(sys.argv[1]))/1e9, 3))
PY
}
command -v zstd >/dev/null
start=$(stamp)
docker build --platform linux/amd64 --target builder --tag burncloud-node-build:jammy deploy/portable-build
docker build --platform linux/amd64 --target runtime --tag burncloud-node-runtime:jammy deploy/portable-build
prepare_seconds=$(seconds "$start" "$(stamp)")
# Builder fingerprint binds actual toolchain version and installed package set,
# not mutable image labels or local timestamps.
fingerprint=$(bash scripts/run-portable-build.sh sh -ec '
  rustc -vV
  cargo -V
  cmake --version
  gcc -dumpfullversion
  g++ -dumpfullversion
  clang --version
  dpkg-query -W -f="\${Package}\t\${Version}\n" | LC_ALL=C sort
  sha256sum "$(command -v rustc)" "$(command -v cargo)" "$(command -v gcc)" "$(command -v cmake)" "$(command -v clang)"
  printf "cargo_jobs=%s cmake_jobs=%s GGML_NATIVE=%s GGML_AVX2=%s\n" "$CARGO_BUILD_JOBS" "$CMAKE_BUILD_PARALLEL_LEVEL" "$GGML_NATIVE" "$GGML_AVX2"
' | sha256sum | cut -d' ' -f1)
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/smollm2/blobs/sha256:$chat" -o "$root/chat.gguf"
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:$embed" -o "$root/embed.gguf"
printf '%s  %s\n%s  %s\n' "$chat" "$root/chat.gguf" "$embed" "$root/embed.gguf" | sha256sum -c -
no_product() {
    test ! -e target/release/burncloud && test ! -L target/release/burncloud
    for dir in deps build .fingerprint; do
        test -d "target/release/$dir"
        test -z "$(find "target/release/$dir" \( -name 'burncloud' -o -name 'burncloud[-_.]*' -o -name 'libburncloud[-_.]*' \) -print -quit)"
    done
}
fetch_seconds=0
transfer_seconds=0
extract_seconds=0
if [[ $phase == cold ]]; then
    test ! -e "$archive"
    start=$(stamp)
    bash scripts/run-portable-build.sh cargo fetch --locked
    fetch_seconds=$(seconds "$start" "$(stamp)")
else
    transfer_seconds=$(seconds "$(cat "$root/restore-start")" "$(cat "$root/restore-finish")")
    start=$(stamp)
    python3 - "$root" "$source_sha" "$source_tree" "$lock" "$manifest" "$fingerprint" "$boot" <<'PY'
import hashlib,json,os,sys
from pathlib import Path
r,source,tree,lock,manifest,fingerprint,boot=sys.argv[1:]
r=Path(r); m=json.loads((r/"evidence/cache-manifest.json").read_text())
for key,value in (("source_sha",source),("source_tree",tree),("run_id",os.environ["GITHUB_RUN_ID"]),("run_attempt",os.environ["GITHUB_RUN_ATTEMPT"]),("cache_key",os.environ["CACHE_KEY"]),("lock_sha256",lock),("manifest_sha256",manifest),("toolchain_fingerprint",fingerprint)):
    assert m[key]==value,(key,m[key],value)
assert m["producer_boot_sha256"]!=boot,"same machine boot, not cross-run proof"
for name,key in (("cold.json","cold_receipt_sha256"),("cold-pilot.json","cold_pilot_sha256")):
    assert hashlib.sha256((r/"evidence"/name).read_bytes()).hexdigest()==m[key]
p=r/"dependency.tar.zst"
assert p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=512*1024**2
assert p.stat().st_size==m["archive_bytes"]
with p.open("rb") as f: actual=hashlib.file_digest(f,"sha256").hexdigest()
assert actual==m["archive_sha256"]
print("PASS trusted same-run manifest hash, exact input/toolchain, different runner boot")
PY
    python3 scripts/verify-ci-dependency-cache-archive.py "$archive" > "$root/archive-review.json"
    test ! -e target && test ! -L target
    mkdir -p "$cargo_root"
    test ! -e "$cargo_root/registry"
    tar -I zstd -xf "$archive" --no-same-owner --no-same-permissions -C "$GITHUB_WORKSPACE" target/release/deps target/release/build target/release/.fingerprint
    tar -I zstd -xf "$archive" --no-same-owner --no-same-permissions -C "$cargo_root" registry/cache registry/src registry/index
    no_product
    extract_seconds=$(seconds "$start" "$(stamp)")
fi
start=$(stamp)
bash scripts/run-portable-build.sh cargo build --offline --locked --release --timings 2>&1 | tee "$root/$phase-build.log"
build_seconds=$(seconds "$start" "$(stamp)")
grep -q 'Compiling burncloud-node v' "$root/$phase-build.log"
binary=target/release/burncloud
test -x "$binary"
python3 scripts/verify-cpu-abi.py --binary "$binary"
python3 - <<'PY'
from pathlib import Path
caches=list(Path("target/release/build").glob("llama-cpp-sys-*/out/build/CMakeCache.txt"))
assert len(caches)==1
actual=dict(line.split(":BOOL=",1) for line in caches[0].read_text().splitlines() if ":BOOL=" in line)
for key,value in [(k,"ON") for k in ("SSE42","AVX","AVX2","FMA","F16C","BMI2")]+[(k,"OFF") for k in ("CUDA","NATIVE","AVX_VNNI","AVX512","AVX512_VBMI","AVX512_VNNI","AVX512_BF16","AMX_TILE","AMX_INT8","AMX_BF16")]:
 assert actual.get("GGML_"+key)==value,(key,actual.get("GGML_"+key),value)
PY
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
cp -- "$binary" "$root/burncloud"
cmp -- "$binary" "$root/burncloud"
python3 scripts/test-native-cpu-pilot.py --binary "$root/burncloud" --chat "$root/chat.gguf" --embed "$root/embed.gguf" --report "$root/evidence/$phase-pilot.json" --source-sha "$source_sha" --sha256 "$binary_sha" --expected-os linux
args=(docker run --rm --pull never --network none --platform linux/amd64 --user "$(id -u):$(id -g)" --mount "type=bind,source=$root,target=/candidate,readonly" --env HOME=/tmp burncloud-node-runtime:jammy)
"${args[@]}" /bin/sh -ec '! command -v python && ! command -v python3'
"${args[@]}" /candidate/burncloud infer /candidate/chat.gguf "What is the capital of France?" --num-predict 12 --sha256 "$chat" --json > "$root/$phase-chat.json"
"${args[@]}" /candidate/burncloud infer /candidate/embed.gguf "hello world" --embed --sha256 "$embed" --json > "$root/$phase-embed.json"
python3 - "$root" "$phase" "$build_seconds" "$prepare_seconds" "$fetch_seconds" "$transfer_seconds" "$extract_seconds" "$source_sha" "$source_tree" "$lock" "$manifest" "$fingerprint" "$boot" "$binary_sha" <<'PY'
import hashlib,json,math,os,re,sys
from pathlib import Path
r,phase,build,prepare,fetch,transfer,extract,source,tree,lock,manifest,fp,boot,binary=sys.argv[1:]
r=Path(r)
pilot=r/"evidence"/f"{phase}-pilot.json"
p=json.loads(pilot.read_text())
assert p["result"]=="pass" and p["source_sha"]==source and p["binary_sha256"]==binary
chat=json.loads((r/f"{phase}-chat.json").read_text())
embed=json.loads((r/f"{phase}-embed.json").read_text())
assert "Paris" in chat["response"] and chat["eval_count"]>0
assert len(embed["embeddings"])==1 and len(embed["embeddings"][0])==384 and all(math.isfinite(x) for x in embed["embeddings"][0])
assert hashlib.sha256((r/"burncloud").read_bytes()).hexdigest()==binary
raw=Path("target/cargo-timings/cargo-timing.html").read_text()
units=json.loads(re.search(r"const UNIT_DATA = (\[.*?\]);",raw,re.S).group(1))
concurrency=json.loads(re.search(r"const CONCURRENCY_DATA = (\[.*?\]);",raw,re.S).group(1))
assert units and concurrency
fields=("name","version","mode","target","start","duration")
report={"source_sha":source,"source_tree":tree,"run_id":os.environ["GITHUB_RUN_ID"],"run_attempt":os.environ["GITHUB_RUN_ATTEMPT"],"arm":phase,"lock_sha256":lock,"manifest_sha256":manifest,"toolchain_fingerprint":fp,"runner_boot_sha256":boot,"binary_sha256":binary,"pilot_sha256":hashlib.sha256(pilot.read_bytes()).hexdigest(),"product_freshly_compiled":True,"actual_cpu_pilot_pass":True,"clean_jammy_pass":True,"prepare_seconds":float(prepare),"fetch_seconds":float(fetch),"build_seconds":float(build),"transfer_seconds":float(transfer),"extract_seconds":float(extract),"host_logical_cpus":os.cpu_count(),"compiled_units":len(units),"peak_active_units":max(u["active"] for u in concurrency),"longest_units":[{k:u[k] for k in fields} for u in sorted(units,key=lambda u:u["duration"],reverse=True)[:12]],"scope":"experimental hosted cache on separate standard runners; not formal release or production cache"}
(r/"evidence"/f"{phase}.json").write_text(json.dumps(report,indent=2)+"\n")
PY
rm -- "$root/burncloud"
if [[ $phase == cold ]]; then
    bash scripts/run-portable-build.sh cargo clean --release -p burncloud-node
    no_product
    for d in cache src index; do test -d "$cargo_root/registry/$d"; done
    start=$(stamp)
    tar --format=pax --hard-dereference -I 'zstd -1 -T2' -cf "$archive" -C "$GITHUB_WORKSPACE" target/release/deps target/release/build target/release/.fingerprint -C "$cargo_root" registry/cache registry/src registry/index
    snapshot_seconds=$(seconds "$start" "$(stamp)")
    python3 scripts/verify-ci-dependency-cache-archive.py "$archive" > "$root/archive-review.json"
    python3 - "$root" "$snapshot_seconds" "$source_sha" "$source_tree" "$lock" "$manifest" "$fingerprint" "$boot" <<'PY'
import hashlib,json,os,sys
from pathlib import Path
r,snapshot,source,tree,lock,manifest,fp,boot=sys.argv[1:]
r=Path(r); p=r/"dependency.tar.zst"
with p.open("rb") as f: sha=hashlib.file_digest(f,"sha256").hexdigest()
record={"source_sha":source,"source_tree":tree,"run_id":os.environ["GITHUB_RUN_ID"],"run_attempt":os.environ["GITHUB_RUN_ATTEMPT"],"cache_key":os.environ["CACHE_KEY"],"lock_sha256":lock,"manifest_sha256":manifest,"toolchain_fingerprint":fp,"producer_boot_sha256":boot,"archive_sha256":sha,"archive_bytes":p.stat().st_size,"snapshot_seconds":float(snapshot),"archive_review":json.loads((r/"archive-review.json").read_text()),"cold_receipt_sha256":hashlib.sha256((r/"evidence/cold.json").read_bytes()).hexdigest(),"cold_pilot_sha256":hashlib.sha256((r/"evidence/cold-pilot.json").read_bytes()).hexdigest()}
(r/"evidence/cache-manifest.json").write_text(json.dumps(record,indent=2)+"\n")
print(json.dumps({k:record[k] for k in ("archive_sha256","archive_bytes","snapshot_seconds","archive_review")},indent=2))
PY
else
    python3 - "$root" <<'PY'
import json,sys
from pathlib import Path
r=Path(sys.argv[1]); c,w=(json.loads((r/"evidence"/f"{x}.json").read_text()) for x in ("cold","warm"))
for k in ("source_sha","source_tree","run_id","run_attempt","lock_sha256","manifest_sha256","toolchain_fingerprint"):
 assert c[k]==w[k]
assert c["runner_boot_sha256"]!=w["runner_boot_sha256"]
total=w["transfer_seconds"]+w["extract_seconds"]+w["build_seconds"]
report={"cold":c,"warm":w,"cache_manifest":json.loads((r/"evidence/cache-manifest.json").read_text()),"warm_total_seconds":round(total,3),"build_phase_improvement_percent":round(100*(c["build_seconds"]-total)/c["build_seconds"],2),"binary_identical":c["binary_sha256"]==w["binary_sha256"],"result":"faster-cross-host" if total<c["build_seconds"] else "no-speedup","scope":"experiment, distinct runner boots, authenticated manifest and exact unique cache hit; not production cache or release"}
(r/"evidence/comparison.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))
PY
fi
