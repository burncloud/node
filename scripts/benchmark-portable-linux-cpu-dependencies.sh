#!/usr/bin/env bash
# Same-host test-only portable CPU compile-cache experiment. No executable,
# weight, cache archive, raw build log, or credential is published.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REF:-}" = refs/heads/test/ci-cpu-target-cache-20261227
test "$(pwd -P)" = "$(realpath "$GITHUB_WORKSPACE")"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test ! -e target && test ! -L target
root="${RUNNER_TEMP:?required disposable hosted runner temp}/burncloud-linux-cache-lab"
test ! -e "$root" && test ! -L "$root"
mkdir -p "$root/evidence"
export CARGO_INCREMENTAL=0
test -z "${RUSTC_WRAPPER:-}${RUSTC_WORKSPACE_WRAPPER:-}"
source_sha=$(git rev-parse HEAD)
source_tree=$(git rev-parse 'HEAD^{tree}')
lock=$(sha256sum Cargo.lock | cut -d' ' -f1)
manifest=$(sha256sum Cargo.toml | cut -d' ' -f1)
chat=f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57
embed=797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/smollm2/blobs/sha256:$chat" -o "$root/chat.gguf"
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:$embed" -o "$root/embed.gguf"
printf '%s  %s\n%s  %s\n' "$chat" "$root/chat.gguf" "$embed" "$root/embed.gguf" | sha256sum -c -
docker build --platform linux/amd64 --target builder --tag burncloud-node-build:jammy deploy/portable-build
docker build --platform linux/amd64 --target runtime --tag burncloud-node-runtime:jammy deploy/portable-build
bash scripts/run-portable-build.sh rustc --version
bash scripts/run-portable-build.sh cargo fetch --locked
stamp() { python3 -c 'import time; print(time.monotonic_ns())'; }
seconds() { python3 - "$1" "$2" <<'PY'
import sys
print(round((int(sys.argv[2])-int(sys.argv[1]))/1e9, 3))
PY
}
no_product() {
    test ! -e target/release/burncloud && test ! -L target/release/burncloud
    for dir in deps build .fingerprint; do
        test -d "target/release/$dir"
        test -z "$(find "target/release/$dir" \( -name 'burncloud' -o -name 'burncloud[-_.]*' -o -name 'libburncloud[-_.]*' \) -print -quit)"
    done
}
build_arm() {
    local arm=$1 restore=$2 start stop elapsed binary
    test ! -e target/release/burncloud
    start=$(stamp)
    bash scripts/run-portable-build.sh cargo build --offline --locked --release --timings 2>&1 | tee "$root/$arm-build.log"
    stop=$(stamp)
    elapsed=$(seconds "$start" "$stop")
    grep -q 'Compiling burncloud-node v' "$root/$arm-build.log"
    binary=target/release/burncloud
    test -x "$binary"
    python3 scripts/verify-cpu-abi.py --binary "$binary"
    # Verify actual native CPU configuration, no GPU or machine-specific build.
    python3 - <<'PY'
from pathlib import Path
caches=list(Path("target/release/build").glob("llama-cpp-sys-*/out/build/CMakeCache.txt"))
assert len(caches)==1,caches
actual=dict(line.split(":BOOL=",1) for line in caches[0].read_text().splitlines() if ":BOOL=" in line)
for key,expected in [(k,"ON") for k in ("SSE42","AVX","AVX2","FMA","F16C","BMI2")]+[(k,"OFF") for k in ("CUDA","NATIVE","AVX_VNNI","AVX512","AVX512_VBMI","AVX512_VNNI","AVX512_BF16","AMX_TILE","AMX_INT8","AMX_BF16")]:
    assert actual.get("GGML_"+key)==expected,(key,actual.get("GGML_"+key),expected)
PY
    cp -- "$binary" "$root/burncloud"
    cmp -- "$binary" "$root/burncloud"
    binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
    # Actual native pilot and exact same candidate on isolated, Python-free Jammy.
    python3 scripts/test-native-cpu-pilot.py --binary "$root/burncloud" --chat "$root/chat.gguf" --embed "$root/embed.gguf" --report "$root/evidence/$arm-pilot.json" --source-sha "$source_sha" --sha256 "$binary_sha" --expected-os linux
    args=(docker run --rm --pull never --network none --platform linux/amd64 --user "$(id -u):$(id -g)" --mount "type=bind,source=$root,target=/candidate,readonly" --env HOME=/tmp burncloud-node-runtime:jammy)
    "${args[@]}" /bin/sh -ec '! command -v python && ! command -v python3'
    "${args[@]}" /candidate/burncloud infer /candidate/chat.gguf "What is the capital of France?" --num-predict 12 --sha256 "$chat" --json > "$root/$arm-chat.json"
    "${args[@]}" /candidate/burncloud infer /candidate/embed.gguf "hello world" --embed --sha256 "$embed" --json > "$root/$arm-embed.json"
    python3 - "$root" "$arm" "$elapsed" "$restore" "$source_sha" "$source_tree" "$lock" "$manifest" "$binary_sha" <<'PY'
import hashlib,json,math,os,re,sys
from pathlib import Path
root,arm,elapsed,restore,source,tree,lock,manifest,binary=sys.argv[1:]
root=Path(root)
pilot=root/"evidence"/f"{arm}-pilot.json"
p=json.loads(pilot.read_text())
assert p["result"]=="pass" and p["source_sha"]==source and p["binary_sha256"]==binary
chat=json.loads((root/f"{arm}-chat.json").read_text())
embed=json.loads((root/f"{arm}-embed.json").read_text())
assert "Paris" in chat["response"] and chat["eval_count"]>0
assert len(embed["embeddings"])==1 and len(embed["embeddings"][0])==384
assert all(math.isfinite(x) for x in embed["embeddings"][0])
assert hashlib.sha256((root/"burncloud").read_bytes()).hexdigest()==binary
raw=Path("target/cargo-timings/cargo-timing.html").read_text()
units=json.loads(re.search(r"const UNIT_DATA = (\[.*?\]);",raw,re.S).group(1))
conc=json.loads(re.search(r"const CONCURRENCY_DATA = (\[.*?\]);",raw,re.S).group(1))
assert units and conc
fields=("name","version","mode","target","start","duration")
record={"source_sha":source,"source_tree":tree,"run_id":os.environ["GITHUB_RUN_ID"],
"lock_sha256":lock,"manifest_sha256":manifest,"arm":arm,"build_seconds":float(elapsed),
"restore_seconds":float(restore),"binary_sha256":binary,"pilot_sha256":hashlib.sha256(pilot.read_bytes()).hexdigest(),
"product_freshly_compiled":True,"actual_native_cpu_pilot_pass":True,"clean_jammy_pass":True,
"host_logical_cpus":os.cpu_count(),"compiled_units":len(units),
"peak_active_units":max(x["active"] for x in conc),"peak_waiting_units":max(x["waiting"] for x in conc),
"longest_units":[{k:u[k] for k in fields} for u in sorted(units,key=lambda u:u["duration"],reverse=True)[:12]],
"scope":"same-run local dependency archive; not hosted cache service, physical GPU, release, or WAN acceptance"}
(root/"evidence"/f"{arm}.json").write_text(json.dumps(record,indent=2)+"\n")
PY
    rm -- "$root/burncloud"
}
build_arm cold 0
bash scripts/run-portable-build.sh cargo clean --release -p burncloud-node
no_product
archive="$root/dependencies.tar"
start=$(stamp)
tar --format=pax -cf "$archive" -C target/release deps build .fingerprint
snapshot=$(seconds "$start" "$(stamp)")
archive_sha=$(sha256sum "$archive" | cut -d' ' -f1)
archive_size=$(stat -c %s "$archive")
test -d target && test ! -L target
rm -rf -- target
test ! -e target && test ! -L target
start=$(stamp)
mkdir -p target/release
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c -
tar -xf "$archive" -C target/release
no_product
restore=$(seconds "$start" "$(stamp)")
build_arm warm "$restore"
python3 - "$root" "$snapshot" "$archive_sha" "$archive_size" <<'PY'
import json,sys
from pathlib import Path
root=Path(sys.argv[1])
cold,warm=(json.loads((root/"evidence"/f"{arm}.json").read_text()) for arm in ("cold","warm"))
for key in ("source_sha","source_tree","run_id","lock_sha256","manifest_sha256"):
    assert cold[key]==warm[key]
total=warm["build_seconds"]+warm["restore_seconds"]
report={"cold":cold,"warm":warm,"snapshot_seconds":float(sys.argv[2]),"cache_archive_sha256":sys.argv[3],"cache_archive_bytes":int(sys.argv[4]),
        "warm_total_seconds":round(total,3),"improvement_percent":round(100*(cold["build_seconds"]-total)/cold["build_seconds"],2),
        "result":"faster-same-host" if total<cold["build_seconds"] else "no-speedup",
        "scope":"same-host PAX dependency restore; not cross-run cache, formal release, or GPU"}
out=root/"evidence"/"comparison.json"
out.write_text(json.dumps(report,indent=2)+"\n")
print(out.read_text())
PY
