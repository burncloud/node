#!/usr/bin/env bash
# PR groups run on separate clean machines, each using the same verified ELF.
# Main/release runs all original tests serially, retaining the trusted cold gate.
set -euo pipefail
group=${1:-all}
case "$group" in all|core|browser|resilience) ;; *) echo "Invalid acceptance group" >&2; exit 2;; esac
temporary=$(mktemp -d "${RUNNER_TEMP}/burncloud-ui.XXXXXXXX")
trap 'rm -rf -- "$temporary"' EXIT
chat_pin=f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57
embed_pin=797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/smollm2/blobs/sha256:$chat_pin" -o "$temporary/chat.gguf"
curl -fLsS --retry 2 --max-time 180 "https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:$embed_pin" -o "$temporary/embed.gguf"
printf '%s  %s\n%s  %s\n' "$chat_pin" "$temporary/chat.gguf" "$embed_pin" "$temporary/embed.gguf" | sha256sum -c
if [[ "$group" == all || "$group" == browser ]]; then
browser=$(command -v google-chrome || command -v chromium || command -v chromium-browser)
"$browser" --version
python3 -m venv "$temporary/venv"
"$temporary/venv/bin/python" -m pip install --disable-pip-version-check playwright==1.62.0
fi
set -- dist/burncloud-node-*-linux-x86_64.tar.gz
test "$#" = 1
tar -xzf "$1" -C "$temporary"
candidate="$temporary/$(basename "$1" .tar.gz)/burncloud"
cmp "$candidate" target/release/burncloud
# GPU build and acceptance are owned by the independent backend.
# Retain a fail-closed dependency check on the actual extracted CPU
# artifact before subsequent tests, with no GPU toolkit or execution.
python3 scripts/verify-cpu-abi.py --binary "$candidate" --dependencies-only
# The independent user package must contain the exact already checked
# ELF, but none of the CI/acceptance tools. Execute that package here.
version=$(target/release/burncloud --version | cut -d' ' -f2)
runtime="dist-runtime/burncloud-node-$version-linux-x86_64-runtime.tar.gz"
python3 scripts/verify-runtime-package.py --dist dist-runtime --manifest dist/release-candidate.json
tar -xzf "$runtime" -C "$temporary"
runtime_root="$temporary/$(basename "$runtime" .tar.gz)"
cmp "$runtime_root/burncloud" "$candidate"
(cd "$runtime_root" && sha256sum -c SHA256SUMS)
if [[ "$group" == all || "$group" == core ]]; then
# Run the exact extracted binary in a clean Ubuntu 22.04 userspace
# with the network disabled, not just in the build image.
image=burncloud-node-runtime:jammy
binary="/candidate/$(basename "$runtime" .tar.gz)/burncloud"
docker_run=(docker run --rm --pull never --network none --platform linux/amd64 --user "$(id -u):$(id -g)" --mount "type=bind,source=$temporary,target=/candidate,readonly" --mount "type=bind,source=${BURNCLOUD_TEST_OFFICIAL_BUNDLE:?},target=/official-engine,readonly" --env BURNCLOUD_LLAMA_ENGINE_DIR=/official-engine --env BURNCLOUD_LLAMA_BACKEND=cpu --env HOME=/tmp "$image")
"${docker_run[@]}" /bin/sh -ec '! command -v python && ! command -v python3'
# The external official binary has separate system runtime dependencies.
# Fail closed on exact loader requirements before making inference requests.
"${docker_run[@]}" /bin/sh -ec 'for f in /official-engine/llama-server /official-engine/libggml-cpu-x64.so; do ldd "$f" | tee /tmp/official-loader.txt; ! grep -q "not found" /tmp/official-loader.txt; done'
"${docker_run[@]}" /official-engine/llama-server --version
"${docker_run[@]}" "$binary" --version
"${docker_run[@]}" "$binary" infer /candidate/chat.gguf "What is the capital of France?" --num-predict 12 --sha256 "$chat_pin" --json > "$temporary/jammy-text.json"
"${docker_run[@]}" "$binary" infer /candidate/embed.gguf "hello world" --embed --sha256 "$embed_pin" --json > "$temporary/jammy-embed.json"
python3 - "$temporary/jammy-text.json" "$temporary/jammy-embed.json" <<'PY'
import json, math, sys
text = json.load(open(sys.argv[1]))
embed = json.load(open(sys.argv[2]))
assert "Paris" in text["response"] and text["eval_count"] > 0
assert len(embed["embeddings"]) == 1 and len(embed["embeddings"][0]) == 384
assert all(math.isfinite(x) for x in embed["embeddings"][0])
print("PASS actual runtime-only candidate, Python-free clean Jammy userspace, network disabled, Paris and 384 finite dims")
PY
python3 "$temporary/$(basename "$1" .tar.gz)/scripts/test-cpu-isa.py" --qemu "$(command -v qemu-x86_64-static)" --binary "$candidate" --embed "$temporary/embed.gguf"
# Test actual external client protocols with hash-locked wheels,
# in a separate venv; local fixture requests cannot use remote keys.
python3 -c 'import sys; assert sys.version_info[:2] == (3,12), sys.version'
python3 -m venv "$temporary/sdk-venv"
"$temporary/sdk-venv/bin/python" -m pip install --disable-pip-version-check --only-binary=:all: --require-hashes -r "$temporary/$(basename "$1" .tar.gz)/scripts/requirements-sdk-linux-x86_64-py312.txt"
"$temporary/sdk-venv/bin/python" -m pip check
"$temporary/sdk-venv/bin/python" "$temporary/$(basename "$1" .tar.gz)/scripts/test-sdk-acceptance.py" --binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf"
fi
if [[ "$group" == all || "$group" == browser ]]; then
"$temporary/venv/bin/python" scripts/test-peer-error-ui.py --browser "$browser"
"$temporary/venv/bin/python" scripts/test-ui.py --binary "$candidate" --browser "$browser" --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" \
  --manifest dist/release-candidate.json --evidence-dir "$RUNNER_TEMP/burncloud-node-ui-evidence"
"$temporary/venv/bin/python" scripts/test-ui-peer.py --binary "$candidate" --browser "$browser" --fixture "$temporary/embed.gguf" \
  --sender "$temporary/$(basename "$1" .tar.gz)/scripts/benchmark-peer-sender.py" \
  --receiver "$temporary/$(basename "$1" .tar.gz)/scripts/benchmark-peer-receiver.py" \
  --manifest dist/release-candidate.json --evidence-dir "$RUNNER_TEMP/burncloud-node-ui-peer-evidence"
fi
if [[ "$group" == all || "$group" == resilience ]]; then
python3 "$temporary/$(basename "$1" .tar.gz)/scripts/test-runtime-resilience.py" --binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" --seconds 30 --concurrency 4 --report "$temporary/resilience.json" --continuity-journal "$temporary/resilience.ndjson"
python3 "$temporary/$(basename "$1" .tar.gz)/scripts/verify-continuity-journal.py" --seconds 30 --journal "$temporary/resilience.ndjson" --report "$temporary/resilience.json" --trusted-manifest dist/release-candidate.json
python3 scripts/test-smart-deploy.py --binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf"
python3 scripts/test-owner-admission.py --binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf"
python3 scripts/test-router-worker.py --binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" --report "$RUNNER_TEMP/burncloud-node-worker-contract.json"
python3 scripts/test-worker-embedding-recovery.py --binary "$candidate" --manifest dist/release-candidate.json --embed "$temporary/embed.gguf" --report "$RUNNER_TEMP/burncloud-node-worker-embedding-recovery.json"
python3 scripts/test-rust-pilot.py --binary "$candidate" --pilot-binary "$candidate" --manifest dist/release-candidate.json --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" --authorized-nonproduction --require-same-binary --evidence-dir "$RUNNER_TEMP/burncloud-rust-pilot-evidence"
fi
if [[ "$group" == all || "$group" == browser ]]; then
node scripts/test-owner-consent-controls.js
"$temporary/venv/bin/python" scripts/test-smart-ui.py --binary "$candidate" --browser "$browser" --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" --manifest dist/release-candidate.json --evidence-dir "$RUNNER_TEMP/burncloud-node-smart-ui-evidence"
"$temporary/venv/bin/python" scripts/test-owner-ui.py --binary "$candidate" --browser "$browser" --chat "$temporary/chat.gguf" --embed "$temporary/embed.gguf" --manifest dist/release-candidate.json --evidence-dir "$RUNNER_TEMP/burncloud-node-owner-ui-evidence"
fi
