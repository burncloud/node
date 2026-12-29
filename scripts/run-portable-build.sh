#!/usr/bin/env bash
# Run the pinned, locally built release toolchain in the older ABI userspace.
# The container gets source code and a crate cache, never GitHub credentials.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cache="${RUNNER_TEMP:?portable CI requires an isolated runner temp directory}/burncloud-crates"
mkdir -p "$cache"
engine=()
if [[ -n ${BURNCLOUD_TEST_OFFICIAL_BUNDLE:-} ]]; then
  test -d "$BURNCLOUD_TEST_OFFICIAL_BUNDLE"
  engine+=(--mount "type=bind,source=$BURNCLOUD_TEST_OFFICIAL_BUNDLE,target=/official-engine,readonly"
           -e BURNCLOUD_TEST_OFFICIAL_BUNDLE=/official-engine
           -e BURNCLOUD_LLAMA_ENGINE_DIR=/official-engine -e BURNCLOUD_LLAMA_BACKEND=cpu)
fi
exec docker run --rm --pull never --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$root,target=/workspace" \
  --mount "type=bind,source=$cache,target=/cargo-cache" \
  --workdir /workspace -e HOME=/tmp -e CARGO_HOME=/cargo-cache \
  -e CARGO_BUILD_JOBS=4 "${engine[@]}" \
  burncloud-node-build:jammy "$@"
