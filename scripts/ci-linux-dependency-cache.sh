#!/usr/bin/env bash
# Optional CI-only optimization, not a product build or acceptance exception.
set -euo pipefail
mode="${1:?prepare, restore, snapshot}"
test "${GITHUB_ACTIONS:-}" = true
test "$(pwd -P)" = "$(realpath "$GITHUB_WORKSPACE")"
root="${RUNNER_TEMP:?}/burncloud-linux-ci-deps"
cargo_root="$RUNNER_TEMP/burncloud-crates"
archive="$root/dependency.tar.zst"
if [[ $mode == prepare ]]; then
    test ! -e "$root" && test ! -L "$root"
    mkdir -p "$root"
    if [[ $GITHUB_EVENT_NAME == pull_request ]]; then
        # Only ordinary PRs against main; default-branch push publishes cold.
        kind=pr
        base="${CACHE_BASE_SHA:?}"
    elif [[ $GITHUB_EVENT_NAME == push && $GITHUB_REF == refs/heads/main ]]; then
        kind=main
        base="$GITHUB_SHA"
    else
        exit 0
    fi
    fp=$(bash scripts/run-portable-build.sh sh -ec '
      rustc -vV; cargo -V; cmake --version; gcc -dumpfullversion;
      g++ -dumpfullversion; clang --version
      dpkg-query -W -f="\${Package}\t\${Version}\n" | LC_ALL=C sort
      sha256sum "$(command -v rustc)" "$(command -v cargo)" "$(command -v gcc)" "$(command -v cmake)" "$(command -v clang)"
      printf "cargo_jobs=%s cmake_jobs=%s GGML_NATIVE=%s GGML_AVX2=%s\n" "$CARGO_BUILD_JOBS" "$CMAKE_BUILD_PARALLEL_LEVEL" "$GGML_NATIVE" "$GGML_AVX2"
    ' | sha256sum | cut -d' ' -f1)
    python3 scripts/ci-linux-dependency-cache.py prepare --root "$root" --toolchain "$fp" --base "$base" --mode "$kind"
elif [[ $mode == restore ]]; then
    test "$GITHUB_EVENT_NAME" = pull_request
    test ! -e target && test ! -L target
    test ! -e "$cargo_root/registry" && test ! -L "$cargo_root/registry"
    if [[ "${EXACT_CACHE_HIT:-}" != true ]]; then
        echo 'Dependency cache miss; cold build'
        exit 0
    fi
    if ! python3 scripts/ci-linux-dependency-cache.py verify --root "$root" ||
       ! python3 scripts/verify-ci-dependency-cache-archive.py "$archive"; then
       echo 'Dependency cache not verified; cold build'
       exit 0
    fi
    # Only after both manifest and tar validation: any partial restore failure
    # removes exclusively the newly created isolated paths before cold fallback.
    if ! (
       mkdir -p target/release "$cargo_root"
       tar -I zstd -xf "$archive" --no-same-owner --no-same-permissions -C "$GITHUB_WORKSPACE" target/release/deps target/release/build target/release/.fingerprint &&
       tar -I zstd -xf "$archive" --no-same-owner --no-same-permissions -C "$cargo_root" registry/cache registry/src registry/index &&
       test ! -e target/release/burncloud
    ); then
       test ! -L target && test ! -L "$cargo_root/registry"
       rm -rf -- target "$cargo_root/registry"
       test ! -e target && test ! -e "$cargo_root/registry"
       echo 'Dependency cache extraction failed; clean cold fallback'
       exit 0
    fi
    printf 'cache_restored=true\n' >> "$GITHUB_OUTPUT"
elif [[ $mode == snapshot ]]; then
    test "$GITHUB_EVENT_NAME" = push && test "$GITHUB_REF" = refs/heads/main
    test -x target/release/burncloud && test ! -e "$archive"
    used=$(gh api "repos/$GITHUB_REPOSITORY/actions/cache/usage" --jq .active_caches_size_in_bytes)
    [[ "$used" =~ ^[0-9]+$ ]] && test "$used" -le 9000000000
    # Snapshot immediately after cold product build, before any test binaries
    # are created, omitting only the root product from dependency subdirs.
    tar --format=pax --hard-dereference -I 'zstd -1 -T2' -cf "$archive" \
        -C "$GITHUB_WORKSPACE" \
        --exclude='target/release/deps/burncloud-*' \
        --exclude='target/release/deps/burncloud_node-*' \
        --exclude='target/release/deps/libburncloud*' \
        --exclude='target/release/.fingerprint/burncloud-node-*' \
        --exclude='target/release/build/burncloud-node-*' \
        target/release/deps target/release/build target/release/.fingerprint \
        -C "$cargo_root" registry/cache registry/src registry/index
    python3 scripts/verify-ci-dependency-cache-archive.py "$archive"
    python3 scripts/ci-linux-dependency-cache.py publish --root "$root"
else
    exit 2
fi
