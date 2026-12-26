#!/usr/bin/env bash
# Test the real generated runtime package using an exact independently pinned binary.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: archive version binary-sha'; exit 2; }
archive=$(realpath -- "$1"); version=$2; pin=$3
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $pin =~ ^[0-9a-f]{64}$ ]]
name="burncloud-node-${version}-linux-x86_64-runtime"
[[ $(basename -- "$archive") = "$name.tar.gz" ]]
temp=$(mktemp -d); trap 'rm -rf -- "$temp"' EXIT
# Exact member allowlist with directories; rejects all test scripts, extras and duplicates.
tar -tzf "$archive" | LC_ALL=C sort > "$temp/actual"
printf '%s\n' "$name/" "$name/BUILD-INFO" "$name/README.md" "$name/SHA256SUMS" \
 "$name/THIRD-PARTY-NOTICES.txt" "$name/burncloud" "$name/deploy/" "$name/deploy/burncloud-node-user.sh" \
 "$name/deploy/burncloud-node.service" "$name/docs/" "$name/docs/deployment.md" \
 "$name/examples/" "$name/examples/Modelfile" "$name/examples/Modelfile.local" | LC_ALL=C sort > "$temp/expected"
diff -u "$temp/expected" "$temp/actual"
# Enforce only regular files and directories before extraction.
tar -tvzf "$archive" | awk 'substr($0,1,1)!="-" && substr($0,1,1)!="d" {exit 1}'
tar -xzf "$archive" -C "$temp"
(
    cd "$temp/$name"
    sha256sum -c SHA256SUMS
    test "$(sha256sum < burncloud | cut -d ' ' -f1)" = "$pin"
    [[ $(./burncloud --version) = "burncloud $version" ]]
    ./burncloud check-cpu
    readelf -d burncloud > "$temp/elf-dynamic.txt"
    if grep -qi 'libpython' "$temp/elf-dynamic.txt"; then exit 1; fi
)
echo 'PASS exact native runtime-only archive, no Python files or Python shared-library dependency'
