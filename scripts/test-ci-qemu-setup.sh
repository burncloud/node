#!/usr/bin/env bash
# Offline fail-closed controls; actual emulation remains in runtime acceptance.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
script=$(dirname "$0")/install-ci-qemu.sh
reject() {
    if bash "$script" "$@" >"$root/failure.log" 2>&1; then
        echo 'unexpected install acceptance' >&2; exit 1
    fi
}
reject "$root/no-arg" --archive
reject relative
mkdir "$root/existing"
printf sentinel >"$root/existing/keep"
reject "$root/existing" --archive "$root/unused"
[[ "$(cat "$root/existing/keep")" == sentinel ]]
printf x >"$root/small"
reject "$root/out-small" --archive "$root/small"
[[ ! -e "$root/out-small" ]]
truncate -s 14701852 "$root/altered"
reject "$root/out-digest" --archive "$root/altered"
grep -q 'FAILED' "$root/failure.log"
[[ ! -e "$root/out-digest" ]]
ln -s "$root/altered" "$root/link"
reject "$root/out-link" --archive "$root/link"
[[ ! -e "$root/out-link" ]]
ln -s "$root/existing" "$root/out-link-target"
reject "$root/out-link-target" --archive "$root/altered"
[[ "$(cat "$root/existing/keep")" == sentinel ]]
reject "$root/out-cache-missing" --cached-executable "$root/missing"
reject "$root/out-cache-small" --cached-executable "$root/small"
truncate -s 3751320 "$root/bad-elf"
reject "$root/out-cache-digest" --cached-executable "$root/bad-elf"
grep -q 'FAILED' "$root/failure.log"
ln -s "$root/bad-elf" "$root/cached-link"
reject "$root/out-cache-link" --cached-executable "$root/cached-link"
for path in "$root"/out-cache-{missing,small,digest,link}; do [[ ! -e "$path" ]]; done
echo 'Eleven fail-closed QEMU provisioning controls passed'
