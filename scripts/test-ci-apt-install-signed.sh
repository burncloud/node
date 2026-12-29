#!/usr/bin/env bash
# Deliberately synthetic metadata and non-installable bytes. No apt-get calls.
set -euo pipefail
root=$(mktemp -d); trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/bin" "$root/archive"
export PROBE_INDEX="$root/index" PROBE_ARGS="$root/args"
cat > "$root/bin/apt-cache" <<'MOCK'
#!/bin/bash
[[ "$1" == show ]] || exit 42
shift
printf '%s\n' "$@" > "$PROBE_ARGS"
cat "$PROBE_INDEX"
MOCK
chmod +x "$root/bin/apt-cache"
export PATH="$root/bin:$PATH"
verify="$(dirname "$0")/ci-apt-install-signed.sh"
f="$root/archive/pkg_1%3a2.0-1_amd64.deb"
printf 'synthetic (not a deb)' > "$f"
sha=$(sha256sum "$f" | cut -d' ' -f1); size=$(stat -c %s "$f")
record() { printf 'Package: pkg\nVersion: %s\nArchitecture: %s\nSHA256: %s\nSize: %s\n\n' "$1" "$2" "$3" "$4"; }
reject() { if bash "$verify" verify "$root/archive" >/dev/null 2>&1; then echo 'Unexpected acceptance' >&2; exit 1; fi; }
record '1:2.0-1' amd64 "$sha" "$size" > "$PROBE_INDEX"
bash "$verify" verify "$root/archive"
grep -Fx 'pkg=1:2.0-1' "$PROBE_ARGS"
record '1:2.0-1' amd64 "$(printf '%064d' 0)" "$size" > "$PROBE_INDEX"; reject
record '1:2.0-1' amd64 "$sha" "$((size+1))" > "$PROBE_INDEX"; reject
record '1:2.0-2' amd64 "$sha" "$size" > "$PROBE_INDEX"; reject
record '1:2.0-1' all "$sha" "$size" > "$PROBE_INDEX"; reject
{ record '1:2.0-1' amd64 "$sha" "$size"; record '1:2.0-1' amd64 "$(printf '%064d' 0)" "$size"; } > "$PROBE_INDEX"; reject
record '1:2.0-1' amd64 "$sha" "$size" > "$PROBE_INDEX"
ln "$f" "$root/hardlink"; reject; rm "$root/hardlink"
mv "$f" "$root/old"; ln -s "$root/old" "$f"; reject; rm "$f"; mv "$root/old" "$f"
printf 'x' > "$root/archive/wrong%2f_1_amd64.deb"; reject; rm "$root/archive/wrong%2f_1_amd64.deb"
printf 'x' > "$root/archive/pkg_1%2f2_amd64.deb"; reject; rm "$root/archive/pkg_1%2f2_amd64.deb"
printf 'tampered' >> "$f"; reject
printf 'synthetic (not a deb)' > "$f"
bash "$verify" verify "$root/archive"
echo 'Signed metadata matching: exact valid + ten refusal cases and recovery pass'
