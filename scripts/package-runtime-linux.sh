#!/usr/bin/env bash
# Derive a user runtime-only archive from an exact independently verified acceptance candidate.
# CI may use validators; none are included in the runtime archive.
set -euo pipefail
umask 022
die() { printf 'runtime package: %s\n' "$*" >&2; exit 1; }
[[ $# == 9 ]] || die 'usage: archive checksum manifest source-sha version archive-sha binary-sha run-id out-dir'
archive=$(realpath -- "$1"); checksum=$(realpath -- "$2"); manifest=$(realpath -- "$3")
source=$4; version=$5; archive_sha=$6; binary_sha=$7; run_id=$8; out=$9
[[ $source =~ ^[0-9a-f]{40}$ && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'bad source/version'
[[ $archive_sha =~ ^[0-9a-f]{64}$ && $binary_sha =~ ^[0-9a-f]{64}$ ]] || die 'bad expected hashes'
[[ $out = /* ]] || out="$PWD/$out"
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
base="burncloud-node-${version}-linux-x86_64"
name="$base-runtime"
[[ $(basename -- "$archive") = "$base.tar.gz" ]] || die 'unexpected original archive name'
# The archive verifier rejects duplicates, special entries, traversal, oversized
# members, incorrect version, dirty provenance and mismatched binary/checksum.
# This is a build-tool dependency only; it is never packaged.
[[ $run_id =~ ^[1-9][0-9]*$ ]] || die 'expected independently recorded CI run id'
python3 "$root/scripts/verify-release-candidate.py" --archive "$archive" --checksum "$checksum" \
    --manifest "$manifest" --source-sha "$source" --version "$version" \
    --archive-sha256 "$archive_sha" --run-id "$run_id" >/dev/null
# No arbitrary path extraction. Copy only the exact known regular entries.
temp=$(mktemp -d); trap 'rm -rf -- "$temp"' EXIT
stage="$temp/$name"
mkdir -p "$stage/deploy" "$stage/docs" "$stage/examples"
copy() { tar -xOzf "$archive" "$base/$1" > "$stage/$1"; chmod "$2" "$stage/$1"; }
copy burncloud 755
copy THIRD-PARTY-NOTICES.txt 644
copy deploy/burncloud-node.service 644
copy deploy/burncloud-node-user.sh 755
install -m 644 "$root/docs/runtime-deployment.md" "$stage/docs/deployment.md"
copy examples/Modelfile 644
copy examples/Modelfile.local 644
[[ $(sha256sum < "$stage/burncloud" | cut -d ' ' -f1) = "$binary_sha" ]] || die 'binary differs from independent pin'
install -m 644 "$root/docs/runtime-quickstart.md" "$stage/README.md"
{
    printf 'package_version=%s\nsource_sha=%s\nsource_candidate_archive_sha256=%s\n' "$version" "$source" "$archive_sha"
    printf 'binary_sha256=%s\nsource_ci_run_id=%s\nscope=runtime-only-candidate\n' "$binary_sha" "$run_id"
} > "$stage/BUILD-INFO"
(
    cd "$stage"
    sha256sum BUILD-INFO README.md THIRD-PARTY-NOTICES.txt burncloud \
        deploy/burncloud-node.service deploy/burncloud-node-user.sh docs/deployment.md examples/Modelfile examples/Modelfile.local > SHA256SUMS
    sha256sum -c SHA256SUMS
)
mkdir -p -- "$out"
[[ ! -e "$out/$name.tar.gz" && ! -L "$out/$name.tar.gz" && ! -e "$out/$name.tar.gz.sha256" && ! -L "$out/$name.tar.gz.sha256" ]] || die 'runtime output exists'
# Deterministic metadata and ordering; no timestamps or user IDs from the host.
# Create archives without publishing or overwriting user files.
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$temp" -cf - "$name" | gzip -n > "$temp/$name.tar.gz"
(
    cd "$temp"; sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"; sha256sum -c "$name.tar.gz.sha256"
)
# noclobber rejects a destination appearing after the preceding check.
(set -C; cat "$temp/$name.tar.gz" > "$out/$name.tar.gz")
(set -C; cat "$temp/$name.tar.gz.sha256" > "$out/$name.tar.gz.sha256")
printf 'Prepared runtime-only candidate %s (no release published)\n' "$out/$name.tar.gz"
