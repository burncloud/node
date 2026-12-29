#!/usr/bin/env bash
# CI-only helper; no package parsing or install before the cached archive
# bytes are independently matched to fresh, distro-signed apt metadata.
# The caller must run signature-checked apt-get update in the pinned image
# immediately before invoking this verifier, using the unchanged sources.
set -euo pipefail
export LC_ALL=C

verify_archives() (
    set -euo pipefail
    shopt -s nullglob
    local root=${1:?} f name p v arch size digest matched scratch
    [[ -d "$root" && ! -L "$root" ]]
    local -a files=("$root"/*.deb) queries=()
    [[ ${#files[@]} -gt 0 && ${#files[@]} -le 300 ]]
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    local total=0
    for f in "${files[@]}"; do
        name=${f##*/}
        [[ "$name" =~ ^([a-z0-9][a-z0-9+.-]*)_([A-Za-z0-9.+%:~_-]+)_(amd64|all)\.deb$ ]]
        p=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}; arch=${BASH_REMATCH[3]}
        # apt filenames escape the epoch colon. Reject ambiguous escaping,
        # and don't invoke dpkg-deb or any archive parser for cached bytes.
        v=${v//%3a/:}; v=${v//%3A/:}
        [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9.+:~_-]*$ && "$v" != *%* ]]
        [[ -f "$f" && ! -L "$f" && $(stat -c %h -- "$f") = 1 ]]
        size=$(stat -c %s -- "$f")
        [[ "$size" =~ ^[0-9]+$ && "$size" -gt 0 && "$size" -le 100000000 ]]
        total=$((total+size)); (( total <= 250000000 ))
        digest=$(sha256sum -- "$f" | cut -d' ' -f1)
        [[ "$digest" =~ ^[a-f0-9]{64}$ ]]
        printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$v" "$arch" "$digest" "$size" >> "$scratch/expected"
        queries+=("$p=$v")
    done
    # Deduplicate identical queries but reject records with conflicting
    # digests/sizes. APT verifies repository signatures and the signed index
    # hashes during update; here only exact package identity/hash is accepted.
    mapfile -t queries < <(printf '%s\n' "${queries[@]}" | sort -u)
    apt-cache show "${queries[@]}" | awk '
        BEGIN { RS=""; FS="\n"; OFS="\t" }
        { p=v=a=h=s=""; invalid=0;
          for(i=1;i<=NF;i++){
            if ($i ~ /^Package: /) { if(p!="")invalid=1; p=substr($i,10) }
            if ($i ~ /^Version: /) { if(v!="")invalid=1; v=substr($i,10) }
            if ($i ~ /^Architecture: /) { if(a!="")invalid=1; a=substr($i,15) }
            if ($i ~ /^SHA256: /) { if(h!="")invalid=1; h=substr($i,9) }
            if ($i ~ /^Size: /) { if(s!="")invalid=1; s=substr($i,7) }
          }
          if (!invalid && p!="" && v!="" && a!="" && h!="" && s!="") print p,v,a,h,s
        }' | sort -u > "$scratch/signed"
    while IFS=$'\t' read -r p v arch digest size; do
        matched=$(awk -F '\t' -v p="$p" -v v="$v" -v a="$arch" '$1==p && $2==v && $3==a {print $4" "$5}' "$scratch/signed")
        [[ "$matched" == "$digest $size" ]] || { echo 'Cached archive not authorized by fresh signed metadata' >&2; exit 1; }
    done < "$scratch/expected"
    printf 'Fresh signed metadata exactly matched %s archives (%s bytes)\n' "${#files[@]}" "$total"
)

[[ ${1:-} == verify && $# == 2 ]] || { echo 'Usage: ci-apt-install-signed.sh verify ARCHIVE_DIR' >&2; exit 2; }
verify_archives "$2"
