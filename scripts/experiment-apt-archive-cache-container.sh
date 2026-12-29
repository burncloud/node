#!/bin/bash
# This runs as root ONLY in an isolated disposable official Ubuntu image.
# Cache bytes are transport, never a source of trust. On the warm arm a fresh
# signature-checked apt index must independently authorize every exact file.
set -euo pipefail
mode=${1:?}
[[ "$mode" == seed || "$mode" == warm ]]
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
packages=(libstdc++6 libgcc-s1 ca-certificates build-essential cmake clang libclang-dev pkg-config git)
apt-get update
validate_all() {
    # One apt-cache process parses signed indexes. Each expected archive is
    # independently matched by package/version/arch plus exact SHA/size;
    # ambiguous or missing signed records still fail rather than being ignored.
    local scratch f p v arch digest size matched
    local -a queries=()
    scratch=$(mktemp -d)
    for f in "$@"; do
        p=$(dpkg-deb -f "$f" Package);v=$(dpkg-deb -f "$f" Version);arch=$(dpkg-deb -f "$f" Architecture)
        [[ "$p" =~ ^[a-z0-9][a-z0-9+.-]*$ && "$v" =~ ^[A-Za-z0-9.+:~_-]+$ && "$arch" =~ ^(amd64|all)$ ]]
        digest=$(sha256sum "$f" | cut -d' ' -f1);size=$(stat -c %s "$f")
        printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$v" "$arch" "$digest" "$size" >> "$scratch/expected"
        queries+=("$p=$v")
    done
    apt-cache show "${queries[@]}" | awk '
        BEGIN { RS=""; FS="\n"; OFS="\t" }
        { p=v=a=h=s=""; for(i=1;i<=NF;i++){
          if ($i ~ /^Package: /) p=substr($i,10)
          if ($i ~ /^Version: /) v=substr($i,10)
          if ($i ~ /^Architecture: /) a=substr($i,15)
          if ($i ~ /^SHA256: /) h=substr($i,9)
          if ($i ~ /^Size: /) s=substr($i,7)
        }
        if(p!="" && v!="" && a!="" && h!="" && s!="") print p,v,a,h,s
        }' | sort -u > "$scratch/signed"
    while IFS=$'\t' read -r p v arch digest size; do
        matched=$(awk -F '\t' -v p="$p" -v v="$v" -v a="$arch" '$1==p && $2==v && $3==a {print $4" "$5}' "$scratch/signed")
        [[ "$matched" == "$digest $size" ]] || { echo "Signed index exact archive mismatch: $p $v $arch" >&2; exit 1; }
    done < "$scratch/expected"
    echo "Batch verified signed metadata for $(wc -l < "$scratch/expected") exact archives"
    rm -rf -- "$scratch"
}
if [[ "$mode" == seed ]]; then
    # Docker image cleaning hooks target its default apt archive directory,
    # not the dedicated mount. Only downloaded public .deb files are saved.
    mkdir -p /archives/partial
    chown _apt:root /archives/partial
    apt-get -o Dir::Cache::archives=/archives --download-only -y --no-install-recommends install "${packages[@]}"
    shopt -s nullglob
    files=(/archives/*.deb)
    [[ "${#files[@]}" -gt 30 && "${#files[@]}" -lt 300 ]]
    validate_all "${files[@]}"
    # Remove only apt's lock and empty partial directory in this owned mount.
    rm -f /archives/lock
    rmdir /archives/partial
else
    shopt -s nullglob
    files=(/archives/*.deb)
    [[ "${#files[@]}" -gt 30 && "${#files[@]}" -lt 300 ]]
    validate_all "${files[@]}"
    cp -- "${files[@]}" /var/cache/apt/archives/
    # A later missing package must fail; do not let a fallback network
    # package download pollute the warm timing.
    apt-get --no-download -y --no-install-recommends install "${packages[@]}"
    dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort > /evidence/packages.txt
    sha256sum /evidence/packages.txt
fi
