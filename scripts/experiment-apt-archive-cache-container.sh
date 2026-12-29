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
validate() {
    # Parse the package metadata only after seed acquisition or warm external
    # manifest hash verification. Match exact package/version/architecture,
    # size and SHA256 in signed distribution metadata; reject missing/ambiguity.
    local f=$1 p v arch digest size matched
    p=$(dpkg-deb -f "$f" Package);v=$(dpkg-deb -f "$f" Version);arch=$(dpkg-deb -f "$f" Architecture)
    [[ "$p" =~ ^[a-z0-9][a-z0-9+.-]*$ && "$v" =~ ^[A-Za-z0-9.+:~_-]+$ && "$arch" =~ ^(amd64|all)$ ]]
    digest=$(sha256sum "$f" | cut -d' ' -f1);size=$(stat -c %s "$f")
    matched=$(apt-cache show "$p=$v" | awk -v pkg="$p" -v ver="$v" -v arch="$arch" '
        BEGIN { RS=""; FS="\n" }
        { p=v=a=h=s=""; for(i=1;i<=NF;i++){
          if ($i ~ /^Package: /) p=substr($i,10)
          if ($i ~ /^Version: /) v=substr($i,10)
          if ($i ~ /^Architecture: /) a=substr($i,15)
          if ($i ~ /^SHA256: /) h=substr($i,9)
          if ($i ~ /^Size: /) s=substr($i,7)
        }
        if(p==pkg && v==ver && a==arch && h!="" && s!="") print h" "s
        }' | sort -u)
    [[ "$matched" == "$digest $size" ]] || { echo "Signed index exact archive mismatch: $p $v $arch" >&2; exit 1; }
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
    for f in "${files[@]}"; do validate "$f"; done
    # Remove only apt's lock and empty partial directory in this owned mount.
    rm -f /archives/lock
    rmdir /archives/partial
else
    shopt -s nullglob
    files=(/archives/*.deb)
    [[ "${#files[@]}" -gt 30 && "${#files[@]}" -lt 300 ]]
    for f in "${files[@]}"; do validate "$f"; done
    cp -- "${files[@]}" /var/cache/apt/archives/
    # A later missing package must fail; do not let a fallback network
    # package download pollute the warm timing.
    apt-get --no-download -y --no-install-recommends install "${packages[@]}"
    dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort > /evidence/packages.txt
    sha256sum /evidence/packages.txt
fi
