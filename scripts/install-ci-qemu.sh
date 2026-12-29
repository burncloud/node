#!/usr/bin/env bash
# CI-only emulator; never shipped. Exact Ubuntu Noble package bytes verified
# against distro-signed noble-updates InRelease / Packages on 2026-12-29.
# Refresh these pins together using a newly verified official signed index
# when the archive changes. Fail closed, rather than accepting other bytes.
set -euo pipefail
umask 077
if [[ "$#" != 1 && "$#" != 3 ]]; then
    echo "usage: $0 ABSOLUTE_NEW_BIN_DIR [--archive EXACT_DEB | --cached-executable EXACT_ELF]" >&2
    exit 2
fi
out=$1
[[ "$out" == /* && "$out" != */ && ! -e "$out" && ! -L "$out" && -d "$(dirname "$out")" ]]
archive=''
cached=''
if [[ "$#" == 3 ]]; then
    [[ -f "$3" && ! -L "$3" ]] || exit 2
    case "$2" in
        --archive) archive=$(realpath -- "$3");;
        --cached-executable) cached=$(realpath -- "$3");;
        *) exit 2;;
    esac
fi
version='1:8.2.2+ds-0ubuntu1.20'
package='qemu-user-static_8.2.2+ds-0ubuntu1.20_amd64.deb'
url="https://archive.ubuntu.com/ubuntu/pool/universe/q/qemu/$package"
deb_sha='e94a0792dcb65442162635e5c59edde797de30e883e3b6f41927cb9fcdd1dcb2'
emu_sha='0e377037141d7fa7da4d4ca86ce3417db6f79d75035784f613126885cd00fe12'
stage=$(mktemp -d "${TMPDIR:-/tmp}/burncloud-ci-qemu.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
if [[ -n "$cached" ]]; then
    # Cache is only a transport optimization. Treat its restored bytes as
    # untrusted, bound size and copy into owned private staging before hashing.
    [[ "$(stat -c %s -- "$cached")" == 3751320 ]]
    emu="$stage/cached-qemu-x86_64-static"
    cp -- "$cached" "$emu"
    [[ "$(stat -c %s "$emu")" == 3751320 ]]
    sha256sum -c <<<"$emu_sha  $emu"
    echo 'Verified exact pinned cached QEMU executable'
else
    if [[ -z "$archive" ]]; then
        archive="$stage/$package"
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 2 --max-time 90 "$url" -o "$archive"
    fi
    # Copy external test input only after bounding its size, then check private
    # bytes before any package parser or executable is invoked.
    [[ "$(stat -c %s -- "$archive")" == 14701852 ]]
    cp -- "$archive" "$stage/verified.deb"
    [[ "$(stat -c %s "$stage/verified.deb")" == 14701852 ]]
    sha256sum -c <<<"$deb_sha  $stage/verified.deb"
    [[ "$(dpkg-deb -f "$stage/verified.deb" Package)" == qemu-user-static ]]
    [[ "$(dpkg-deb -f "$stage/verified.deb" Version)" == "$version" ]]
    [[ "$(dpkg-deb -f "$stage/verified.deb" Architecture)" == amd64 ]]
    dpkg-deb -x "$stage/verified.deb" "$stage/extracted"
    emu="$stage/extracted/usr/bin/qemu-x86_64-static"
    [[ -f "$emu" && ! -L "$emu" && "$(stat -c %s "$emu")" == 3751320 ]]
    sha256sum -c <<<"$emu_sha  $emu"
fi
# Publish only the verified x86_64 executable to the isolated PATH directory.
# No apt, root, package hooks, binfmt registration or global PATH changes.
mkdir -m 700 -- "$out"
install -m 700 -- "$emu" "$out/qemu-x86_64-static"
sha256sum -c <<<"$emu_sha  $out/qemu-x86_64-static"
"$out/qemu-x86_64-static" --version
