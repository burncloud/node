"""Fail-closed bounded validation before extracting a trusted, hash-pinned archive.

Public CI dependency cache only. No product executable, credential or arbitrary
archive path is allowed. The caller separately verifies a trusted receipt and
compressed SHA256. Reject symlinks, hardlinks, devices and duplicate entries.
"""
import argparse
import json
import posixpath
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

ROOTS = ("target/release/deps", "target/release/build", "target/release/.fingerprint",
         "registry/cache", "registry/src", "registry/index")
MAX_COMPRESSED = 512 * 1024 * 1024
MAX_EXPANDED = 3 * 1024 * 1024 * 1024
MAX_MEMBERS = 250_000
# Current package and integration target names; these are also excluded at
# snapshot. Cache source is restricted to registry data and non-product outputs.
PRODUCT_TARGETS = ("burncloud", "burncloud-node", "burncloud_node",
                   "deploy", "peer_transfer", "service", "standalone")


def check_member(member, seen):
    raw = member.name
    name = str(PurePosixPath(raw))
    assert raw and not raw.startswith("/") and "\\" not in raw
    assert raw.rstrip("/") == name and ".." not in PurePosixPath(raw).parts
    assert posixpath.normpath(raw) == name
    assert any(name == x or name.startswith(x + "/") for x in ROOTS), name
    assert name not in seen, name
    assert member.isdir() or member.isfile(), name
    assert member.size >= 0 and (not member.isdir() or member.size == 0), name
    parts=PurePosixPath(name).parts
    if name.startswith("target/") and len(parts)>3:
        # Cargo output names are direct children of deps/build/.fingerprint.
        # A dependency's own nested build files may have generic names.
        part=parts[3]
        assert not any(part == target or part.startswith((target + "-", target + ".",
                       "lib" + target + "-", "lib" + target + "."))
                       for target in PRODUCT_TARGETS), name
    # Never include Cargo credentials/config at CARGO_HOME, a repository
    # checkout, or executable candidate. Only public registry material.
    assert not any(part == ".git" for part in PurePosixPath(name).parts), name
    seen.add(name)


def inspect(path: Path):
    assert path.is_file() and not path.is_symlink()
    assert 0 < path.stat().st_size <= MAX_COMPRESSED
    seen=set()
    expanded=0
    with subprocess.Popen(["zstd","-dc","--",str(path)],stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        try:
            with tarfile.open(fileobj=proc.stdout,mode="r|") as archive:
                for member in archive:
                    check_member(member,seen)
                    expanded+=member.size
                    assert expanded <= MAX_EXPANDED and len(seen) <= MAX_MEMBERS
            # Consume any tar padding so zstd has clean EOF.
            padding = 0
            while block := proc.stdout.read(64 * 1024):
                padding += len(block)
                assert padding <= 1024 * 1024 and not block.strip(b"\x00")
        except BaseException:
            proc.kill()
            raise
        assert proc.wait()==0
    assert all(root in seen or any(x.startswith(root+"/") for x in seen) for root in ROOTS)
    return {"members":len(seen),"expanded_bytes":expanded,"compressed_bytes":path.stat().st_size}


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("archive",type=Path)
    args=parser.parse_args()
    print(json.dumps(inspect(args.archive),sort_keys=True))
