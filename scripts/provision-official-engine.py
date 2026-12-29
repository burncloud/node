#!/usr/bin/env python3
"""Provision a pinned upstream binary bundle for CI or an explicitly chosen test.

No llama.cpp source compilation, no package/driver installation, no existing
directory overwrite. Python is test/provision tooling, not the Node runtime.
Every archive and extracted member must match the repository's reviewed pins.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

CATALOG = Path(__file__).resolve().parents[1] / "engines" / "llama-b13799.json"
SELECTION = {
    ("linux", "cuda13"): ("linux_x64_cuda13_verified_bundle", ["llama-b13799-bin-ubuntu-cuda-13.5-x64.tar.gz", "cudart-llama-b13799-bin-ubuntu-cuda-13.5-x64.tar.gz"]),
    ("linux", "cpu"): ("linux_x64_cpu_verified_bundle", ["llama-b13799-bin-ubuntu-x64.tar.gz"]),
    ("windows", "cpu"): ("windows_x64_cpu_verified_bundle", ["llama-b13799-bin-win-cpu-x64.zip"]),
    ("windows", "cuda13"): ("windows_x64_cuda13_verified_bundle", [
        "llama-b13799-bin-win-cuda-13.5-x64.zip", "cudart-llama-bin-win-cuda-13.5-x64.zip"]),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def safe_leaf(name):
    return bool(name) and name not in (".", "..") and not any(c in name for c in "/\\:") \
        and not name.endswith((" ", ".")) and all(ord(c) >= 32 for c in name)


def copy_member(source, dest, entry, mode):
    with dest.open("xb") as target:
        digest = hashlib.sha256()
        count = 0
        while data := source.read(1024 * 1024):
            count += len(data)
            require(count <= entry["bytes"], f"oversized member: {dest.name}")
            digest.update(data)
            target.write(data)
    require(count == entry["bytes"] and digest.hexdigest() == entry["sha256"],
            f"member mismatch: {dest.name}")
    if os.name != "nt":
        dest.chmod(0o755 if mode & 0o111 else 0o644)


def extract(archive, directory, expected, seen, tag):
    def check(name):
        require(safe_leaf(name) and name in expected and name.lower() not in seen,
                f"unexpected/duplicate member {name}")
        seen.add(name.lower())
        return expected[name]

    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as source:
            for member in source.infolist():
                name = member.filename
                entry = check(name)
                mode = member.external_attr >> 16
                require(not member.is_dir() and not member.flag_bits & 1
                        and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                        and "symlink" not in entry and entry["bytes"] == member.file_size,
                        f"invalid zip member: {name}")
                with source.open(member) as reader:
                    copy_member(reader, directory / name, entry, mode)
        return
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            name = member.name
            prefix = archive.name.removesuffix(".tar.gz") if archive.name.startswith("cudart-") else f"llama-{tag}"
            if name.rstrip("/") == prefix:
                require(member.isdir(), "invalid bundle root")
                continue
            require(name.startswith(prefix + "/"), "archive escaped bundle root")
            leaf = name[len(prefix) + 1:]
            entry = check(leaf)
            if "symlink" in entry:
                require(member.issym() and member.linkname == entry["symlink"]
                        and safe_leaf(member.linkname) and member.linkname in expected,
                        f"invalid symlink: {leaf}")
                (directory / leaf).symlink_to(member.linkname)
            else:
                require(member.isfile() and member.size == entry["bytes"],
                        f"invalid tar member: {leaf}")
                with source.extractfile(member) as reader:
                    copy_member(reader, directory / leaf, entry, member.mode)


def provision(dest, backend, archive_dir):
    operating_system = platform.system().lower()
    arch = platform.machine().lower()
    require(arch in ("x86_64", "amd64"), "no pinned official x64 bundle for this architecture")
    require((operating_system, backend) in SELECTION, "unsupported pinned engine platform/backend")
    record_key, names = SELECTION[(operating_system, backend)]
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    expected = {e["path"]: e for e in catalog[record_key]["entries"]}
    require(len(expected) == len(catalog[record_key]["entries"])
            and len({k.lower() for k in expected}) == len(expected), "duplicate inventory")
    assets = {a["name"]: a for a in catalog["assets"]}
    dest = dest.absolute()
    require(dest.parent.is_dir() and not os.path.lexists(dest), "destination must be new")
    with tempfile.TemporaryDirectory(prefix=".llama-provision-", dir=dest.parent) as staging:
        temporary = Path(staging)
        bundle = temporary / "bundle"
        bundle.mkdir()
        seen = set()
        for name in names:
            asset = assets[name]
            if archive_dir:
                archive = archive_dir / name
            else:
                archive = temporary / name
                subprocess.run(["curl", "-fLsS", "--retry", "2", "--max-time", "300",
                                "--proto", "=https", asset["url"], "-o", str(archive)], check=True)
            require(archive.is_file() and archive.stat().st_size == asset["bytes"]
                    and sha(archive) == asset["sha256"], f"archive mismatch: {name}")
            extract(archive, bundle, expected, seen, catalog["tag"])
        require(seen == {k.lower() for k in expected}, "missing archive member")
        require(not os.path.lexists(dest), "destination appeared during provisioning")
        bundle.rename(dest)
    print(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--backend", choices=["cpu", "cuda13"], default="cpu")
    parser.add_argument("--archive-dir", type=Path, help="use already downloaded exact official archives")
    args = parser.parse_args()
    provision(args.destination, args.backend, args.archive_dir)
