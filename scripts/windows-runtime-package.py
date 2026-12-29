#!/usr/bin/env python3
"""Build/verify a native Windows CPU portable ZIP; tooling only, never shipped.

No installer, signing, credentials, or release publishing. Require an
independently supplied exact binary/source/run/version and archive digest.
Never extract arbitrary ZIP paths or accept unreported members.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import zipfile

PAYLOAD = ("burncloud.exe", "README.txt", "THIRD-PARTY-NOTICES.txt",
           "WINDOWS-THIRD-PARTY-NOTICES.txt")
MANIFEST = "runtime-manifest.json"
SUMS = "SHA256SUMS"
LIMITS = {PAYLOAD[0]: 128 * 1024**2, PAYLOAD[1]: 64 * 1024,
          PAYLOAD[2]: 16 * 1024**2, PAYLOAD[3]: 16 * 1024**2,
          MANIFEST: 16 * 1024, SUMS: 4096}
ARCHIVE_LIMIT = 180 * 1024**2
SCOPE = "native Windows x86_64 CPU portable candidate; signing and release approval not established"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
RUN = re.compile(r"[1-9][0-9]{0,19}")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, limit):
    meta = path.lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
         and not getattr(meta, "st_file_attributes", 0) & 0x400
         and 0 < meta.st_size <= limit, "invalid regular input or size")
    return meta


def file_identity(meta):
    return meta.st_dev, meta.st_ino, meta.st_size


def stable_read_metadata(before, opened, final, after, *, windows):
    # CPython Windows path stat and descriptor stat can expose different
    # meanings of ctime (creation vs metadata change time), even for the
    # same file. Compare each API with itself and compare only common
    # identity, last-write and birth-time fields between the two views.
    # See https://github.com/python/cpython/issues/157671 and Python 3.12
    # os.stat_result documentation. No tolerance or skipped mutation check.
    views = (before, opened, final, after)
    identity = file_identity(before)
    need(identity[1] > 0 and all(file_identity(v) == identity for v in views),
         "input identity changed while reading")
    need(all(stat.S_ISREG(v.st_mode) and v.st_nlink == 1
             and not getattr(v, "st_file_attributes", 0) & 0x400 for v in views),
         "input regular-file/link state changed while reading")
    need(all(v.st_mtime_ns == before.st_mtime_ns for v in views),
         "input modification time changed while reading")
    if windows:
        birth = getattr(before, "st_birthtime_ns", None)
        need(type(birth) is int and all(getattr(v, "st_birthtime_ns", None) == birth for v in views),
             "input birth time changed or unavailable")
        need(before.st_ctime_ns == after.st_ctime_ns and opened.st_ctime_ns == final.st_ctime_ns,
             "input change time changed within one metadata view")
    else:
        need(all(v.st_ctime_ns == before.st_ctime_ns for v in views),
             "input change time changed while reading")


def read_bounded(path, limit):
    meta = regular(path, limit)
    with path.open("rb") as stream:
        held = os.fstat(stream.fileno())
        need(file_identity(held) == file_identity(meta), "input changed while opening")
        data = stream.read(limit + 1)
        final = os.fstat(stream.fileno())
        # Keep the original descriptor open through the final path check.
        after = path.lstat()
        stable_read_metadata(meta, held, final, after, windows=os.name == "nt")
        need(len(data) == meta.st_size and len(data) <= limit, "input length changed while reading")
    return data


def pe_x64(data):
    # PE identity and architecture are not runtime inference proof.
    need(len(data) >= 256 and data[:2] == b"MZ", "not a native PE executable")
    pe = struct.unpack_from("<I", data, 60)[0]
    need(64 <= pe <= min(len(data) - 24, 1024 * 1024)
         and data[pe:pe+4] == b"PE\0\0", "invalid PE signature")
    machine, n_sections, _, _, _, optional_len, characteristics = struct.unpack_from("<HHIIIHH", data, pe+4)
    optional = pe + 24
    need(machine == 0x8664 and 1 <= n_sections <= 96
         and 112 <= optional_len <= 4096 and optional + optional_len + n_sections*40 <= len(data)
         and characteristics & 2 and not characteristics & 0x2000,
         "not a Windows x64 executable image")
    need(struct.unpack_from("<H", data, optional)[0] == 0x20B
         and struct.unpack_from("<H", data, optional+68)[0] in (2, 3), "invalid PE32+ Windows subsystem")
    return True


def identity(source, run, version, binary_sha):
    need(isinstance(source, str) and HEX40.fullmatch(source)
         and isinstance(run, str) and RUN.fullmatch(run)
         and isinstance(version, str) and VERSION.fullmatch(version)
         and isinstance(binary_sha, str) and HEX64.fullmatch(binary_sha),
         "invalid exact candidate identity")
    return source, run, version, binary_sha


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def parse_unique(data):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON field")
            out[key] = value
        return out
    return json.loads(data, object_pairs_hook=pairs)


def manifest(payload, source, run, version, binary_sha):
    identity(source, run, version, binary_sha)
    need(set(payload) == set(PAYLOAD), "unexpected runtime payload")
    for name, data in payload.items():
        need(isinstance(data, bytes) and 0 < len(data) <= LIMITS[name], "payload size")
        if name != PAYLOAD[0]:
            data.decode("utf-8")
    pe_x64(payload[PAYLOAD[0]])
    need(digest(payload[PAYLOAD[0]]) == binary_sha, "binary SHA mismatch")
    return {"schema": 1, "product": "BurnCloud Node", "platform": "windows-x86_64",
            "build_profile": "native-cpu-candidate", "source_sha": source, "ci_run_id": run,
            "version": version, "binary_sha256": binary_sha, "scope": SCOPE,
            "runtime_python_files": 0,
            "files": {name: {"size": len(payload[name]), "sha256": digest(payload[name])}
                      for name in PAYLOAD}}


def checksum_lines(payload, manifest_data):
    return "".join(f"{digest(data)}  {name}\n" for name, data in
                   [(name, payload[name]) for name in PAYLOAD] + [(MANIFEST, manifest_data)]).encode("ascii")


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def build(archive, sha_file, inputs, source, run, version, expected_binary):
    need(re.fullmatch(r"[A-Za-z0-9._-]{1,128}\.zip", archive.name) and set(inputs) == set(PAYLOAD),
         "invalid output name or package input set")
    need(not archive.exists() and not archive.is_symlink()
         and not sha_file.exists() and not sha_file.is_symlink()
         and archive.resolve() != sha_file.resolve(), "output already exists")
    payload = {name: read_bounded(inputs[name], LIMITS[name]) for name in PAYLOAD}
    m = encode(manifest(payload, source, run, version, expected_binary))
    sums = checksum_lines(payload, m)
    entries = {**payload, MANIFEST: m, SUMS: sums}
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=False) as z:
        for name in (*PAYLOAD, MANIFEST, SUMS):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, entries[name], compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    raw = read_bounded(archive, ARCHIVE_LIMIT)
    sha = digest(raw)
    write_new(sha_file, (f"{sha}  {archive.name}\n").encode("ascii"))
    return sha


def verify(archive, expected_sha, source, run, version, expected_binary, extract=None):
    need(isinstance(expected_sha, str) and HEX64.fullmatch(expected_sha), "invalid archive SHA")
    raw = read_bounded(archive, ARCHIVE_LIMIT)
    need(digest(raw) == expected_sha, "archive SHA mismatch")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members = z.infolist()
        need(len(members) == len(LIMITS) and {i.filename for i in members} == set(LIMITS)
             and not z.comment, "unexpected ZIP members")
        entries = {}
        for i in members:
            need(not i.is_dir() and i.create_system == 3
                 and stat.S_IFMT(i.external_attr >> 16) == stat.S_IFREG
                 and not i.flag_bits & 1 and i.compress_type == zipfile.ZIP_DEFLATED
                 and not i.extra and not i.comment and 0 < i.file_size <= LIMITS[i.filename],
                 "invalid archive member")
            with z.open(i) as f:
                data = f.read(LIMITS[i.filename] + 1)
            need(len(data) == i.file_size, "invalid member length")
            entries[i.filename] = data  # includes ZIP CRC validation
    payload = {name: entries[name] for name in PAYLOAD}
    expected = manifest(payload, source, run, version, expected_binary)
    actual = parse_unique(entries[MANIFEST])
    need(isinstance(actual, dict) and type(actual.get("schema")) is int and actual == expected
         and entries[MANIFEST] == encode(expected)
         and entries[SUMS] == checksum_lines(payload, entries[MANIFEST]), "runtime manifest or checksums differ")
    if extract is not None:
        need(not extract.exists() and not extract.is_symlink(), "extraction destination already exists")
        extract.mkdir()
        for name in (*PAYLOAD, MANIFEST, SUMS):
            dest = extract / name
            write_new(dest, entries[name])
            need(read_bounded(dest, LIMITS[name]) == entries[name], "extracted bytes differ")
    return {"schema": 1, "result": "verified-extracted" if extract is not None else "verified",
            "source_sha": source, "ci_run_id": run, "version": version, "archive_sha256": expected_sha,
            "archive_bytes": len(raw), "binary_sha256": expected_binary, "payload_files": len(PAYLOAD),
            "regular_files": len(LIMITS), "runtime_python_files": 0, "scope": SCOPE}


def bind_pilot(verification_data, pilot_data, source, run, version, expected_binary, expected_archive):
    v = parse_unique(verification_data)
    p = parse_unique(pilot_data)
    identity(source, run, version, expected_binary)
    need(isinstance(expected_archive, str) and HEX64.fullmatch(expected_archive), "invalid archive SHA")
    need(isinstance(v, dict) and isinstance(p, dict) and type(v["schema"]) is int and v["schema"] == 1 and v["result"] == "verified-extracted"
         and v["source_sha"] == source and v["ci_run_id"] == run and v["version"] == version
         and v["archive_sha256"] == expected_archive and v["binary_sha256"] == expected_binary
         and type(v["regular_files"]) is int and v["regular_files"] == len(LIMITS)
         and type(v["runtime_python_files"]) is int and v["runtime_python_files"] == 0, "wrong extraction proof")
    need(p["result"] == "pass" and p["source_sha"] == source and p["version"] == version
         and p["binary_sha256"] == expected_binary and p["os"] == "windows"
         and p["hardware"]["architecture"] == "x86_64" and p["hardware"]["inference_build"] is True
         and p["hardware"]["gpu_offload_supported"] is False and p["weights_verified"] is True
         and p["cpu_placement"] is True and p["explicit_gpu_rejected"] is True and p["ui_http"] is True
         and type(p["chat_tokens"]) is int and p["chat_tokens"] > 0
         and type(p["embedding_dimensions"]) is int and p["embedding_dimensions"] == 384, "wrong native CPU inference proof")
    return {**v, "result": "native-cpu-portable-candidate-pass", "pilot_report_sha256": digest(pilot_data),
            "chat_tokens": p["chat_tokens"], "embedding_dimensions": p["embedding_dimensions"],
            "gpu_offload_supported": False,
            "scope": SCOPE + "; actual extracted CPU inference, not installer/GPU/production acceptance"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    for action in ("build", "verify", "bind-pilot"):
        q = modes.add_parser(action)
        for name in ("source-sha", "ci-run-id", "version", "binary-sha"):
            q.add_argument("--" + name, required=True)
        if action in ("build", "verify"):
            q.add_argument("--archive", type=Path, required=True)
        if action == "build":
            for name in ("binary", "readme", "notice", "windows-notice", "sha-file"):
                q.add_argument("--" + name, type=Path, required=True)
        else:
            q.add_argument("--archive-sha", required=True)
            q.add_argument("--receipt", type=Path, required=True)
        if action == "verify":
            q.add_argument("--extract", type=Path)
        if action == "bind-pilot":
            q.add_argument("--verification", type=Path, required=True)
            q.add_argument("--pilot-report", type=Path, required=True)
    a = parser.parse_args()
    core = (a.source_sha, a.ci_run_id, a.version, a.binary_sha)
    if a.action == "build":
        sha = build(a.archive, a.sha_file, dict(zip(PAYLOAD, (a.binary, a.readme, a.notice, a.windows_notice))), *core)
        print(sha)
    elif a.action == "verify":
        need(not a.receipt.exists() and not a.receipt.is_symlink(), "receipt already exists")
        data = verify(a.archive, a.archive_sha, *core, extract=a.extract)
        write_new(a.receipt, encode(data))
        print(data["result"])
    else:
        data = bind_pilot(read_bounded(a.verification, 16384), read_bounded(a.pilot_report, 128*1024), *core, a.archive_sha)
        write_new(a.receipt, encode(data))
        print(data["result"])


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        raise SystemExit("Native Windows runtime packaging/verification rejected: " + str(exc)) from None
    except (OSError, TypeError, KeyError, AttributeError, zipfile.BadZipFile, struct.error) as exc:
        raise SystemExit("Native Windows runtime packaging/verification rejected: " + type(exc).__name__) from None
