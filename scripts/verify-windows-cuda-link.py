#!/usr/bin/env python3
"""Verify static evidence of native Windows CUDA 13.0.2 hybrid loader linkage.

The official pinned cuda.lib and cudart.lib are loader archives, not ordinary
DLL import libraries. This gate uses exact digest, final PE and linker map
evidence. It never executes the candidate or claims that a driver loaded.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

CUDA_LIB_SHA = "3011a59b772ae7716e1f03100765e8bc23ddaba704d53120a058ee7e7503583e"
CUDART_LIB_SHA = "56f5a2620f8995eef5f149f3c378b221f6717fd0840676f95bbed05b22b0f9bb"
DRIVER_OBJ = "cuda_driverloader_generated_cuda_driverloader_cuda.obj"
RUNTIME_OBJ = "generated_cuda_runtime_api_loader.obj"
REGISTER_OBJ = "cuda_runtime_api_private_entrypoints.obj"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_pe(pe):
    require(len(pe) >= 64 and pe[:2] == b"MZ", "expected Windows MZ executable")
    offset = struct.unpack_from("<I", pe, 0x3c)[0]
    require(64 <= offset <= len(pe) - 26 and pe[offset:offset + 4] == b"PE\0\0",
            "invalid PE header")
    require(struct.unpack_from("<H", pe, offset + 4)[0] == 0x8664
            and struct.unpack_from("<H", pe, offset + 24)[0] == 0x20b,
            "expected native x64 PE32+")
    lower = pe.lower()
    for marker in (b"nvcuda.dll", b"nvcudart_hybrid64.dll", b"cugetprocaddress"):
        require(marker in lower, "missing hybrid loader marker in final executable: "
                + marker.decode("ascii"))


def verify_map(text):
    # Real MSVC MAP public-symbol entries have segment:offset, public symbol,
    # RVA+base, then optional flags and the contributing library/object.
    # Do not accept a DLL name in a header, comment, or arbitrary text.
    entries = re.compile(r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8,16}\s+(\S+)\s+"
                         r"[0-9A-Fa-f]{8,16}\s+(.+)$")
    categories = (
        ("driver", {"cuDeviceGet", "cuInit", "cuDeviceGetAttribute", "cuGetProcAddress"}, DRIVER_OBJ),
        ("runtime", {"cudaFree", "cudaGetDeviceCount", "cudaMalloc"}, RUNTIME_OBJ),
        ("fatbinary_registration", {"__cudaRegisterFatBinary"}, REGISTER_OBJ),
    )
    matches = {label: set() for label, _, _ in categories}
    for line in text.splitlines():
        m = entries.fullmatch(line)
        if not m:
            continue
        symbol, origin = m.groups()
        for label, symbols, member in categories:
            if symbol in symbols and re.search(r"(?i)(?:^|[:/\\\s])" + re.escape(member) + r"\s*$", origin):
                matches[label].add(symbol)
    for label, symbols in matches.items():
        require(symbols, "missing actual linked CUDA object/symbol in final MAP: " + label)
    return {label: sorted(symbols) for label, symbols in matches.items()}


def verify(binary, linker_map, toolkit):
    cuda = toolkit / "lib/x64/cuda.lib"
    cudart = toolkit / "lib/x64/cudart.lib"
    require(sha(cuda) == CUDA_LIB_SHA and sha(cudart) == CUDART_LIB_SHA,
            "official pinned CUDA hybrid loader library digest mismatch")
    require(binary.is_file() and linker_map.is_file(), "missing final PE or linker map")
    require(0 < linker_map.stat().st_size <= 128 * 1024**2,
            "missing or unreasonably large linker map")
    pe = binary.read_bytes()
    verify_pe(pe)
    linked = verify_map(linker_map.read_text(encoding="utf-8", errors="replace"))
    return {
        "result": "static-evidence-pass",
        "scope": "native PE hybrid loader linkage only; actual runtime driver loading and GPU inference NOT TESTED",
        "binary_sha256": hashlib.sha256(pe).hexdigest(),
        "linker_map_sha256": sha(linker_map),
        "cuda_lib_sha256": CUDA_LIB_SHA,
        "cudart_lib_sha256": CUDART_LIB_SHA,
        "linked_loader_symbols": linked,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "linker-map", "toolkit"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(verify(a.binary, a.linker_map, a.toolkit), indent=2))
