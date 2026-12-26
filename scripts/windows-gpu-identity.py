#!/usr/bin/env python3
"""Read-only native Windows CUDA UUID/LUID identity for an authorized test device.

No model load, CUDA context creation, driver installation or inference claim.
The device is explicitly selected by its physical NVIDIA UUID. Only that
device's identity is returned; the caller must correlate WDDM instance names.
"""
import argparse
import ctypes
import hashlib
import json
import re
import struct
import sys
import uuid

GPU_UUID = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def luid_parts(raw):
    require(type(raw) is bytes and len(raw) == 8, "invalid CUDA LUID length")
    low, high = struct.unpack("<II", raw)
    require(high != 0 or low != 0, "zero CUDA LUID")
    return {"high": high, "low": low, "wddm_luid": f"luid_0x{high:08x}_0x{low:08x}"}


def select_device(driver, expected_uuid):
    require(isinstance(expected_uuid, str) and GPU_UUID.fullmatch(expected_uuid),
            "explicit physical GPU UUID required")
    count = driver.count()
    require(type(count) is int and 1 <= count <= 64, "invalid CUDA device count")
    matches = []
    for ordinal in range(count):
        handle = driver.device(ordinal)
        raw = driver.uuid(handle)
        require(type(raw) is bytes and len(raw) == 16, "invalid CUDA UUID bytes")
        actual = "GPU-" + str(uuid.UUID(bytes=raw))
        if actual.lower() == expected_uuid.lower():
            matches.append((ordinal, handle))
    require(len(matches) == 1, "selected CUDA UUID missing or ambiguous")
    ordinal, handle = matches[0]
    raw_luid, mask = driver.luid(handle)
    require(type(mask) is int and mask > 0 and mask <= 0xffffffff and mask & (mask - 1) == 0,
            "selected CUDA device node mask is unavailable or ambiguous")
    major, minor = driver.compute_capability(handle)
    require((major, minor) == (8, 6), "expected RTX3060-class native SM86")
    return {
        "scope": "read-only selected CUDA driver identity; no GPU inference evidence",
        "uuid_sha256": hashlib.sha256(expected_uuid.lower().encode("ascii")).hexdigest(),
        "cuda_ordinal": ordinal,
        "compute_capability": f"{major}.{minor}",
        "device_node_mask": mask,
        **luid_parts(raw_luid),
    }


class CudaDriver:
    """NVIDIA CUDA driver API from the installed Windows System32 DLL only."""
    def __init__(self):
        require(sys.platform == "win32", "native Windows required")
        dll = ctypes.WinDLL("nvcuda.dll", winmode=0x800)
        self.dll = dll
        I, U = ctypes.c_int, ctypes.c_uint
        ptr = ctypes.POINTER
        self._init = self.bind("cuInit", [U])
        self._count = self.bind("cuDeviceGetCount", [ptr(I)])
        self._device = self.bind("cuDeviceGet", [ptr(I), I])
        self._uuid = self.bind("cuDeviceGetUuid_v2", [ctypes.c_void_p, I])
        self._luid = self.bind("cuDeviceGetLuid", [ctypes.c_void_p, ptr(U), I])
        self._attr = self.bind("cuDeviceGetAttribute", [ptr(I), I, I])
        self._init(0)

    def bind(self, name, argtypes):
        f = getattr(self.dll, name)
        f.argtypes, f.restype = argtypes, ctypes.c_int
        def checked(*args):
            result = f(*args)
            require(result == 0, f"{name} failed: CUDA status {result}")
        return checked

    def count(self):
        value = ctypes.c_int()
        self._count(ctypes.byref(value))
        return value.value

    def device(self, ordinal):
        value = ctypes.c_int()
        self._device(ctypes.byref(value), ordinal)
        return value.value

    def uuid(self, device):
        value = (ctypes.c_ubyte * 16)()
        self._uuid(value, device)
        return bytes(value)

    def luid(self, device):
        value = (ctypes.c_ubyte * 8)()
        mask = ctypes.c_uint()
        self._luid(value, ctypes.byref(mask), device)
        return bytes(value), mask.value

    def compute_capability(self, device):
        # CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR / MINOR in cuda.h.
        values = []
        for attribute in (75, 76):
            value = ctypes.c_int()
            self._attr(ctypes.byref(value), attribute, device)
            values.append(value.value)
        return tuple(values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gpu-uuid", required=True)
    parser.add_argument("--authorized-nonproduction", action="store_true", required=True)
    args = parser.parse_args()
    require(args.authorized_nonproduction and GPU_UUID.fullmatch(args.gpu_uuid),
            "explicit authorized test device required")
    print(json.dumps(select_device(CudaDriver(), args.gpu_uuid), indent=2))


if __name__ == "__main__":
    main()
