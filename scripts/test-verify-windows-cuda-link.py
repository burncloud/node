#!/usr/bin/env python3
"""Offline fake PE/MAP controls only; no CUDA tool or executable is run."""
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

M = runpy.run_path(str(Path(__file__).with_name("verify-windows-cuda-link.py")))
MAP = """ 0001:00001000       cuDeviceGet    0000000140002000 f   cuda:cuda_driverloader_generated_cuda_driverloader_cuda.obj
 0001:00002000       cudaMalloc    0000000140003000 f   cudart:generated_cuda_runtime_api_loader.obj
 0001:00003000       __cudaRegisterFatBinary    0000000140004000 f   cudart:cuda_runtime_api_private_entrypoints.obj
"""


def pe():
    b = bytearray(128)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 0x3c, 64)
    b[64:68] = b"PE\0\0"
    struct.pack_into("<H", b, 68, 0x8664)
    struct.pack_into("<H", b, 88, 0x20b)
    return bytes(b) + b"nvcuda.dll\0nvcudart_hybrid64.dll\0cuGetProcAddress\0"


class LinkTests(unittest.TestCase):
    def test_positive(self):
        M["verify_pe"](pe())
        self.assertEqual(M["verify_map"](MAP)["runtime"], ["cudaMalloc"])

    def test_no_driver_marker(self):
        with self.assertRaises(ValueError):
            M["verify_pe"](pe().replace(b"nvcuda.dll", b"notdrv.dll"))

    def test_no_hybrid_marker(self):
        with self.assertRaises(ValueError):
            M["verify_pe"](pe().replace(b"nvcudart_hybrid64.dll", b"irrelevant.dll"))

    def test_wrong_pe_arch(self):
        b = bytearray(pe())
        struct.pack_into("<H", b, 68, 0x14c)
        with self.assertRaises(ValueError): M["verify_pe"](bytes(b))

    def test_text_header_not_pe(self):
        with self.assertRaises(ValueError): M["verify_pe"](b"MZ nvcuda.dll")

    def test_missing_runtime_object(self):
        with self.assertRaises(ValueError):
            M["verify_map"](MAP.replace("generated_cuda_runtime_api_loader.obj", "not-loader.obj"))

    def test_symbol_only_not_linked(self):
        with self.assertRaises(ValueError):
            M["verify_map"](MAP.replace(" 0001:00001000", "header says"))

    def test_wrong_symbol_same_object(self):
        with self.assertRaises(ValueError):
            M["verify_map"](MAP.replace("cuDeviceGet    ", "nonCUDA    "))

    def test_missing_registration(self):
        with self.assertRaises(ValueError):
            M["verify_map"](MAP.splitlines()[0] + "\n" + MAP.splitlines()[1])

    def test_unpinned_library_bytes_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib/x64"
            lib.mkdir(parents=True)
            for name in ("cuda.lib", "cudart.lib"):
                (lib / name).write_bytes(b"fake")
            binary, map_path = root / "test.exe", root / "test.map"
            binary.write_bytes(pe())
            map_path.write_text(MAP)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                M["verify"](binary, map_path, root)

    def test_full_path_map_origin(self):
        self.assertEqual(M["verify_map"](MAP.replace("cuda:cuda_driver", "C:\\toolkit\\cuda.lib:cuda_driver"))["driver"],
                         ["cuDeviceGet"])


if __name__ == "__main__":
    unittest.main()
