#!/usr/bin/env python3
"""Mock driver identity controls: not actual CUDA/Windows/GPU execution."""
from pathlib import Path
import runpy
import struct
import unittest
import uuid

M = runpy.run_path(str(Path(__file__).with_name("windows-gpu-identity.py")))
SELECTED = "GPU-12345678-1234-5678-9abc-def012345678"
OTHER = "GPU-87654321-4321-8765-9abc-def012345678"


class FakeDriver:
    def __init__(self):
        self.uuids = [OTHER, SELECTED]
        self.mask = 1
        self.luid_bytes = struct.pack("<II", 0x01234567, 0x89abcdef)
        self.cc = (8, 6)
        self.luid_calls = []

    def count(self): return len(self.uuids)
    def device(self, ordinal): return ordinal + 10
    def uuid(self, device): return uuid.UUID(self.uuids[device - 10][4:]).bytes
    def luid(self, device):
        self.luid_calls.append(device)
        return self.luid_bytes, self.mask
    def compute_capability(self, device): return self.cc


class IdentityCases(unittest.TestCase):
    def test_selected_only(self):
        d = FakeDriver()
        j = M["select_device"](d, SELECTED)
        self.assertEqual(d.luid_calls, [11])
        self.assertEqual(j["cuda_ordinal"], 1)
        self.assertEqual(j["wddm_luid"], "luid_0x89abcdef_0x01234567")
        self.assertNotIn(SELECTED.lower(), str(j).lower())
        self.assertNotIn(OTHER.lower(), str(j).lower())

    def test_case_insensitive_uuid(self):
        j = M["select_device"](FakeDriver(), SELECTED.upper())
        self.assertEqual(j["cuda_ordinal"], 1)

    def test_invalid_uuid_and_missing(self):
        for x in ("0", "MIG-12345678-1234-5678-9abc-def012345678", "GPU-" + "0"*36,
                  "GPU-00000000-0000-0000-0000-000000000001"):
            with self.subTest(x=x), self.assertRaises(ValueError):
                M["select_device"](FakeDriver(), x)

    def test_duplicate_selected(self):
        d = FakeDriver(); d.uuids = [SELECTED, SELECTED]
        with self.assertRaises(ValueError): M["select_device"](d, SELECTED)
        self.assertEqual(d.luid_calls, [])

    def test_bad_mask(self):
        for mask in (0, 3, -1, 2**32, True):
            d = FakeDriver(); d.mask = mask
            with self.subTest(mask=mask), self.assertRaises(ValueError):
                M["select_device"](d, SELECTED)

    def test_zero_wrong_length_luid(self):
        for raw in (bytes(8), bytes(7), bytes(9)):
            d = FakeDriver(); d.luid_bytes = raw
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                M["select_device"](d, SELECTED)

    def test_wrong_arch(self):
        d = FakeDriver();d.cc = (8, 9)
        with self.assertRaises(ValueError): M["select_device"](d, SELECTED)

    @unittest.skipIf(M["sys"].platform == "win32", "not a live driver test")
    def test_refuses_non_windows(self):
        with self.assertRaises(ValueError): M["CudaDriver"]()


if __name__ == "__main__":
    unittest.main()
