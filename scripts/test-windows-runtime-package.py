"""Offline packaging controls. Synthetic PE bytes are not a Windows runtime."""
import io
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import tempfile
import unittest
from types import SimpleNamespace
import zipfile

m = runpy.run_path(str(Path(__file__).with_name("windows-runtime-package.py")))


def fake_pe():
    b = bytearray(512)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 60, 128)
    b[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", b, 132, 0x8664, 1, 0, 0, 0, 112, 2)
    struct.pack_into("<H", b, 152, 0x20B)
    struct.pack_into("<H", b, 152+68, 3)
    return bytes(b)


class RuntimePackageControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs = {}
        for name, data in zip(m["PAYLOAD"], (fake_pe(), b"portable readme\n", b"notices\n", b"native notices\n")):
            p = self.root / name
            p.write_bytes(data)
            self.inputs[name] = p
        self.pin = m["digest"](fake_pe())
        self.identity = ("a"*40, "1234", "0.3.2", self.pin)
        self.archive = self.root / "candidate.zip"
        self.checksum = self.root / "candidate.zip.sha256"
        self.sha = m["build"](self.archive, self.checksum, self.inputs, *self.identity)

    def test_deterministic_exact_runtime_archive(self):
        other = self.root / "other.zip"
        self.assertEqual(m["build"](other, self.root / "other.zip.sha256", self.inputs, *self.identity), self.sha)
        self.assertEqual(self.archive.read_bytes(), other.read_bytes())
        dest = self.root / "BurnCloud x64 新模型"
        receipt = m["verify"](self.archive, self.sha, *self.identity, extract=dest)
        self.assertEqual(receipt["result"], "verified-extracted")
        self.assertEqual(receipt["regular_files"], 6)
        self.assertEqual(receipt["runtime_python_files"], 0)
        self.assertEqual(set(p.name for p in dest.iterdir()), set(m["LIMITS"]))
        self.assertEqual((dest/"burncloud.exe").read_bytes(), fake_pe())
        with self.assertRaises(ValueError):
            m["verify"](self.archive, self.sha, *self.identity, extract=dest)
        with self.assertRaises(ValueError):
            m["build"](self.archive, self.checksum, self.inputs, *self.identity)

    def test_minimal_package_budget_rejects_oversized_payload(self):
        self.assertEqual(m["ARCHIVE_LIMIT"], 12 * 1024**2)
        self.assertEqual(m["LIMITS"]["burncloud.exe"], 32 * 1024**2)
        with self.inputs["burncloud.exe"].open("r+b") as f:
            f.truncate(m["LIMITS"]["burncloud.exe"] + 1)
        with self.assertRaises(ValueError):
            m["build"](self.root / "oversized.zip", self.root / "oversized.sha", self.inputs, *self.identity)
        with self.archive.open("r+b") as f:
            f.truncate(m["ARCHIVE_LIMIT"] + 1)
        with self.assertRaises(ValueError):
            m["verify"](self.archive, self.sha, *self.identity)

    def test_rejects_wrong_exact_identity_and_invalid_pe(self):
        for args in (("b"*40, "1234", "0.3.2", self.pin),
                     ("a"*40, "1235", "0.3.2", self.pin),
                     ("a"*40, "1234", "0.3.1", self.pin),
                     ("a"*40, "1234", "0.3.2", "0"*64)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                m["verify"](self.archive, self.sha, *args)
        with self.assertRaises(ValueError):m["verify"](self.archive, "0"*64, *self.identity)
        for offset, value in ((132,0x14c),(132,0xAA64),(150,0x2002),(152,0x10b),(220,1)):
            b=bytearray(fake_pe());struct.pack_into("<H",b,offset,value)
            with self.subTest(offset=offset,value=value),self.assertRaises(ValueError):m["pe_x64"](bytes(b))
        with self.assertRaises(ValueError):m["pe_x64"](b"ELF"+b"\0"*500)

    def rewritten(self, change):
        with zipfile.ZipFile(self.archive) as z:
            pairs = [(i.filename,z.read(i)) for i in z.infolist()]
        dest = self.root / "malicious.zip"
        dest.unlink(missing_ok=True)
        with zipfile.ZipFile(dest,"x") as z:
            for name,data,mode in change(pairs):
                info=zipfile.ZipInfo(name);info.create_system=3;info.external_attr=mode<<16;info.compress_type=zipfile.ZIP_DEFLATED
                z.writestr(info,data)
        return dest,m["digest"](dest.read_bytes())

    def test_zip_and_payload_negative_controls(self):
        reg=stat.S_IFREG|0o644
        cases=[
            lambda p:[(n,d,reg) for n,d in p]+[("../escape",b"x",reg)],
            lambda p:[(n,d,reg) for n,d in p]+[("BurnCloud.exe",b"x",reg)],
            lambda p:[(n,d,reg) for n,d in p]+[("runtime.py",b"x",reg)],
            lambda p:[(n,d,(stat.S_IFLNK|0o777) if n=="README.txt" else reg) for n,d in p],
            lambda p:[(n,b"changed" if n=="README.txt" else d,reg) for n,d in p],
            lambda p:[(n,d.replace(b'"schema": 1',b'"schema": 1, "schema": 1') if n=="runtime-manifest.json" else d,reg) for n,d in p],
            lambda p:[(n,d,reg) for n,d in p if n!="WINDOWS-THIRD-PARTY-NOTICES.txt"],
        ]
        for i,change in enumerate(cases):
            with self.subTest(case=i):
                path,sha=self.rewritten(change)
                with self.assertRaises(ValueError): m["verify"](path,sha,*self.identity)
        self.assertFalse((self.root.parent/"escape").exists())

    def test_separate_windows_timestamp_views_without_weakening_identity(self):
        def snapshot(**changes):
            values = dict(st_dev=1, st_ino=24, st_size=512, st_mode=stat.S_IFREG | 0o600,
                          st_nlink=1, st_file_attributes=0, st_mtime_ns=150, st_ctime_ns=100,
                          st_birthtime_ns=100)
            values.update(changes)
            return SimpleNamespace(**values)
        path = snapshot()
        descriptor = snapshot(st_ctime_ns=160)
        check = m["stable_read_metadata"]
        check(path, descriptor, descriptor, path, windows=True)
        with self.assertRaises(ValueError):
            check(path, descriptor, descriptor, path, windows=False)
        for view, replacement in (
            (0, snapshot(st_ino=0)), (1, snapshot(st_ino=25)), (2, snapshot(st_size=513)),
            (2, snapshot(st_nlink=2)), (3, snapshot(st_file_attributes=0x400)),
            (2, snapshot(st_ctime_ns=161)), (3, snapshot(st_ctime_ns=101)),
            (1, snapshot(st_mtime_ns=151)), (2, snapshot(st_birthtime_ns=101)),
        ):
            views = [path, descriptor, descriptor, path]
            views[view] = replacement
            with self.subTest(view=view, replacement=vars(replacement)), self.assertRaises(ValueError):
                check(*views, windows=True)

    def test_rejects_hardlinked_inputs(self):
        link=self.root/"hardlinked.exe";os.link(self.inputs["burncloud.exe"],link)
        with self.assertRaises(ValueError):
            m["build"](self.root/"new.zip",self.root/"new.sha256",self.inputs,*self.identity)

    def test_staged_copy_of_cargo_hardlink_is_independent_and_identical(self):
        import shutil
        linked = self.root / "cargo-deps.exe"
        os.link(self.inputs["burncloud.exe"], linked)
        self.assertGreater(os.lstat(self.inputs["burncloud.exe"]).st_nlink, 1)
        staged = self.root / "stage"
        staged.mkdir()
        binary = staged / "burncloud.exe"
        shutil.copyfile(self.inputs["burncloud.exe"], binary)
        self.assertEqual(os.lstat(binary).st_nlink, 1)
        self.assertEqual(m["digest"](binary.read_bytes()), self.pin)
        inputs = dict(self.inputs, **{"burncloud.exe": binary})
        result = m["build"](self.root/"staged.zip", self.root/"staged.zip.sha256", inputs, *self.identity)
        self.assertEqual(result, self.sha)
        self.assertEqual(m["verify"](self.root/"staged.zip", result, *self.identity)["result"], "verified")

    def test_bind_only_exact_successful_extracted_cpu_pilot(self):
        v=m["verify"](self.archive,self.sha,*self.identity,extract=self.root/"extracted")
        p={"result":"pass","source_sha":self.identity[0],"version":"0.3.2","binary_sha256":self.pin,"os":"windows",
           "hardware":{"architecture":"x86_64","inference_build":True,"gpu_offload_supported":False},
           "weights_verified":True,"cpu_placement":True,"explicit_gpu_rejected":True,"ui_http":True,"chat_tokens":12,"embedding_dimensions":384}
        r=m["bind_pilot"](m["encode"](v),m["encode"](p),*self.identity,self.sha)
        self.assertEqual(r["result"],"native-cpu-portable-candidate-pass")
        self.assertFalse(r["gpu_offload_supported"])
        for bad in ({**p,"source_sha":"b"*40},{**p,"embedding_dimensions":384.0},{**p,"chat_tokens":True},
                    {**p,"hardware":{**p["hardware"],"gpu_offload_supported":True}},{**p,"weights_verified":1}):
            with self.assertRaises(ValueError):
                m["bind_pilot"](m["encode"](v),m["encode"](bad),*self.identity,self.sha)
        with self.assertRaises(ValueError):
            m["bind_pilot"](m["encode"]({**v,"result":"verified"}),m["encode"](p),*self.identity,self.sha)


if __name__=="__main__":
    unittest.main(verbosity=2)
