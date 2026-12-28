"""Isolated Windows OS probe, not a BurnCloud model or launch test."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile

if sys.platform != "win32":
    raise SystemExit("native Windows required")
source = Path(__file__).with_name("test-router-worker.py").resolve()
probe = runpy.run_path(str(source))["windows_open_for_write"]
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
create = kernel.CreateFileW
create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
create.restype = wintypes.HANDLE
close = kernel.CloseHandle
close.argtypes = [wintypes.HANDLE]
close.restype = wintypes.BOOL
receipt = {"source_sha":os.environ["GITHUB_SHA"],"run_id":os.environ["GITHUB_RUN_ID"],
           "exact_helper_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),
           "scope":"synthetic OS sharing only; no Rust build or GPU inference"}
with tempfile.TemporaryDirectory(prefix="worker-raw-hold-") as tmp:
    p = Path(tmp)/"model.gguf"; alt = p.with_suffix(".rename")
    original = b"synthetic fixture only"
    p.write_bytes(original)
    probe(p)
    assert p.read_bytes()==original
    held = create(str(p),0x80000000,1,None,3,0x00200000,None)
    if held==ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        try:
            with p.open("r+b"):
                pass
        except OSError as e:
            receipt["old_crt"]={"errno":e.errno,"winerror":getattr(e,"winerror",None)}
        else:
            raise AssertionError("old CRT write unexpectedly permitted")
        errors={}
        for name,op in (("write",lambda:probe(p)),("rename",lambda:os.replace(p,alt)),("delete",p.unlink)):
            try: op()
            except OSError as e:
                assert e.winerror==32,(name,e.errno,e.winerror)
                errors[name]=e.winerror
            else: raise AssertionError("held operation allowed: "+name)
        assert p.read_bytes()==original and not alt.exists()
    finally:
        assert close(held)
    probe(p)
    os.replace(p,alt); os.replace(alt,p)
    assert p.read_bytes()==original
    p.unlink()
    assert not p.exists()
    receipt.update({"raw_errors":errors,"after_release_write_rename_delete":True,
                    "unchanged_fixture":True,"passed":True})
Path(os.environ["RUNNER_TEMP"],"raw-held-error-proof.json").write_text(json.dumps(receipt,indent=2))
print(json.dumps(receipt,indent=2))
