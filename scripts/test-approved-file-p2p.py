#!/usr/bin/env python3
"""D08 exact approved repository file, real isolated loopback source/receiver.

No upstream requests, model or executable installation, private ticket reads,
or actual geographic/WAN claim. Only fresh test-owned temporary directories.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ID = "node-engine-manifest-b13799"
NAME = "llama-b13799.json"
SIZE = 52367
PIN = "fa8e652b3b2f0adb95a7a0165b4762cc1cc69f9216515c8ac3d51834468c6a53"
COMMIT = "8564e4f1dc2d5f50eb291c415ab91634634cc8b0"


def need(ok, message):
    if not ok: raise ValueError(message)


def sha(path):
    with path.open("rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()


def env(root):
    keep=("SystemRoot","WINDIR","PATH","TEMP","TMP","COMSPEC","PATHEXT","ProgramFiles",
          "ProgramFiles(x86)","OS","SystemDrive","PROGRAMDATA","ALLUSERSPROFILE",
          "USERNAME","USERDOMAIN","COMPUTERNAME","HOMEDRIVE","HOMEPATH")
    e={k:os.environ[k] for k in keep if k in os.environ}
    e.update(HOME=str(root),USERPROFILE=str(root),APPDATA=str(root/"roaming"),
             LOCALAPPDATA=str(root/"local"),BURNCLOUD_MODELS=str(root/"models"),
             BURNCLOUD_REGISTRY="off",BURNCLOUD_LLAMA_ENGINE_DIR="off",
             BURNCLOUD_P2P="receive-direct",BURNCLOUD_HOST="127.0.0.1:0",
             BURNCLOUD_P2P_UPLOAD_BPS=str(1048576),TOKIO_WORKER_THREADS="2")
    return e


def run(binary, original, candidate, output):
    m=json.loads(candidate.read_text(encoding="utf-8"))
    need(sha(binary)==m["binary_sha256"],"candidate binary pin failed")
    need(original.stat().st_size==SIZE and sha(original)==PIN,"fixed public source bytes differ")
    with tempfile.TemporaryDirectory(prefix="bc-approved-file-") as td:
        root=Path(td).resolve()
        e=env(root); src=root/NAME;shutil.copyfile(original,src)
        base=[str(binary),"artifact"]
        def cmd(args, okay=True):
            p=subprocess.run(base+args,env=e,cwd=root,stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            need((p.returncode==0) is okay,"approved file command outcome differs")
            need(b"burncloud1_" not in p.stdout+p.stderr,"capability appeared in CLI output")
            return json.loads(p.stdout) if okay else None
        identity=cmd(["show","--id",ID])
        need(identity["commit"]==COMMIT and identity["path"]=="engines/"+NAME and
             identity["bytes"]==SIZE and identity["sha256"]==PIN and
             identity["execution_allowed"] is False,"approved identity mismatch")
        need(cmd(["verify","--id",ID,"--file",str(src)])["verified"] is True,"source file verification failed")
        # The first edition admits this exact single file only; arbitrary
        # repository, snapshot, LFS pointer and traversal cannot be selected.
        for invalid in ("../../etc/passwd","repository-snapshot","other-file"):
            cmd(["show","--id",invalid],False)
        cmd(["verify","--id",ID,"--file",str(root/"subdirectory"/".."/NAME)],False)
        cmd(["verify","--id",ID,"--file",NAME],False)
        bad=root/"wrong.json";b=bytearray(src.read_bytes());b[-1]^=1;bad.write_bytes(b)
        converted=root/"crlf-converted.json";converted.write_bytes(src.read_bytes().replace(b"\n",b"\r\n"))
        need(converted.stat().st_size!=SIZE and sha(converted)!=PIN,"newline conversion fixture did not change exact bytes")
        lfs=root/"pointer";lfs.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:"+"0"*64+"\nsize 52367\n")
        html=root/"error.html";html.write_text("<html>upstream unavailable</html>")
        seed=["seed-once","--id",ID,"--bind-ip","127.0.0.1","--seconds","60","--min-ready-seconds","15"]
        for i,f in enumerate((bad,converted,lfs,html,root/"missing-original.json")):
            cmd(["verify","--id",ID,"--file",str(f)],False)
            wrong=root/("bad-work-"+str(i))
            cmd(seed+["--file",str(f),"--work-dir",str(wrong)],False)
            need(not (wrong/"ticket.private").exists(),"wrong content issued a capability")
        work=root/"owned-source"
        out=root/"source.stdout";err=root/"source.stderr";cache=root/"receiver-cache"
        with out.open("wb") as o,err.open("wb") as x:
            p=subprocess.Popen(base+seed+["--file",str(src),"--work-dir",str(work)],
                               env=e,cwd=root,stdin=subprocess.DEVNULL,stdout=o,stderr=x)
        try:
            deadline=time.monotonic()+20; ready=None
            ticket=work/"ticket.private"
            while time.monotonic()<deadline:
                need(p.poll() is None,"owned source exited before readiness")
                try:
                    for line in out.read_text(encoding="utf-8").splitlines():
                        v=json.loads(line)
                        if v.get("seed_ready") is True:ready=v
                except (OSError,json.JSONDecodeError):pass
                if ready is not None and ticket.is_file():break
                time.sleep(.1)
            need(ready is not None and ready["relay_only"] is False and
                 ready["ticket_count"]==1 and ready["archives"]==[{"digest":"sha256:"+PIN,"bytes":SIZE}]
                 and ready["remaining_lease_ms"]>=15000,"wrong/missing approved source readiness")
            # Opaque, test-owned ticket passed by path; not opened or returned by harness.
            fetch=["peer-fetch","--id",ID,"--ticket-file",str(ticket),"--cache-dir",str(cache)]
            first=cmd(fetch)
            path=cache/"archives"/NAME
            need(first["verified"] is True and first["identity"]==identity and
                 first["peer_bytes"]==SIZE and first["direct_bytes"]==SIZE and
                 first["origin_bytes"]==first["relay_bytes"]==first["unknown_bytes"]==first["reused_bytes"]==0 and
                 path.stat().st_size==SIZE and sha(path)==PIN,"actual direct approved-file receipt failed")
            second=cmd(fetch)
            need(second["verified"] is True and second["peer_bytes"]==0 and
                 second["reused_bytes"]==SIZE and second["origin_bytes"]==0 and sha(path)==PIN,
                 "verified exact file reuse generated new transfer bytes")
            # A fixed data file cannot satisfy an executable-archive catalog.
            q=subprocess.run([str(binary),"engine","peer-fetch","--backend","cpu",
                              "--ticket-file",str(ticket),"--cache-dir",str(root/"wrong-engine")],
                             env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            need(q.returncode!=0 and not (root/"wrong-engine").exists(),"non-executable file entered engine selection")
            # Cache is data-only, no model manifest, registered engine or source state.
            need(not (root/"models").exists() and not (cache/"manifests").exists()
                 and not list(cache.rglob("identity.key")) and not list(cache.rglob("state.json")),
                 "approved source unexpectedly activated or persisted receiver identity")
            cmd(["verify","--id",ID,"--file",str(bad)],False)
            need(sha(src)==PIN and sha(path)==PIN,"original or export changed")
            need(b"burncloud1_" not in out.read_bytes()+err.read_bytes(),"capability in source receipt/log")
            report={"result":"pass","scope":"actual approved single repository file over isolated native/loopback P2P; no execution/model/WAN",
                    "source_sha":m["source_sha"],"binary_sha256":m["binary_sha256"],
                    "repository_commit":COMMIT,"path":"engines/"+NAME,"bytes":SIZE,"sha256":PIN,
                    "new_direct_bytes":first["direct_bytes"],"first_origin_bytes":0,"full_sha":True,
                    "reused_bytes":second["reused_bytes"],"reuse_new_peer_bytes":0,
                    "wrong_hash_refused":True,"newline_conversion_refused":True,"lfs_pointer_refused":True,"html_refused":True,
                    "unreviewed_snapshot_and_traversal_refused":True,"engine_selection_refused":True,
                    "no_model_or_engine_activation":True,"no_ticket_contents_read_or_logged":True}
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=10)
        need(p.poll() is not None,"owned source stopped")
        report["owned_test_process_stopped"]=True
        output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("binary","original","candidate","report"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.original.resolve(strict=True),
            a.candidate.resolve(strict=True),a.report)
    except Exception as exc:
        # Fixed fixture failure, never print a capability, file path or raw subprocess log.
        raise SystemExit("approved-file fixture failed: "+(str(exc) if type(exc) is ValueError else type(exc).__name__)) from None
