#!/usr/bin/env python3
"""Bounded one-off user-authorized physical P2P test seed, never public grants.

Uses only an independently verified prior standard CI client and two exact
public upstream files. Only a recipient-encrypted capability bundle and a
redacted receipt can be uploaded. No private key is present on this runner.
"""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

PINS = {
    "llama-b13799-bin-win-cuda-13.5-x64.zip": (230873930, "571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08"),
    "cudart-llama-bin-win-cuda-13.5-x64.zip": (426314199, "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba"),
}
REPO = "burncloud/node"


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(p):
    with p.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def extract_seed(request, root):
    scripts = Path(__file__).resolve().parent
    raw = root / "candidate.zip"
    artifact = request["seed_artifact_id"]
    rb = runpy.run_path(str(scripts / "verify-uploaded-candidate.py"))
    rb["fetch_exact"](f"https://api.github.com/repos/{REPO}/actions/artifacts/{artifact}",
                      os.environ["GITHUB_TOKEN"], artifact, request["seed_run_id"],
                      request["seed_artifact_sha256"], raw)
    verifier = runpy.run_path(str(scripts / "verify-release-candidate.py"))
    manifest = verifier["verify_artifact"](raw, request["seed_artifact_sha256"],
        request["seed_source_sha"], "0.3.2", request["seed_archive_sha256"], request["seed_run_id"])
    need(manifest["binary_sha256"] == request["seed_binary_sha256"], "wrong seed client")
    with zipfile.ZipFile(raw) as z:
        name = "burncloud-node-0.3.2-linux-x86_64.tar.gz"
        archive = root / name
        with z.open(name) as src, archive.open("xb") as out:
            import shutil
            shutil.copyfileobj(src, out)
    with tarfile.open(archive) as a:
        src = a.extractfile("burncloud-node-0.3.2-linux-x86_64/burncloud")
        need(src is not None, "missing verified seed binary")
        with (root / "burncloud").open("xb") as out:
            import shutil
            shutil.copyfileobj(src, out)
    binary = root / "burncloud"
    need(sha(binary) == request["seed_binary_sha256"], "seed binary changed")
    binary.chmod(0o700)
    return binary


def validate_tickets(raw):
    seen = {}
    for line in raw.decode("ascii").splitlines():
        need(line.startswith("burncloud1_") and 0 < len(line) <= 8192, "invalid grant")
        enc = line.split("_", 1)[1]
        val = json.loads(base64.urlsafe_b64decode(enc + "=" * (-len(enc) % 4)))
        digest = val["content"]["digest"]
        size = val["content"]["size"]
        name = next((n for n,(s,p) in PINS.items() if size == s and digest == "sha256:" + p), None)
        need(name is not None and name not in seen, "wrong or duplicate original archive")
        rs = [a["Relay"] for a in val["addr"]["addrs"] if "Relay" in a]
        direct = 0
        for a in val["addr"]["addrs"]:
            if "Ip" in a:
                host, _ = a["Ip"].rsplit(":", 1)
                direct += int(ipaddress.ip_address(host.strip("[]")).is_global)
        need(rs or direct, "seed advertised neither a relay nor a public direct route")
        seen[name] = {"file": name, "size": size, "sha256": digest.removeprefix("sha256:"),
                      "endpoint_id": val["addr"]["id"], "relay_urls": rs,
                      "global_direct_address_count": direct}
    need(len(seen) == 2 and len({r["endpoint_id"] for r in seen.values()}) == 1,
         "paired archive grants incomplete")
    return list(seen.values())


def main():
    need(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_REPOSITORY") == REPO,
         "must be exact authorized same repository runner")
    root = Path(os.environ["RUNNER_TEMP"]) / "physical-engine-seed"
    marker = Path("ci/engine-user-p2p-seed-request.json")
    cert = Path("ci/engine-user-p2p-recipient.pem").resolve()
    req = json.loads(marker.read_text())
    need(req["schema"] == 1 and req["request"] == "rtx3060-official-engine-download-20261230-0315-renewal"
         and req["hold_seconds"] == 7200 and sha(cert) == req["public_certificate_sha256"],
         "wrong one-shot request")
    os.umask(0o077)
    if sys.argv[1] == "prepare":
        root.mkdir(mode=0o700)
        extract_seed(req, root)
        archives = root / "archives"
        archives.mkdir(mode=0o700)
        for name,(size,pin) in PINS.items():
            dest = archives / name
            subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https",
                            "-fLsS", "--retry", "2", "--max-time", "300",
                            "https://github.com/ggml-org/llama.cpp/releases/download/b13799/" + name,
                            "-o", str(dest)], check=True)
            need(dest.stat().st_size == size and sha(dest) == pin, "official archive pin mismatch")
        subprocess.run(["openssl","x509","-in",str(cert),"-checkend","7500","-noout"],check=True)
        print("Exact original client and both upstream archive pins verified.")
    elif sys.argv[1] == "start":
        binary = root / "burncloud"
        for name,(size,pin) in PINS.items():
            p = root / "archives" / name
            need(p.stat().st_size == size and sha(p) == pin, "upstream archive changed")
        need(sha(binary) == req["seed_binary_sha256"], "seed executable changed")
        work = root / "work"
        work.mkdir(mode=0o700)
        private = root / "tickets.private"
        with private.open("xb") as grants, (root / "seed.log").open("xb") as log:
            # The only externally accessible process serves the two verified public archives.
            p = subprocess.Popen(["timeout","--signal=TERM","--kill-after=30s",str(req["hold_seconds"]),
                str(binary),"engine","peer-seed","--backend","cuda13","--target-os","windows",
                "--archive-dir",str(root/"archives"),"--work-dir",str(work),"--relay"],
                env={"PATH":os.environ["PATH"],"HOME":str(root),"TOKIO_WORKER_THREADS":"2",
                     "BURNCLOUD_P2P_UPLOAD_BPS":str(4*1024**2),"BURNCLOUD_P2P_PARALLELISM":"2",
                     "RUNNER_TRACKING_ID":os.environ.get("RUNNER_TRACKING_ID","")},
                stdin=subprocess.DEVNULL,stdout=grants,stderr=log,start_new_session=True)
        try:
            deadline = time.monotonic()+120
            while time.monotonic()<deadline:
                need(p.poll() is None,"seed exited before both grants")
                raw = private.read_bytes()
                if raw.count(b"\n")==2:
                    break
                time.sleep(.5)
            else:
                raise ValueError("seed readiness timeout")
            need(len(raw)<=32*1024,"invalid grant size")
            routes=validate_tickets(raw)
            # This public certificate was generated specifically by the user's
            # assistant; only it can decrypt the elected grants. Never log raw.
            out=root/"delivery";out.mkdir(mode=0o700)
            started=int(time.time())
            payload=json.dumps({"request":req["request"],"expires_at_utc":started+req["hold_seconds"]-120,
                "tickets":raw.decode("ascii"),"seed_binary_sha256":req["seed_binary_sha256"],
                "archives":routes},separators=(",",":")).encode()
            subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",
                            "-recip",str(cert),"-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256",
                            "-keyopt","rsa_mgf1_md:sha256","-out",str(out/"tickets.cms")],input=payload,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=30)
            receipt={"request":req["request"],"seed_binary_sha256":req["seed_binary_sha256"],
                "expires_at_utc":started+req["hold_seconds"]-120,"cipher_sha256":sha(out/"tickets.cms"),
                "archives":routes,"scope":"route advertised, not physical 3060 throughput or GPU proof"}
            (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
            # Exact process identity for bounded hold; no raw grant in logs.
            stat=Path(f"/proc/{p.pid}/stat").read_text()
            (root/"process.json").write_text(json.dumps({"pid":p.pid,"start":stat[stat.rfind(")")+2:].split()[19]}))
            private.unlink()
            print("The paired seed grants are encrypted; advertised external routes verified.")
        except BaseException:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=30)
                except subprocess.TimeoutExpired:p.kill();p.wait()
            private.unlink(missing_ok=True)
            raise
    elif sys.argv[1] == "hold":
        import select
        rec=json.loads((root/"process.json").read_text())
        pid=rec["pid"]
        fd=os.pidfd_open(pid)
        try:
            raw=Path(f"/proc/{pid}/stat").read_text()
            need(raw[raw.rfind(")")+2:].split()[19]==rec["start"],"reused PID")
            poll=select.poll();poll.register(fd,select.POLLIN)
            need(bool(poll.poll((req["hold_seconds"]+60)*1000)), "seed hold did not terminate")
        finally:
            os.close(fd)
        need(not list((root/"work").glob("burncloud-engine-seed-*")),"seed cache not cleaned")
        print("Bounded test seed exited; temporary public-archive seed grants expired.")
    else:
        raise ValueError("unsupported mode")


if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError,subprocess.SubprocessError):
        raise SystemExit("Physical engine P2P seed acceptance failed; no bearer capability logged.") from None
