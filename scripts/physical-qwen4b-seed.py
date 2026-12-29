#!/usr/bin/env python3
"""One-shot, owner-approved public-network P2P QA. No persistent hosting."""
import base64, hashlib, ipaddress, json, os, re, runpy, select, signal, subprocess, sys, time
from pathlib import Path
import urllib.request

MODEL = "qwen3-4b-pilot:q4_k_m"
NAME = "Qwen3-4B-Q4_K_M.gguf"
PIN = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
SIZE = 2497280256
REV = "bc640142c66e1fdd12af0bd68f40445458f3869b"
URL = f"https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/{REV}/{NAME}"
REQ = "rtx3060-qwen4b-20261230-0717"
BRANCH = "test/physical-qwen4b-seed-20261230-0717"
ARTIFACT = {
    "seed_artifact_id": "18191034053", "seed_run_id": "52632791551",
    "seed_artifact_sha256": "c75c4712963779fb46d16a66b7192a9be7975857bb35be816b5cfa2d355173a6",
    "seed_archive_sha256": "89bf1c1ea8a823554c87432faf3c811fd8ac20f48293627e5ee3bbcfdd08aeb4",
    "seed_source_sha": "0de4a1dd0dafff222e5573acf5a8547161852775",
    "seed_binary_sha256": "f66548015e7948678c8c26ec3e295f394809fd2622a561582ce35798c6328d5c",
}
STAGE = "initial"
def need(ok, label):
    if not ok: raise ValueError(label)
def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def ticket_routes(raw):
    need(0 < len(raw) <= 8193 and raw.count(b"\n")==1, "ticket shape")
    ticket=raw.decode("ascii").strip()
    need(re.fullmatch(r"burncloud1_[A-Za-z0-9_-]+",ticket) is not None,"ticket shape")
    enc=ticket.split("_",1)[1]
    val=json.loads(base64.urlsafe_b64decode(enc+"="*(-len(enc)%4)))
    need(val["content"]["digest"]=="sha256:"+PIN and val["content"]["size"]==SIZE,"ticket model pin")
    addrs=val["addr"]["addrs"]
    direct=0; relay=0
    for a in addrs:
        if "Ip" in a:
            host,_=a["Ip"].rsplit(":",1)
            direct+=int(ipaddress.ip_address(host.strip("[]")).is_global)
        if "Relay" in a: relay+=1
    need(direct or relay,"no external candidate route")
    return {"global_direct_addresses":direct,"relay_addresses":relay}

def identity(pid):
    raw=Path(f"/proc/{pid}/stat").read_text()
    return raw[raw.rfind(")")+2:].split()[19]
def state(root):
    return json.loads((root/"process.json").read_text())
def pid_fd(root):
    rec=state(root)
    fd=os.pidfd_open(rec["pid"])
    try:
        need(identity(rec["pid"])==rec["start"],"reused PID")
    except BaseException:
        os.close(fd); raise
    return fd
def env(root, base):
    return {"PATH":os.environ["PATH"],"HOME":str(root),"TOKIO_WORKER_THREADS":"2",
        "BURNCLOUD_HOST":base,"BURNCLOUD_MODELS":str(root/"models"),
        "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off","BURNCLOUD_P2P":"relay",
        "BURNCLOUD_P2P_UPLOAD_BPS":str(4*1024**2),"BURNCLOUD_P2P_PARALLELISM":"6",
        "RUNNER_TRACKING_ID":os.environ.get("RUNNER_TRACKING_ID","")}
def cli(root, args, base, timeout):
    with (root/"cli-private.log").open("ab") as log:
        p=subprocess.run([str(root/"burncloud"),*args],env=env(root,base),
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=log,timeout=timeout,check=True)
    return p.stdout

def cleanup(root):
    if not (root/"process.json").is_file(): return
    try: fd=pid_fd(root)
    except (FileNotFoundError,ProcessLookupError): return
    try:
        rec=state(root)
        if (root/"base").is_file():
            try: cli(root,["p2p","unshare",MODEL],(root/"base").read_text(),10)
            except (OSError,ValueError,subprocess.SubprocessError): pass
        try: signal.pidfd_send_signal(fd,signal.SIGTERM)
        except ProcessLookupError: return
        poll=select.poll();poll.register(fd,select.POLLIN)
        need(bool(poll.poll(20000)),"owned process did not exit")
    finally: os.close(fd)

def start(root,cert):
    global STAGE
    root.mkdir(mode=0o700)
    # Budget includes acquisition and seed hold, conservatively within 120-minute runner job.
    deadline=time.monotonic()+6900
    STAGE="verify exact prior candidate"
    scripts=Path(__file__).resolve().parent
    helper=runpy.run_path(str(scripts/"physical-engine-seed-test.py"))
    binary=helper["extract_seed"](ARTIFACT,root)
    need(sha(binary)==ARTIFACT["seed_binary_sha256"],"seed digest")
    STAGE="isolated Node startup"
    duration=max(1,int(deadline-time.monotonic()))
    with (root/"node-private.log").open("xb") as log:
        p=subprocess.Popen(["timeout","--signal=TERM","--kill-after=15s",str(duration),str(binary),"serve"],
            env=env(root,"127.0.0.1:0"),stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    try:
        (root/"process.json").write_text(json.dumps({"pid":p.pid,"start":identity(p.pid)}))
        ready=time.monotonic()+40
        base=""
        while time.monotonic()<ready:
            need(p.poll() is None,"Node exited")
            match=re.search(rb"http://127\.0\.0\.1:[1-9][0-9]{0,4}",(root/"node-private.log").read_bytes())
            if match:
                base=match.group(0).decode("ascii");break
            time.sleep(.2)
        need(bool(base),"Node not ready")
        (root/"base").write_text(base)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(base+"/api/runtime",timeout=10) as response: runtime=json.load(response)
        need(runtime["runtime"]=="burncloud-node" and runtime["inference"] is False,"unexpected runtime")
        STAGE="download exact official Qwen3-4B GGUF with Node"
        cli(root,["pull",MODEL,"--url",URL,"--sha256",PIN],base,600)
        STAGE="verify original GGUF length and digest"
        proof=json.loads(cli(root,["deploy",MODEL,"--offline","--verify-only","--json"],base,120))
        need(proof["verified"] is True and proof["model"]==MODEL and proof["digest"]=="sha256:"+PIN and proof["size"]==SIZE,"Node proof")
        blob=root/"models"/"blobs"/("sha256-"+PIN)
        need(blob.is_file() and blob.stat().st_size==SIZE and sha(blob)==PIN,"independent model proof")
        STAGE="create exact private model capability"
        raw=cli(root,["p2p","share",MODEL],base,120)
        routes=ticket_routes(raw)
        need(p.poll() is None,"Node exited")
        remain=int(deadline-time.monotonic())-90
        need(remain>60,"seed window too short")
        expires=int(time.time())+remain
        payload={"request":REQ,"expires_at_utc":expires,"ticket":raw.decode("ascii"),
                 "model":MODEL,"bytes":SIZE,"sha256":PIN,"seed_binary_sha256":ARTIFACT["seed_binary_sha256"]}
        out=root/"delivery";out.mkdir(mode=0o700)
        cipher=out/"ticket.cms"
        subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",
            "-recip",str(cert),"-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256",
            "-keyopt","rsa_mgf1_md:sha256","-out",str(cipher)],input=json.dumps(payload).encode(),
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=30)
        receipt={k:v for k,v in payload.items() if k!="ticket"}
        receipt.update(routes);receipt["cipher_sha256"]=sha(cipher)
        receipt["scope"]="exact model origin and candidate routes verified; physical receiver/GPU not yet tested"
        (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        (root/"deadline").write_text(str(deadline))
        print("Exact official model and candidate routes verified; encrypted ticket prepared.",flush=True)
    except BaseException:
        cleanup(root);raise

def main():
    global STAGE
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="burncloud/node" and
        os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","one-shot same-repo branch only")
    root=Path(os.environ["RUNNER_TEMP"])/"physical-qwen4b-seed"
    cert=Path("ci/qwen4b-seed-recipient.pem").resolve()
    need(sha(cert)=="ad1c8b626f05d5c0dd8e16b9dca8cf9435ccfd43f7015be5531be07f2ce5015f","wrong recipient")
    os.umask(0o077)
    if sys.argv[1]=="start":
        subprocess.run(["openssl","x509","-in",str(cert),"-checkend","7500","-noout"],check=True,stdout=subprocess.DEVNULL)
        start(root,cert)
    elif sys.argv[1]=="hold":
        STAGE="bounded seed hold"
        fd=pid_fd(root)
        try:
            poll=select.poll();poll.register(fd,select.POLLIN)
            remain=max(0,int((float((root/"deadline").read_text())-time.monotonic()-25)*1000))
            poll.poll(remain)
        finally: os.close(fd)
        cleanup(root)
        print("Bounded test seed exited; grant expired.",flush=True)
    elif sys.argv[1]=="cleanup": cleanup(root)
    else: raise ValueError("invalid mode")
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,KeyError,subprocess.SubprocessError):
        raise SystemExit("One-shot physical Qwen4B QA failed at "+STAGE+"; no private ticket or logs exposed.") from None
