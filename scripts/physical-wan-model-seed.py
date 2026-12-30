#!/usr/bin/env python3
"""One-shot, free, explicitly dispatched software-acceptance seed.

No ticket is decoded, printed, inspected or uploaded in plaintext. Only an
opaque recipient-encrypted ticket file and whitelisted numeric/bool receipts
leave the disposable runner. No production use, arbitrary routes or fees.
"""
from datetime import datetime, timezone
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile

REPO = "burncloud/node"
MODEL = "qwen3-4b-pilot:q4_k_m"
SIZE = 2_497_280_256
PIN = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
URL = ("https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/"
       "bc640142c66e1fdd12af0bd68f40445458f3869b/Qwen3-4B-Q4_K_M.gguf")
HOLD = 7200
PUBLIC_AP_HOLD = 1800
# Owner explicitly requested >=60 minutes of idle credential validity.
# This never changes the single 300s transfer / first-prepared 6min stop.
PUBLIC_AP_READY_HOLD = 4500
PUBLIC_AP_PROFILES = ("public-ap-dev", "public-ap-dev-ready-75")
FIRST_PROBE_WINDOW_MS = 360000
PUBLIC_AP_RELAY = b"https://aps1-1.relay.n0.iroh.link/"
MIN_GOODPUT = 524288
SCRIPT = Path(__file__).resolve().parent
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def integer(value):
    need(type(value) is int and 0 <= value <= 2**63-1, "invalid diagnostic integer")
    return value


def boolean(value):
    need(type(value) is bool, "invalid diagnostic boolean")
    return value


def network(value):
    if value is None:
        return None
    status = value["report_status"]
    need(status in ("disabled", "pending", "available"), "invalid report state")
    row = {"report_status": status, "bound_ipv4": boolean(value["bound_ipv4"]),
           "bound_ipv6": boolean(value["bound_ipv6"])}
    if status == "available":
        for k in ("udp_ipv4_roundtrip", "udp_ipv6_roundtrip", "global_ipv4_observed",
                  "global_ipv6_observed", "preferred_relay_observed"):
            row[k] = boolean(value[k])
        for k in ("mapping_varies_ipv4", "mapping_varies_ipv6"):
            row[k] = None if value[k] is None else boolean(value[k])
        for k in ("https_relay_min_ms", "qad_ipv4_min_ms", "qad_ipv6_min_ms"):
            row[k] = None if value[k] is None else integer(value[k])
    return row


def transport(value):
    row = {k: integer(value[k]) for k in (
        "direct_ipv4_paths", "direct_ipv6_paths", "relay_paths",
        "connection_quic_rx_bytes", "connection_quic_tx_bytes",
        "connection_sent_packets", "connection_lost_packets")}
    selected = value["selected"]
    row["selected"] = None
    if selected is not None:
        kind = selected["kind"]
        need(kind in ("direct_ipv4", "direct_ipv6", "relay", "unknown"), "invalid selected path")
        item = {k: integer(selected[k]) for k in (
            "rtt_ms", "cwnd_bytes", "mtu_bytes", "congestion_events",
            "sent_packets", "lost_packets", "quic_rx_bytes", "quic_tx_bytes")}
        item["kind"] = kind
        estimate = selected["bandwidth_estimate_bps"]
        item["bandwidth_estimate_bps"] = None if estimate is None else integer(estimate)
        if selected.get("relay_endpoint_slot") is not None:
            slot = integer(selected["relay_endpoint_slot"])
            need(kind == "relay" and slot < 64, "invalid anonymous relay endpoint slot")
            item["relay_endpoint_slot"] = slot
        row["selected"] = item
    return row


def observation(state, expected_policy="public", expected_upload_limit=8*1024**2):
    need(expected_policy in ("public","custom","disabled"), "invalid expected seed relay policy")
    need(state["enabled"] is True and state["relay_policy"] == expected_policy
         and state["receive_only"] is False and state["source_file"] is False
         and integer(state["upload_limit_bps"]) == expected_upload_limit,
         "unexpected seed mode")
    uploads = state["upload_observation"]
    active, closed = uploads["active"], uploads["recent_closed"]
    need(type(active) is list and type(closed) is list
         and len(active) <= 32 and len(closed) <= 32, "unbounded upload observation")
    seen = set()
    sessions = []
    for expected, values in (("active", active), ("closed", closed)):
        for value in values:
            ordinal = integer(value["attempt"])
            need(ordinal not in seen and value["state"] == expected, "ambiguous upload observation")
            seen.add(ordinal)
            sample = {k: integer(value[k]) for k in (
                "attempt", "elapsed_ms", "authorized_tables", "prepared_pieces",
                "prepared_bytes", "active_pieces", "peak_active_pieces",
                "quic_submitted_body_bytes", "transport_acked_body_bytes",
                "transport_acked_pieces", "interrupted_pieces")}
            need(sample["transport_acked_body_bytes"] <= sample["quic_submitted_body_bytes"]
                 <= sample["prepared_bytes"] and sample["active_pieces"] <= sample["peak_active_pieces"],
                 "invalid sender accounting")
            for field in ("ack_wait_timeouts", "peer_stopped_pieces", "ack_wait_errors"):
                sample[field] = integer(value[field]) if field in value else None
            typed=[sample[field] for field in ("ack_wait_timeouts","peer_stopped_pieces","ack_wait_errors")]
            need(all(v is None for v in typed) or
                 (all(v is not None for v in typed) and sum(typed) <= sample["interrupted_pieces"]+sample["active_pieces"]),
                 "inconsistent sender interruption accounting")
            sample.update(state=expected, transport=transport(value["transport"]))
            sessions.append(sample)
    return {"network": network(state["network_observation"]),
            "prepared_total_bytes": integer(state["uploaded"]), "sessions": sessions,
            "transport_acked_observed_bytes": sum(s["transport_acked_body_bytes"] for s in sessions)}


def api(port, route, data=None, *, timeout=10):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/{route}",
                                 data=None if data is None else json.dumps(data).encode(),
                                 headers={"Content-Type":"application/json"})
    with OPENER.open(req, timeout=timeout) as r:
        raw = r.read(2*1024**2+1)
        need(len(raw) <= 2*1024**2, "oversized loopback response")
        return json.loads(raw)


def request():
    req = {k: os.environ["WAN_"+k.upper()] for k in (
        "request_id", "run_id", "artifact_id", "zip_sha", "source_sha",
        "archive_sha", "binary_sha", "certificate_sha")}
    need(re.fullmatch(r"wan-3060-[0-9]{8}-[0-9]{6}", req["request_id"]) is not None,
         "explicit one-shot request ID required")
    for k in ("run_id","artifact_id"):
        need(re.fullmatch(r"[1-9][0-9]{0,19}", req[k]) is not None, "invalid exact artifact reference")
    for k in ("zip_sha","archive_sha","binary_sha","certificate_sha"):
        need(re.fullmatch(r"[0-9a-f]{64}", req[k]) is not None, "invalid exact digest")
    need(re.fullmatch(r"[0-9a-f]{40}", req["source_sha"]) is not None, "invalid exact source")
    profile=os.environ.get("WAN_PUBLIC_RELAY_PROFILE","public-default")
    need(profile in ("public-default",*PUBLIC_AP_PROFILES),"unsupported explicitly selected public relay profile")
    have_file="WAN_OWNED_RELAY_CONFIG_FILE" in os.environ
    have_pin="WAN_OWNED_RELAY_CONFIG_SHA256" in os.environ
    need(have_file==have_pin, "owned relay configuration and digest must be paired")
    if profile in PUBLIC_AP_PROFILES:
        need(not have_file,"public development profile cannot use a private config override")
        req.update(relay_policy="custom",relay_profile=profile,
                   owned_relay_config_sha256=hashlib.sha256(PUBLIC_AP_RELAY).hexdigest())
    elif have_file:
        pin=os.environ["WAN_OWNED_RELAY_CONFIG_SHA256"]
        need(bool(os.environ["WAN_OWNED_RELAY_CONFIG_FILE"]) and re.fullmatch(r"[0-9a-f]{64}",pin) is not None,
             "invalid owned relay config reference")
        req["relay_policy"]="custom"
        req["owned_relay_config_sha256"]=pin
    return req

def read_owned_relay_config(path, expected_sha):
    # Only an explicit, local owner-provisioned private regular file. Do not
    # accept relay URLs from dispatch text, ticket bodies, or ambient settings.
    need(re.fullmatch(r"[0-9a-f]{64}",expected_sha) is not None,"invalid owned relay digest")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and (st.st_mode&0o077)==0
                 and 0<st.st_size<=4096,"owned relay config must be a private regular file")
            raw=f.read(4097)
    except OSError:
        raise ValueError("cannot read explicit owned relay configuration") from None
    need(0<len(raw)<=4096 and all(32<=b<=126 for b in raw),"invalid owned relay ASCII line")
    need(hashlib.sha256(raw).hexdigest()==expected_sha,"owned relay configuration digest mismatch")
    return raw


def decode_public_certificate(encoded, expected_sha):
    # Workflow dispatch string fields are single-line. Encode the original
    # public PEM bytes, including LF, as canonical RFC 4648 base64.
    need(isinstance(encoded, str) and 0 < len(encoded) <= 10924,
         "invalid encoded public certificate size")
    try:
        pem = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("invalid encoded public certificate") from None
    need(base64.b64encode(pem).decode("ascii") == encoded,
         "noncanonical public certificate encoding")
    need(0 < len(pem) <= 8192 and re.fullmatch(
         rb"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n", pem) is not None,
         "invalid recipient public certificate input")
    need(hashlib.sha256(pem).hexdigest() == expected_sha,
         "recipient public certificate digest mismatch")
    return pem


def hold_window(req):
    profile=req.get("relay_profile")
    if profile=="public-ap-dev-ready-75":
        return PUBLIC_AP_READY_HOLD
    return PUBLIC_AP_HOLD if profile=="public-ap-dev" else HOLD

def upload_limit(req):
    return 2*1024**2 if req.get("relay_profile") in PUBLIC_AP_PROFILES else 8*1024**2

def public_probe_done(req, first_ms, elapsed_ms):
    return (req.get("relay_profile") in PUBLIC_AP_PROFILES and first_ms is not None
            and elapsed_ms-first_ms>=FIRST_PROBE_WINDOW_MS)

def prepare(root, req):
    issued=datetime.strptime(req["request_id"].removeprefix("wan-3060-"),"%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc)
    age=(datetime.now(timezone.utc)-issued).total_seconds()
    need(-60<=age<=1200,"stale one-shot dispatch")
    root.mkdir(mode=0o700)
    if req.get("relay_policy")=="custom":
        if req.get("relay_profile") in PUBLIC_AP_PROFILES:
            raw=PUBLIC_AP_RELAY
            need(hashlib.sha256(raw).hexdigest()==req["owned_relay_config_sha256"],"fixed development relay digest mismatch")
        else:
            raw=read_owned_relay_config(os.environ["WAN_OWNED_RELAY_CONFIG_FILE"],req["owned_relay_config_sha256"])
        with (root/"owned-relay.cfg").open("xb") as f:
            f.write(raw)
        (root/"owned-relay.cfg").chmod(0o600)
    cert = root/"recipient.pem"
    pem = decode_public_certificate(os.environ["WAN_CERTIFICATE_BASE64"], req["certificate_sha"])
    cert.write_bytes(pem)
    subprocess.run(["openssl","x509","-in",str(cert),"-checkend","7500","-noout"],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    raw = root/"candidate.zip"
    fetch=runpy.run_path(str(SCRIPT/"verify-uploaded-candidate.py"))["fetch_exact"]
    fetch(f"https://api.github.com/repos/{REPO}/actions/artifacts/{req['artifact_id']}",
          os.environ["GH_TOKEN"],req["artifact_id"],req["run_id"],req["zip_sha"],raw,
          artifact_name="burncloud-node-linux-x86_64")
    verify=runpy.run_path(str(SCRIPT/"verify-release-candidate.py"))["verify_artifact"]
    verified=verify(raw,req["zip_sha"],req["source_sha"],"0.3.2",req["archive_sha"],req["run_id"])
    need(verified["binary_sha256"]==req["binary_sha"],"wrong exact seed executable")
    name="burncloud-node-0.3.2-linux-x86_64.tar.gz"
    archive=root/name
    with zipfile.ZipFile(raw) as z, z.open(name) as src, archive.open("xb") as dst:
        shutil.copyfileobj(src,dst)
    with tarfile.open(archive) as t, (root/"burncloud").open("xb") as dst:
        src=t.extractfile("burncloud-node-0.3.2-linux-x86_64/burncloud")
        need(src is not None, "missing verified seed executable")
        with src:
            shutil.copyfileobj(src,dst)
    binary=root/"burncloud"
    need(sha(binary)==req["binary_sha"],"seed executable changed")
    binary.chmod(0o700)
    model=root/"Qwen3-4B-Q4_K_M.gguf"
    subprocess.run(["curl","--proto","=https","--proto-redir","=https","-fLsS","--retry","2",
                    "--max-time","600",URL,"-o",str(model)],check=True)
    need(model.stat().st_size==SIZE and sha(model)==PIN,"exact public weight pin mismatch")
    (root/"request.json").write_text(json.dumps(req))
    print("Exact original seed binary and pinned public model verified.")


def seed_env(root, port, req=None):
    req=req or {}
    result={"PATH":os.environ["PATH"],"HOME":str(root),"TOKIO_WORKER_THREADS":"2",
            "BURNCLOUD_HOST":f"127.0.0.1:{port}","BURNCLOUD_MODELS":str(root/"models"),
            "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
            "BURNCLOUD_P2P":"relay","BURNCLOUD_P2P_UPLOAD_BPS":str(upload_limit(req)),
            "BURNCLOUD_P2P_PARALLELISM":"1","RUNNER_TRACKING_ID":os.environ.get("RUNNER_TRACKING_ID","")}
    policy=req.get("relay_policy","public")
    need(policy in ("public","custom"),"invalid expected relay policy")
    if policy=="custom":
        raw=read_owned_relay_config(root/"owned-relay.cfg",req["owned_relay_config_sha256"])
        result["BURNCLOUD_P2P_RELAY_URLS"]=raw.decode("ascii")
    return result


def process_stat(pid):
    text=Path(f"/proc/{pid}/stat").read_text()
    fields=text[text.rfind(")")+2:].split()
    return fields[19], fields[0]


def start_tick(pid):
    return process_stat(pid)[0]


START_PHASES = ("recheck-pins", "launch", "readiness", "model-import",
                "model-verify", "share-creation", "share-scope",
                "sender-observation", "ticket-encryption", "receipt-ready")


def checkpoint(root, phase):
    need(phase in START_PHASES, "invalid phase name")
    (root/"start-phase.json").write_text(json.dumps({"phase":phase}))


def observed_start_phase(root):
    p=root/"start-phase.json"
    if not p.exists():
        return "not-started"
    try:
        value=json.loads(p.read_text()).get("phase")
    except (ValueError, OSError, AttributeError):
        return "unknown"
    return value if value in START_PHASES else "unknown"


def verify_model_receipt(proof, pin, size):
    # /api/verify returns the canonical content digest including sha256:.
    need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin
         and type(proof.get("size")) is int and proof["size"]==size,
         "seed model independent verification failed")


def start(root, req):
    checkpoint(root,"recheck-pins")
    need(json.loads((root/"request.json").read_text())==req,"request identity changed")
    need(sha(root/"recipient.pem")==req["certificate_sha"],"recipient public certificate changed")
    subprocess.run(["openssl","x509","-in",str(root/"recipient.pem"),"-checkend","7500","-noout"],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    binary=root/"burncloud"; model=root/"Qwen3-4B-Q4_K_M.gguf"
    need(sha(binary)==req["binary_sha"] and model.stat().st_size==SIZE and sha(model)==PIN,
         "candidate or public model changed")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    env=seed_env(root,port,req)
    checkpoint(root,"launch")
    with (root/"seed.log").open("xb") as log:
        p=subprocess.Popen(["timeout","--signal=TERM","--kill-after=30s",str(hold_window(req)),str(binary),"serve"],
                           env=env,cwd=root,stdout=log,stderr=log,stdin=subprocess.DEVNULL,start_new_session=True)
    start_time=int(time.time())
    rec={"pid":p.pid,"start_tick":start_tick(p.pid),"started_utc":start_time,"port":port}
    (root/"process.json").write_text(json.dumps(rec))
    private=root/"ticket.private"
    try:
        checkpoint(root,"readiness")
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            need(p.poll() is None,"seed exited before readiness")
            try:
                status=api(port,"runtime")
                if status.get("runtime")=="burncloud-node" and status.get("inference") is False:
                    break
            except (OSError,ValueError):
                pass
            time.sleep(.3)
        else:raise ValueError("seed readiness timeout")
        checkpoint(root,"model-import")
        mf=root/"Modelfile";mf.write_text("FROM "+str(model)+"\n")
        subprocess.run([str(binary),"create",MODEL,"-f",str(mf)],env=env,cwd=root,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=180)
        checkpoint(root,"model-verify")
        proof=api(port,"verify",{"model":MODEL},timeout=60)
        verify_model_receipt(proof,PIN,SIZE)
        checkpoint(root,"share-creation")
        with private.open("xb") as opaque:
            subprocess.run([str(binary),"p2p","share",MODEL],env=env,cwd=root,stdout=opaque,
                           stderr=subprocess.DEVNULL,check=True,timeout=180)
        need(0 < private.stat().st_size <= 1048576,"invalid opaque grant length")
        checkpoint(root,"share-scope")
        state=api(port,"p2p")
        need(len(state["shares"])==1 and state["shares"][0]["digest"]=="sha256:"+PIN
             and state["shares"][0]["size"]==SIZE,"unexpected seed share scope")
        checkpoint(root,"sender-observation")
        initial=observation(state,req.get("relay_policy","public"),upload_limit(req))
        delivery=root/"delivery";delivery.mkdir(mode=0o700)
        cipher=delivery/"ticket.cms"
        checkpoint(root,"ticket-encryption")
        # Never open/read/decode the ticket in Python or print it to a log.
        subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",
                        "-recip",str(root/"recipient.pem"),"-keyopt","rsa_padding_mode:oaep",
                        "-keyopt","rsa_oaep_md:sha256","-keyopt","rsa_mgf1_md:sha256",
                        "-in",str(private),"-out",str(cipher)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        private.unlink()
        receipt={"request_id":req["request_id"],"expires_at_utc":start_time+hold_window(req)-120,
                 "model":MODEL,"weight_sha256":PIN,"weight_bytes":SIZE,
                 "seed_binary_sha256":req["binary_sha"],"cipher_sha256":sha(cipher),
                 "initial_observation":initial,
                 "scope":"bounded experimental seed; not transport, model or GPU acceptance"}
        if req.get("relay_policy")=="custom":
            receipt["relay_policy"]="custom"
            receipt["owned_relay_config_sha256"]=req["owned_relay_config_sha256"]
            if req.get("relay_profile") in PUBLIC_AP_PROFILES:
                receipt["relay_profile"]=req["relay_profile"]
                receipt["probe_only_policy"]=True
                receipt["upload_limit_bps"]=upload_limit(req)
        (delivery/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        checkpoint(root,"receipt-ready")
        print("One opaque encrypted ticket and redacted receipt prepared.")
    except BaseException:
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=30)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        private.unlink(missing_ok=True)
        raise


def record(root):
    rec=json.loads((root/"process.json").read_text())
    need(integer(rec["pid"])>1 and 1<=integer(rec["port"])<=65535,"invalid owned seed identity")
    return rec


def alive(rec):
    try:
        tick, state=process_stat(rec["pid"])
        return tick==rec["start_tick"] and state!="Z"
    except (FileNotFoundError,ProcessLookupError):
        return False


def hold(root, req):
    rec=record(root);samples=[];reason="hard-deadline"
    while alive(rec) and time.time()<rec["started_utc"]+hold_window(req)-120:
        try:
            state=api(rec["port"],"p2p")
        except (OSError,ValueError):
            if not alive(rec):
                reason="seed-ended"
                break
            time.sleep(10)
            continue
        # A malformed/unsanitary local report fails closed rather than being
        # silently classified as no progress (the cleanup step still runs).
        snap=observation(state,req.get("relay_policy","public"),upload_limit(req))
        samples.append({"elapsed_ms":int((time.time()-rec["started_utc"])*1000),**snap})
        need(len(samples)<=800,"excessive observations")
        # Do not prolong a demonstrably unusable first transfer. Allow
        # a 6-minute window after the first prepared piece so the owner's
        # 5-minute bounded test can save its own final observation first.
        first=next((x for x in samples if x["prepared_total_bytes"]>0),None)
        if first is not None and samples[-1]["elapsed_ms"]-first["elapsed_ms"]>=FIRST_PROBE_WINDOW_MS:
            if public_probe_done(req, first["elapsed_ms"], samples[-1]["elapsed_ms"]):
                reason="limited-public-development-probe-ended"
                break
            if snap["transport_acked_observed_bytes"] < MIN_GOODPUT*300:
                reason="first-probe-transport-acked-goodput-too-low"
                break
        time.sleep(10)
    (root/"samples.json").write_text(json.dumps({"reason":reason,"samples":samples},indent=2)+"\n")
    print("Bounded seed hold finished; no transport proof inferred from prepared bytes.")


def stop(root):
    rec=record(root) if (root/"process.json").exists() else None
    if rec is not None and alive(rec):
        try:
            subprocess.run([str(root/"burncloud"),"p2p","unshare",MODEL],
                           env=seed_env(root,rec["port"],json.loads((root/"request.json").read_text())),cwd=root,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)
        except (OSError,subprocess.TimeoutExpired,ValueError,KeyError):
            pass
        finally:
            if alive(rec):
                os.kill(rec["pid"],signal.SIGTERM)
        deadline=time.monotonic()+35
        while alive(rec) and time.monotonic()<deadline:
            time.sleep(.3)
        need(not alive(rec),"owned seed did not exit")
    # Private test-only relay URL configuration is not a deliverable or log.
    # Stop the owned process first, then discard the private local copy.
    (root/"owned-relay.cfg").unlink(missing_ok=True)
    proof=root/"proof";proof.mkdir(mode=0o700)
    p=root/"samples.json"
    samples=json.loads(p.read_text()) if p.exists() else {"reason":"interrupted","samples":[]}
    (proof/"seed-diagnostic.json").write_text(json.dumps({"owned_process_stopped":rec is None or not alive(rec),
        "last_start_phase":observed_start_phase(root),
        "scope":"sender-local preparation, transport-ACK and QUIC counters; no application verification",
        **samples},indent=2)+"\n")
    print("Owned source stopped; only redacted diagnostic receipt emitted.")


def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")==REPO
         and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
         and os.environ.get("GITHUB_REF")=="refs/heads/main","requires explicit same-repository main dispatch")
    os.umask(0o077)
    root=Path(os.environ["RUNNER_TEMP"])/"physical-wan-model-seed"
    verb=sys.argv[1]
    if verb=="stop":
        if root.exists():stop(root)
    else:
        req=request()
        if verb=="prepare":prepare(root,req)
        elif verb=="start":start(root,req)
        elif verb=="hold":hold(root,req)
        else:raise ValueError("unknown stage")


if __name__=="__main__":
    try:main()
    except Exception:
        print("Bounded physical WAN seed stage failed; no raw exception or ticket returned.",file=sys.stderr)
        sys.exit(1)
