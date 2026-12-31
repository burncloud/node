#!/usr/bin/env python3
"""Offline preflight / explicitly started bounded owner Linux source.
No GitHub token, origin download, public discovery, automated external message,
or credential inspection. Existing exact binary, public model and recipient
certificate supplied on the owner host. Only encrypted CMS and redacted receipts.
"""
import argparse,base64,hashlib,json,os,re,runpy,shutil,signal,stat,subprocess,tempfile,time
from pathlib import Path
from urllib.parse import urlsplit

M=runpy.run_path(str(Path(__file__).with_name("physical-wan-model-seed.py")))
need,sha,api,observation=M["need"],M["sha"],M["api"],M["observation"]
MODEL=M["MODEL"];PIN=M["PIN"];SIZE=M["SIZE"]
CAP=2*1024**2
IDLE_READY_SECONDS=4500
HARD_PROCESS_SECONDS=4800
FIRST_WINDOW_MS=360000
MAX_FULL_LEASE_SECONDS=7200
MIN_FULL_LEASE_SECONDS=480

def regular(path):
    path=Path(path)
    need(path.is_absolute() and not path.is_symlink() and path.is_file(),"absolute existing regular file required")
    path=path.resolve(strict=True)
    need(path.is_file() and not any(c in str(path) for c in ("\n","\r","\0")),"invalid local path")
    return path

def pin_string(value,n=64):
    need(isinstance(value,str) and re.fullmatch(r"[0-9a-f]{"+str(n)+r"}",value) is not None,"invalid public digest")
    return value

def verify_owner_urls(raw,allow_loopback=False):
    # Reject implicit public discovery and any URL containing credentials,
    # parameters, or non-root path. Node validates the final allowlist again.
    urls=raw.decode("ascii").split(",")
    need(1<=len(urls)<=8 and len(set(urls))==len(urls),"invalid owner relay allowlist")
    for u in urls:
        p=urlsplit(u)
        loop=p.scheme=="http" and p.hostname=="127.0.0.1" and allow_loopback
        need((p.scheme=="https" or loop) and p.hostname and not p.username and not p.password
             and p.path in ("","/") and not p.query and not p.fragment and (p.port is None or 1<=p.port<=65535)
             and all(33<=ord(c)<=126 for c in u),"owner relay HTTPS root URL required")
        need(not p.hostname.lower().endswith(".iroh.link") and p.hostname.lower()!="iroh.link","public development relay not an owner path")
    return len(urls)

def public_certificate(path,pin):
    path=regular(path)
    need(0<path.stat().st_size<=8192,"public certificate size")
    raw=path.read_bytes()
    pem=M["decode_public_certificate"](base64.b64encode(raw).decode("ascii"),pin_string(pin))
    with tempfile.TemporaryDirectory(prefix="bc-owner-cert-check-") as tmp:
        p=Path(tmp)/"public.pem";p.write_bytes(pem)
        subprocess.run(["openssl","x509","-in",str(p),"-checkend","7500","-noout"],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=20)
    return pem

def owner_auth_path(path):
    # Metadata only. The exact Rust Node validates its protected file handle.
    # Never open, hash, parse, copy, or print the owner credential here.
    if path is None:
        return None
    path=Path(path)
    need(path.is_absolute() and not any(c in str(path) for c in ("\n","\r","\0")),
         "absolute local relay authorization file required")
    try:m=path.lstat()
    except OSError:raise ValueError("owner relay authorization file unavailable") from None
    need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_uid==os.getuid()
         and m.st_mode & 0o077==0 and 0<m.st_size<=16384,"owner-private authorization file metadata required")
    return path

def check_auth_status(state,expected):
    # Older binaries remain compatible only in explicit no-auth mode.
    value=state.get("relay_auth_configured")
    need((value is expected) or (not expected and "relay_auth_configured" not in state),
         "actual owner relay authorization configuration differs from request")

def requested_sender_cc(a):
    value=getattr(a,"sender_cc",None)
    need(value is None or (value in ("cubic","bbr3") and getattr(a,"direct_only",False) is True),
         "explicit sender congestion control requires owner direct-only source")
    return value

def check_sender_cc(state,expected):
    if expected is not None:
        need(state.get("sender_congestion_control")==expected,
             "actual direct sender congestion control differs from request")
        return expected
    return None

def preflight(a,model_pin=PIN,model_size=SIZE,allow_loopback=False):
    requested_sender_cc(a)
    need(os.name=="posix" and Path("/proc/self").is_dir(),"Linux owner source required")
    binary,model=regular(a.binary),regular(a.model)
    need(os.access(binary,os.X_OK) and sha(binary)==pin_string(a.binary_sha256),"exact owner binary mismatch")
    need(model.stat().st_size==model_size and sha(model)==pin_string(model_pin),"independent model pin mismatch")
    pem=public_certificate(a.recipient,a.recipient_sha256)
    direct=getattr(a,"direct_only",False)
    if direct:
        need(os.geteuid()!=0,"run in a dedicated non-root isolated test account")
        need(a.owned_relay_config is None and a.owned_relay_sha256 is None and getattr(a,"owned_relay_auth_file",None) is None,"direct mode rejects relay settings")
        need(type(getattr(a,"udp_port",None)) is int and 1024<=a.udp_port<=65535,"explicit owner-approved dedicated UDP port required")
        cfg=None;count=0
    else:
        need(getattr(a,"udp_port",None) is None and a.owned_relay_config is not None and a.owned_relay_sha256 is not None,"explicit owner relay config or direct-only required")
        cfg=M["read_owned_relay_config"](str(regular(a.owned_relay_config)),pin_string(a.owned_relay_sha256))
        count=verify_owner_urls(cfg,allow_loopback)
        owner_auth_path(getattr(a,"owned_relay_auth_file",None))
    pin_string(a.source_sha,40)
    out=Path(a.output_dir)
    need(out.is_absolute() and not out.exists() and not out.is_symlink() and out.parent.is_dir(),"new absolute output directory required")
    need(shutil.disk_usage(out.parent).free>=model_size+512*1024**2,"insufficient local disk for isolated model import")
    return binary,model,pem,cfg,count

def seal(opaque,pem,cipher):
    need(opaque.stat().st_size>0 and opaque.stat().st_size<=1048576,"invalid opaque grant length")
    subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-recip",str(pem),
                    "-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256","-keyopt","rsa_mgf1_md:sha256",
                    "-in",str(opaque),"-out",str(cipher)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)

def write_json(path,value):
    with path.open("x") as f:json.dump(value,f,indent=2);f.write("\n")

def write_status(path,value):
    # Only replace this run's newly created redacted status file, never a
    # grant or previous run's output. A crash leaves a stale sample detectable
    # by the separate overlap checker.
    with tempfile.NamedTemporaryFile(mode="w",prefix=".status-",dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        json.dump(value,f,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
    try:os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)

def status_value(identity,expires,prepared,first,elapsed,phase,sequence):
    # No peer ID, address, capabilities, token, or config contents.
    return {"schema":1,"scope":("owner full acquisition source redacted timing status" if identity.get("source_profile")=="full-acquisition" else "owner one-shot source redacted timing status"),**identity,
            "expires_at_utc":expires,"sample_utc":int(time.time()),"prepared_total_bytes":prepared,
            "first_prepared_elapsed_ms":first,"elapsed_since_ready_ms":elapsed,
            "state":phase,"sample_sequence":sequence}

def stop_process(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=25)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait(timeout=10)
    return p.poll() is not None

def source_profile(a):
    full=getattr(a,"serve_full",False)
    probe=getattr(a,"serve_probe",False)
    lease=getattr(a,"full_lease_seconds",None)
    need(not (full and probe),"probe and full source are mutually exclusive")
    if full:
        need(type(lease) is int and MIN_FULL_LEASE_SECONDS<=lease<=MAX_FULL_LEASE_SECONDS,
             "full source requires explicit bounded lease")
        return "full-acquisition",lease
    need(lease is None,"full lease requires explicit full source mode")
    return "one-shot-probe",None

def run(a,model_pin=PIN,model_size=SIZE,model_name=MODEL,allow_loopback=False,
        ready_seconds=IDLE_READY_SECONDS,hard_seconds=HARD_PROCESS_SECONDS,first_window=FIRST_WINDOW_MS,min_ready=3600,
        synthetic_full_lease=None):
    profile,lease=source_profile(a)
    full=profile=="full-acquisition"
    if full:
        need(os.geteuid()!=0,"full source requires a dedicated non-root isolated test account")
        if synthetic_full_lease is not None:
            need(allow_loopback and 10<=synthetic_full_lease<=60,"invalid synthetic full lease")
            lease=synthetic_full_lease
        ready_seconds=lease if synthetic_full_lease is not None else lease-60
        hard_seconds=lease+300
        min_ready=10 if synthetic_full_lease is not None else MIN_FULL_LEASE_SECONDS-60
        first_window=None
    else:
        need(synthetic_full_lease is None,"synthetic full lease only with full source mode")
    binary,model,pem,cfg,count=preflight(a,model_pin,model_size,allow_loopback)
    auth=owner_auth_path(getattr(a,"owned_relay_auth_file",None))
    direct=getattr(a,"direct_only",False);policy="disabled" if direct else "custom"
    sender_cc=requested_sender_cc(a);confirmed_sender_cc=None
    info={"scope":"local offline preflight; does not prove network readiness", "binary_sha256":a.binary_sha256,
          "source_sha":a.source_sha,"model_sha256":model_pin,"model_bytes":model_size,
          "recipient_public_sha256":a.recipient_sha256,"owned_relay_config_sha256":a.owned_relay_sha256,
          "owner_relay_count":count,"requested_relay_auth_configured":auth is not None,"upload_limit_bps":CAP,"result":"preflight-pass","source_profile":profile}
    if direct:info.update(relay_policy=policy,requested_udp_port=a.udp_port)
    if sender_cc is not None:info["requested_sender_congestion_control"]=sender_cc
    if not (a.serve_probe or full):
        print(json.dumps(info));return info
    out=Path(a.output_dir)
    out.mkdir(mode=0o700)
    p=None;port=None;revoked=False;reason="setup-failed";samples=[];stopped=False;armed=False
    identity=None;expires=None;first=None;last_prepared=0;ready_at=None
    # Work directory is new and ephemeral; never touch existing owner model
    # configuration, state, credentials, or any prior source process.
    with tempfile.TemporaryDirectory(prefix="bc-owner-source-",dir=out.parent) as tmp:
        root=Path(tmp);cert=root/"recipient.pem";cert.write_bytes(pem)
        home=root/"home";home.mkdir(mode=0o700)
        env={"PATH":os.environ["PATH"],"HOME":str(home),"TOKIO_WORKER_THREADS":"2",
             "BURNCLOUD_HOST":"127.0.0.1:0","BURNCLOUD_MODELS":str(root/"models"),
             "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
             "BURNCLOUD_P2P":"direct" if direct else "relay",
             "BURNCLOUD_P2P_UPLOAD_BPS":str(CAP),"BURNCLOUD_P2P_PARALLELISM":"2"}
        if sender_cc is not None:env["BURNCLOUD_P2P_SENDER_CC"]=sender_cc
        if direct:env["BURNCLOUD_P2P_PORT"]=str(a.udp_port)
        else:env["BURNCLOUD_P2P_RELAY_URLS"]=cfg.decode("ascii")
        if auth is not None:env["BURNCLOUD_P2P_RELAY_AUTH_FILE"]=str(auth)
        private=root/"ticket.private"
        start=time.monotonic()
        try:
            need(sha(binary)==a.binary_sha256,"binary changed after preflight")
            with (root/"seed.log").open("xb") as log:
                p=subprocess.Popen(["timeout","--signal=TERM","--kill-after=20s",str(hard_seconds),str(binary),"serve"],
                                   env=env,cwd=root,stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
            while time.monotonic()-start<45:
                need(p.poll() is None,"owner source not running")
                match=re.search(r"http://127\.0\.0\.1:([0-9]+)",(root/"seed.log").read_text(errors="replace"))
                if match:
                    port=int(match.group(1));env["BURNCLOUD_HOST"]=f"http://127.0.0.1:{port}"
                    try:
                        runtime=api(port,"runtime")
                        if runtime.get("runtime")=="burncloud-node" and runtime.get("inference") is False:break
                    except (OSError,ValueError):pass
                time.sleep(.2)
            else:raise ValueError("owner source readiness timeout")
            check_auth_status(api(port,"p2p"),auth is not None)
            mf=root/"Modelfile";mf.write_text("FROM "+str(model)+"\n")
            subprocess.run([str(binary),"create",model_name,"-f",str(mf)],env=env,cwd=root,stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=180)
            M["verify_model_receipt"](api(port,"verify",{"model":model_name},timeout=60),model_pin,model_size)
            with private.open("xb") as opaque:
                subprocess.run([str(binary),"p2p","share",model_name],env=env,cwd=root,stdin=subprocess.DEVNULL,
                               stdout=opaque,stderr=subprocess.DEVNULL,check=True,timeout=60)
            state=api(port,"p2p")
            need(len(state["shares"])==1 and state["shares"][0]["digest"]=="sha256:"+model_pin
                 and state["shares"][0]["size"]==model_size,"unexpected source share scope")
            check_auth_status(state,auth is not None)
            confirmed_sender_cc=check_sender_cc(state,sender_cc)
            snapshot=observation(state,policy,CAP)
            # Never open, read, decode, or log the actual source grant.
            cipher_tmp=root/"sealed.cms";seal(private,cert,cipher_tmp);private.unlink()
            remaining=min(ready_seconds,hard_seconds-int(time.monotonic()-start)-60)
            need(remaining>=min_ready,"insufficient bounded idle credential lifetime")
            ready_at=time.monotonic();expires=int(time.time())+remaining
            cipher=out/"ticket.cms";os.replace(cipher_tmp,cipher)
            need(snapshot["prepared_total_bytes"]==0,"source prepared payload before ready handoff")
            identity={"cipher_sha256":sha(cipher),"model_sha256":model_pin,"model_bytes":model_size,
                      "recipient_public_sha256":a.recipient_sha256,"owned_relay_config_sha256":a.owned_relay_sha256,
                      "seed_binary_sha256":a.binary_sha256,"first_probe_stop_ms":first_window,"source_profile":profile,
                      "effective_ready_seconds":remaining}
            if full:identity.update(requested_full_lease_seconds=lease,shutdown_reserve_seconds=0 if synthetic_full_lease is not None else 60)
            if direct:identity["relay_policy"]=policy
            if sender_cc is not None:identity.update(requested_sender_congestion_control=sender_cc,confirmed_sender_congestion_control=confirmed_sender_cc)
            write_status(out/"status.json",status_value(identity,expires,0,None,0,"awaiting-first-payload",0))
            write_json(out/"receipt.json",{**info,**identity,"scope":("owner separately authorized full acquisition source; no WAN/data proof" if full else "owner one-shot probe seed only; no WAN/data proof"),
                       "result":"ready","expires_at_utc":expires,"initial_observation":snapshot,
                       "confirmed_relay_auth_configured":state.get("relay_auth_configured")})
            armed=True;reason="full-lease-ended" if full else "hard-deadline";first=None
            print("Owner bounded source ready; encrypted ticket and redacted receipt only.",flush=True)
            while p.poll() is None and time.monotonic()-ready_at<remaining:
                if full:
                    try:state=api(port,"p2p",timeout=max(.1,min(10,remaining-(time.monotonic()-ready_at))))
                    except (OSError,TimeoutError):
                        if time.monotonic()-ready_at>=remaining:break
                        raise
                else:state=api(port,"p2p")
                check_auth_status(state,auth is not None)
                check_sender_cc(state,sender_cc)
                snap=observation(state,policy,CAP)
                ms=int((time.monotonic()-ready_at)*1000)
                samples.append({"elapsed_ms":ms,**snap})
                need(len(samples)<=800,"bounded source observations")
                last_prepared=snap["prepared_total_bytes"]
                if first is None and last_prepared>0:first=ms
                write_status(out/"status.json",status_value(identity,expires,last_prepared,first,ms,
                             "awaiting-first-payload" if first is None else ("full-transfer-started" if full else "probe-started"),len(samples)))
                # Individual source goodput is NOT the aggregate gate. End the
                # one-shot after a bounded window irrespective of its speed.
                if first_window is not None and first is not None and ms-first>=first_window:
                    reason="one-shot-probe-window-ended";break
                interval=10 if not allow_loopback else .25
                time.sleep(max(0,min(interval,remaining-(time.monotonic()-ready_at))) if full else interval)
            if p.poll() is not None:reason="seed-ended"
        except KeyboardInterrupt:
            reason="operator-interrupted";raise
        except Exception:
            if armed:reason="source-error"
            raise
        finally:
            private.unlink(missing_ok=True)
            if p is not None and p.poll() is None and port is not None:
                try:
                    subprocess.run([str(binary),"p2p","unshare",model_name],env=env,cwd=root,stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=15)
                    revoked=api(port,"p2p").get("shares")==[]
                except Exception:pass
            if p is not None:
                stopped=stop_process(p)
                if port is not None:
                    try:api(port,"runtime",timeout=1)
                    except (OSError,ValueError):pass
                    else:stopped=False
            else:stopped=True
            if armed:
                write_status(out/"status.json",status_value(identity,expires,last_prepared,first,
                             int((time.monotonic()-ready_at)*1000),"stopped",len(samples)+1))
            stop_receipt={"scope":("one owned full acquisition source, no network acceptance" if full else "one owned probe source, no network acceptance"),"source_profile":profile,
                       "reason":reason,"armed":armed,"grant_revoked":revoked,
                       "owned_process_stopped":stopped,"sample_count":len(samples),"samples":samples}
            if sender_cc is not None:stop_receipt.update(requested_sender_congestion_control=sender_cc,confirmed_sender_congestion_control=confirmed_sender_cc)
            write_json(out/"stop-receipt.json",stop_receipt)
    need(stopped,"owned source process failed to stop")
    need(armed and revoked,"owner source did not finish with explicit revocation")
    return {"result":"full-source-stopped" if full else "probe-source-stopped","reason":reason,"grant_revoked":revoked,"owned_process_stopped":stopped}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("binary","model","recipient","output-dir"):p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--owned-relay-config",type=Path)
    p.add_argument("--owned-relay-sha256")
    p.add_argument("--direct-only",action="store_true",help="explicit direct source, no relay")
    p.add_argument("--udp-port",type=int,help="owner-approved dedicated already reachable UDP port (no firewall modifications)")
    p.add_argument("--sender-cc",choices=("cubic","bbr3"),help="explicit direct-only experiment; omitting preserves the candidate default")
    for key in ("binary-sha256","source-sha","recipient-sha256"):p.add_argument("--"+key,required=True)
    p.add_argument("--owned-relay-auth-file",type=Path,help="owner-private local file path; never send or print its contents")
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--serve-probe",action="store_true",help="explicitly start one owner-approved bounded private probe")
    modes.add_argument("--serve-full",action="store_true",help="separate owner-approved full transfer after probe pass; never auto-renews")
    p.add_argument("--full-lease-seconds",type=int,help="actual explicitly authorized ready lifetime (480–7200); requires --serve-full")
    a=p.parse_args()
    os.umask(0o077)
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    try:run(a)
    except KeyboardInterrupt:raise SystemExit("Owner source interrupted; cleanup attempted") from None
    except Exception as e:raise SystemExit("Owner source stopped: "+type(e).__name__) from None
