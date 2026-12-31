#!/usr/bin/env python3
"""Actual same-run candidate direct-only owner helper, isolated synthetic proof."""
import argparse,hashlib,json,os,re,runpy,socket,struct,subprocess,tempfile,time,urllib.request,signal
from pathlib import Path

def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def fixture(path):
    piece=4*1024**2
    def text(s):
        b=s.encode()
        return struct.pack("<Q",len(b))+b
    h=b"GGUF"+struct.pack("<IQQ",3,1,1)+text("general.architecture")+struct.pack("<I",8)+text("llama")
    h+=text("test.weight")+struct.pack("<IQIQ",1,2*piece//4,0,0)
    h+=b"\0"*((-len(h))%32)
    with path.open("xb") as f:
        f.write(h)
        f.write(bytes([29])*piece)
        f.write(bytes([31])*piece)
    return sha(path),path.stat().st_size


def env(root):
    keys=("SystemRoot","WINDIR","PATH","TEMP","TMP","COMSPEC","PATHEXT",
          "ProgramFiles","ProgramFiles(x86)","OS","SystemDrive","PROGRAMDATA",
          "ALLUSERSPROFILE","USERNAME","USERDOMAIN","COMPUTERNAME","HOMEDRIVE","HOMEPATH")
    e={k:os.environ[k] for k in keys if k in os.environ}
    e.update(HOME=str(root),USERPROFILE=str(root),APPDATA=str(root/"roaming"),
             LOCALAPPDATA=str(root/"local"),BURNCLOUD_MODELS=str(root/"models"),
             BURNCLOUD_REGISTRY="off",BURNCLOUD_LLAMA_ENGINE_DIR="off",
             BURNCLOUD_P2P="receive-direct",BURNCLOUD_HOST="127.0.0.1:0",
             BURNCLOUD_P2P_UPLOAD_BPS=str(16*1024**2),TOKIO_WORKER_THREADS="2")
    return e


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)


def receiver(root,binary,ticket,pin,size,expect,parallelism=None):
    root.mkdir()
    e=env(root)
    if parallelism is not None:e["BURNCLOUD_P2P_PARALLELISM"]=str(parallelism)
    log=root/"receiver.log"
    with log.open("wb") as out:
        p=subprocess.Popen([str(binary),"serve"],cwd=root,env=e,
                           stdin=subprocess.DEVNULL,stdout=out,stderr=out)
    try:
        deadline=time.monotonic()+30;host=None
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while time.monotonic()<deadline:
            need(p.poll() is None,"receiver failed to start")
            try:
                match=re.search(rb"http://127\.0\.0\.1:[0-9]+",log.read_bytes())
                if match:
                    host=match.group().decode()
                    with opener.open(host+"/api/runtime",timeout=2) as result:
                        if json.load(result).get("inference") is False:break
            except OSError:pass
            time.sleep(.15)
        else:raise ValueError("receiver readiness timeout")
        e["BURNCLOUD_HOST"]=host
        if parallelism is not None:
            with opener.open(host+"/api/p2p",timeout=4) as result:initial=json.load(result)
            need(initial.get("parallelism")==parallelism and initial.get("receive_only") is True,"actual receive parallelism mismatch before ticket")
        with ticket.open("rb") as input:
            q=subprocess.run([str(binary),"p2p","fetch","one-shot-copy","--sha256",pin,
                              "--bytes",str(size),"-"],env=e,cwd=root,stdin=input,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=35)
        with opener.open(host+"/api/p2p",timeout=4) as result:s=json.load(result)
        blob=root/"models"/"blobs"/("sha256-"+pin)
        need(s.get("receive_only") is True and not s.get("shares"),"receiver-only policy failure")
        if parallelism is not None:need(s.get("parallelism")==parallelism,"actual receive parallelism changed")
        if expect:
            last=s.get("last") or {}
            need(q.returncode==0 and blob.is_file() and blob.stat().st_size==size and sha(blob)==pin,
                 "actual source did not send independently verified full file")
            need(last.get("peer_bytes")==size and last.get("origin_bytes")==last.get("reused_bytes")==0,
                 "unexpected source transfer accounting")
        else:
            need(q.returncode!=0 and not blob.exists() and (s.get("last") or {}).get("peer_bytes",0)==0,
                 "expired source remained usable")
    finally:stop(p)


def sustained_case(owner,a,root,binary,pem,key,pin,size):
    # Local synthetic time only. The actual operator CLI cannot choose this
    # shortened duration, and never starts this profile automatically.
    for bad in (None,479,7201):
        a.serve_probe=False;a.serve_full=True;a.full_lease_seconds=bad
        try:owner["source_profile"](a)
        except ValueError:pass
        else:raise ValueError("invalid full lease accepted")
    a.full_lease_seconds=7200;a.serve_probe=True
    try:owner["source_profile"](a)
    except ValueError:pass
    else:raise ValueError("mixed profiles accepted")
    a.serve_probe=False
    a.sender_cc="bbr3"
    need(owner["source_profile"](a)==("full-acquisition",7200),"explicit full profile")
    out=root/"full-receipts";a.output_dir=out
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1",0));a.udp_port=sock.getsockname()[1]
    pid=os.fork()
    if not pid:
        def interrupted(*_):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,interrupted)
        try:
            result=owner["run"](a,model_pin=pin,model_size=size,allow_loopback=True,
                                first_window=5000,synthetic_full_lease=25)
            os._exit(0 if result["result"]=="full-source-stopped" else 1)
        except BaseException:os._exit(1)
    finished=False
    try:
        deadline=time.monotonic()+45
        while not (out/"receipt.json").exists() and time.monotonic()<deadline:time.sleep(.25)
        need((out/"receipt.json").exists(),"full source not ready")
        receipt=json.loads((out/"receipt.json").read_text())
        need(receipt["source_profile"]=="full-acquisition" and receipt["first_probe_stop_ms"] is None and
             10<=receipt["effective_ready_seconds"]<=25 and receipt["requested_full_lease_seconds"]==25 and
             receipt["shutdown_reserve_seconds"]==0,"full ready receipt bounds")
        need(receipt.get("requested_sender_congestion_control")==receipt.get("confirmed_sender_congestion_control")=="bbr3","explicit actual source CC missing")
        cipher=out/"ticket.cms";opaque=root/"full-synthetic-ticket.private"
        need(sha(cipher)==receipt["cipher_sha256"],"full cipher mismatch")
        subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-recip",str(pem),
                        "-inkey",str(key),"-in",str(cipher),"-out",str(opaque)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        receiver(root/"full-receiver",binary,opaque,pin,size,True,parallelism=1)
        opaque.unlink()
        # Prove the full source is still active more than the synthetic
        # one-shot 5 s after first prepared bytes, rather than trusting CLI flags.
        until=time.monotonic()+12;observed=False
        while time.monotonic()<until:
            status=json.loads((out/"status.json").read_text())
            need(status.get("requested_sender_congestion_control")==status.get("confirmed_sender_congestion_control")=="bbr3","source status CC missing")
            first=status.get("first_prepared_elapsed_ms")
            if status["state"]=="full-transfer-started" and first is not None and status["elapsed_since_ready_ms"]-first>=5500:
                observed=True;break
            time.sleep(.25)
        need(observed,"full source did not remain active beyond probe cutoff")
        until=time.monotonic()+30
        while time.monotonic()<until:
            got,status=os.waitpid(pid,os.WNOHANG)
            if got:finished=True;need(status==0,"full source lifecycle failed");break
            time.sleep(.2)
        need(finished,"full source exceeded bounded lease")
        stopped=json.loads((out/"stop-receipt.json").read_text())
        need(stopped["reason"]=="full-lease-ended" and stopped["grant_revoked"] and
             stopped["owned_process_stopped"] and not list(root.glob("bc-owner-source-*")),"full source cleanup")
        need(stopped.get("requested_sender_congestion_control")==stopped.get("confirmed_sender_congestion_control")=="bbr3","stop receipt CC missing")
        return {"requested_sender_congestion_control":"bbr3","confirmed_sender_congestion_control":"bbr3","confirmed_receiver_parallelism":1,
                "full_profile_explicit":True,"full_profile_receipt_no_probe_cutoff":True,
                "full_source_beyond_probe_cutoff":True,"full_fixture_bytes":size,"full_origin_bytes":0,
                "full_independent_sha":True,"full_lease_revoked":True,"full_owned_process_stopped":True}
    finally:
        if not finished:
            os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)

def run(binary,manifest,report):
    m=json.loads(manifest.read_text());need(sha(binary)==m['binary_sha256'],'exact candidate mismatch')
    owner=runpy.run_path(str(Path(__file__).with_name('owner-model-probe-seed.py')))
    with tempfile.TemporaryDirectory(prefix='bc-owner-direct-synthetic-') as td:
        root=Path(td);model=root/'synthetic.gguf';pin,size=fixture(model)
        pem=root/'synthetic-public.pem';key=root/'synthetic-key.pem'
        subprocess.run(['openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=synthetic-only','-days','1','-keyout',str(key),'-out',str(pem)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        out=root/'receipts';a=argparse.Namespace(binary=binary,model=model,recipient=pem,owned_relay_config=None,owned_relay_sha256=None,owned_relay_auth_file=None,output_dir=out,binary_sha256=sha(binary),source_sha=m['source_sha'],recipient_sha256=sha(pem),direct_only=True,udp_port=port,serve_probe=False)
        # Preflight is offline; mixed settings or missing dedicated port fail closed.
        need(owner['run'](a,model_pin=pin,model_size=size,allow_loopback=True)['result']=='preflight-pass' and not out.exists(),'offline preflight side effect')
        a.udp_port=None
        try:owner['preflight'](a,model_pin=pin,model_size=size,allow_loopback=True)
        except ValueError:pass
        else:raise ValueError('missing approved port accepted')
        a.udp_port=port;a.owned_relay_config=root/'not-a-relay-config'
        try:owner['preflight'](a,model_pin=pin,model_size=size,allow_loopback=True)
        except ValueError:pass
        else:raise ValueError('mixed direct and relay flags accepted')
        a.owned_relay_config=None;a.serve_probe=True
        pid=os.fork()
        if not pid:
            def interrupted(*_):raise KeyboardInterrupt
            signal.signal(signal.SIGTERM,interrupted)
            try:owner['run'](a,model_pin=pin,model_size=size,allow_loopback=True,ready_seconds=65,hard_seconds=135,first_window=5000,min_ready=30);os._exit(0)
            except BaseException:os._exit(1)
        finished=False
        try:
            deadline=time.monotonic()+45
            while not (out/'receipt.json').exists() and time.monotonic()<deadline:time.sleep(.25)
            need((out/'receipt.json').exists(),'source not ready');receipt=json.loads((out/'receipt.json').read_text());need(receipt['relay_policy']=='disabled' and receipt['owner_relay_count']==0,'wrong route')
            cipher=out/'ticket.cms';need(sha(cipher)==receipt['cipher_sha256'],'cipher mismatch');opaque=root/'synthetic-ticket.private'
            subprocess.run(['openssl','cms','-decrypt','-binary','-inform','DER','-recip',str(pem),'-inkey',str(key),'-in',str(cipher),'-out',str(opaque)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            receiver(root/'receiver',binary,opaque,pin,size,True)
            opaque.unlink()
            until=time.monotonic()+20
            while time.monotonic()<until:
                got,status=os.waitpid(pid,os.WNOHANG)
                if got:finished=True;need(status==0,'source lifecycle failed');break
                time.sleep(.2)
            need(finished,'source did not finish bounded first-payload window')
            stop_receipt=json.loads((out/'stop-receipt.json').read_text());need(stop_receipt['grant_revoked'] and stop_receipt['owned_process_stopped'],'source did not stop and revoke')
            need(not list(root.glob('bc-owner-source-*')),'new source scratch remains')
            full_evidence=sustained_case(owner,a,root,binary,pem,key,pin,size)
            report.write_text(json.dumps({'result':'pass','scope':'synthetic same-host owner direct source, not WAN','source_sha':m['source_sha'],'binary_sha256':m['binary_sha256'],'fixture_sha256':pin,'fixture_bytes':size,'peer_bytes':size,'origin_bytes':0,'independent_full_sha256':True,'offline_preflight_no_service':True,'missing_port_refused':True,'mixed_relay_refused':True,'relay_disabled':True,'cipher_verified':True,'grant_revoked':True,'owned_process_stopped':True,'owned_scratch_removed':True,**full_evidence},indent=2))
            print('Owner direct-only source: actual full SHA, origin zero, CMS and stop proof passed')
        finally:
            if not finished:
                os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','manifest','report'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.manifest.resolve(strict=True),a.report)
    except Exception as e:raise SystemExit('Owner direct-only fixture failed: '+str(e)[:100]) from None
