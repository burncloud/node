#!/usr/bin/env python3
"""Owner source local preflight controls and isolated synthetic lifecycle only."""
import argparse, hashlib, json, os, runpy, secrets, struct, subprocess, tempfile, threading, time
from pathlib import Path
from types import SimpleNamespace

S=runpy.run_path(str(Path(__file__).with_name("owner-model-probe-seed.py")))
need,sha=S["need"],S["sha"]
PIECE=4*1024**2
def make(root,binary,url):
    def txt(s):
        b=s.encode();return struct.pack("<Q",len(b))+b
    model=root/"synthetic.gguf"
    header=b"GGUF"+struct.pack("<IQQ",3,1,1)+txt("general.architecture")+struct.pack("<I",8)+txt("llama")
    header+=txt("test.weight")+struct.pack("<IQIQ",1,2*PIECE//4,0,0)
    header+=b"\0"*((-len(header))%32)
    with model.open("xb") as f:
        f.write(header);f.write(bytes([11])*PIECE);f.write(bytes([17])*PIECE)
    cert=root/"public.pem";key=root/"fixture-key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:3072","-nodes","-days","2","-sha256",
                    "-subj","/CN=BurnCloud-Inert-Owner-Fixture","-keyout",str(key),"-out",str(cert)],
                    check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    cfg=root/"owner-relay.cfg";cfg.write_text(url);cfg.chmod(0o600)
    a=SimpleNamespace(binary=binary,binary_sha256=sha(binary),source_sha="1"*40,model=model,
        recipient=cert,recipient_sha256=sha(cert),owned_relay_config=cfg,owned_relay_sha256=sha(cfg),
        output_dir=root/"output",serve_probe=False)
    return a,key,sha(model),model.stat().st_size

def controls():
    with tempfile.TemporaryDirectory(prefix="owner-preflight-inert-") as tmp:
        root=Path(tmp);binary=root/"inert";binary.write_bytes(b"#!/bin/sh\nexit 1\n");binary.chmod(0o700)
        a,_,pin,size=make(root,binary,"https://owner.example.invalid/")
        r=S["run"](a,pin,size)
        need(r["result"]=="preflight-pass" and not a.output_dir.exists(),"offline preflight side effect")
        for field,value in (("binary_sha256","0"*64),("recipient_sha256","0"*64),("owned_relay_sha256","0"*64)):
            prior=getattr(a,field);setattr(a,field,value)
            try:S["preflight"](a,pin,size)
            except ValueError:pass
            else:raise ValueError("bad preflight digest accepted")
            finally:setattr(a,field,prior)
        for bad in (b"https://aps1-1.relay.n0.iroh.link/",b"https://user:pass@owner.invalid/",b"http://owner.invalid/",b"https://owner.invalid/path"):
            try:S["verify_owner_urls"](bad)
            except ValueError:pass
            else:raise ValueError("bad owner URL accepted")
        a.owned_relay_config.chmod(0o644)
        try:S["preflight"](a,pin,size)
        except ValueError:pass
        else:raise ValueError("public relay configuration accepted")
        need(not a.output_dir.exists(),"negative preflight side effect")
        a.owned_relay_config.chmod(0o600)
        auth=root/"synthetic-auth.json";auth.write_bytes(b"not parsed by offline preflight");auth.chmod(0o600)
        a.owned_relay_auth_file=auth
        r=S["run"](a,pin,size)
        need(r["requested_relay_auth_configured"] is True and "confirmed_relay_auth_configured" not in r
             and str(auth) not in json.dumps(r),"offline auth must not read or expose the file")
        auth.chmod(0o644)
        try:S["preflight"](a,pin,size)
        except ValueError:pass
        else:raise ValueError("broad auth file accepted")
        auth.chmod(0o600)
        alias=root/"alias-auth";alias.symlink_to(auth)
        for bad in (alias,Path("relative"),root/"missing"):
            try:S["owner_auth_path"](bad)
            except ValueError:pass
            else:raise ValueError("invalid auth path accepted")
        hard=root/"hard-link";os.link(auth,hard)
        try:S["owner_auth_path"](auth)
        except ValueError:pass
        else:raise ValueError("hard-linked auth file accepted")
        hard.unlink()
        for state,expected in (({},False),({"relay_auth_configured":False},False),({"relay_auth_configured":True},True)):
            S["check_auth_status"](state,expected)
        for state,expected in (({},True),({"relay_auth_configured":False},True),({"relay_auth_configured":"true"},True),({"relay_auth_configured":True},False)):
            try:S["check_auth_status"](state,expected)
            except ValueError:pass
            else:raise ValueError("auth status mismatch accepted")
        a.sender_cc="bbr3"
        try:S["preflight"](a,pin,size)
        except ValueError:pass
        else:raise ValueError("explicit sender CC accepted on relay source")
        a.sender_cc=None
        for cc in ("cubic","bbr3"):
            need(S["requested_sender_cc"](SimpleNamespace(sender_cc=cc,direct_only=True))==cc,
                 "direct sender opt-in rejected")
            need(S["check_sender_cc"]({"sender_congestion_control":cc},cc)==cc,
                 "actual CC not confirmed")
        need(S["check_sender_cc"]({},None) is None,"legacy default must remain compatible")
        for state,cc in (({},"bbr3"),({"sender_congestion_control":"cubic"},"bbr3"),
                         ({"sender_congestion_control":True},"bbr3")):
            try:S["check_sender_cc"](state,cc)
            except ValueError:pass
            else:raise ValueError("missing or mismatched actual CC accepted")
        try:S["requested_sender_cc"](SimpleNamespace(sender_cc="unknown",direct_only=True))
        except ValueError:pass
        else:raise ValueError("unknown algorithm accepted")
        print("Offline owner readiness/refusal, explicit direct CC and auth metadata/status controls passed")

def actual(binary,relay,report,authenticated=False):
    G=runpy.run_path(str(Path(__file__).with_name("test-relay-endpoint-groups.py")))
    F=G["F"];Receiver=G["Receiver"]
    with tempfile.TemporaryDirectory(prefix="bc-owner-source-life-") as tmp:
        root=Path(tmp);relaydir=root/"relay";relaydir.mkdir()
        if authenticated:
            A=runpy.run_path(str(Path(__file__).with_name("test-owner-relay-auth.py")))
            token=secrets.token_urlsafe(40)
            proc,url=A["protected_relay"](relaydir,relay,token)
        else:
            proc,url=F["fixture_relay"](relaydir,relay,39193)
        rx=None;worker=None;result={}
        try:
            a,key,pin,size=make(root,binary,url);a.serve_probe=True
            if authenticated:a.owned_relay_auth_file=A['private_auth'](root,url,token)
            def serve():
                try:result["source"]=S["run"](a,pin,size,"synthetic-owner-probe:latest",True,
                              ready_seconds=45,hard_seconds=180,first_window=12000,min_ready=10)
                except BaseException as e:result["failure"]=type(e).__name__
            worker=threading.Thread(target=serve,daemon=True);worker.start()
            deadline=time.monotonic()+60
            receipt=a.output_dir/"receipt.json"
            while time.monotonic()<deadline and not receipt.exists():
                need("failure" not in result,"owned source readiness failed")
                time.sleep(.1)
            need(receipt.exists(),"owner readiness timeout")
            r=json.loads(receipt.read_text())
            initial=json.loads((a.output_dir/"status.json").read_text())
            need(initial["state"]=="awaiting-first-payload" and initial["prepared_total_bytes"]==0 and
                 initial["cipher_sha256"]==r["cipher_sha256"],"initial clean source status")
            need(r["result"]=="ready" and r["model_sha256"]==pin and r["model_bytes"]==size
                 and r["first_probe_stop_ms"]==12000 and r["owner_relay_count"]==1,"fixture source receipt")
            need(r.get("confirmed_relay_auth_configured") is authenticated and r.get("requested_relay_auth_configured") is authenticated,"actual source auth confirmation")
            # CI-owned synthetic grant only. Never inspect any real user ticket.
            cipher=a.output_dir/"ticket.cms";need(sha(cipher)==r["cipher_sha256"],"fixture ciphertext pin")
            plain=root/"synthetic.private"
            subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-in",str(cipher),
                            "-recip",str(a.recipient),"-inkey",str(key),"-out",str(plain)],
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=20)
            ticket=plain.read_text().strip();plain.unlink()
            rx=A["AuthNode"](root/"receiver",binary,url,token,True) if authenticated else Receiver(root/"receiver",binary,[url])
            if authenticated:need(rx.status().get("relay_auth_configured") is True,"actual receiver auth confirmation")
            name="synthetic-owner-probe:latest"
            result_rx=rx.api("/api/p2p/fetch",{"model":name,"tickets":[ticket],"stream":False},60)
            final=rx.status()["last"]
            need(result_rx.get("status")=="success" and final["peer_bytes"]==size and
                 final["origin_bytes"]==final["reused_bytes"]==0,"fixture actual receiver bytes")
            sources=final.get("sources",[])
            need(len(sources)==1 and sources[0]["sampled_route_bytes"]=={"direct":0,"relay":size,"unknown":0},
                 "fixture payload was not owned relay")
            blob=rx.root/"models"/"blobs"/("sha256-"+pin)
            need(blob.stat().st_size==size and sha(blob)==pin,"independent actual receiver SHA failed")
            worker.join(35)
            need(not worker.is_alive() and "failure" not in result,"bounded source stop failed")
            stop=json.loads((a.output_dir/"stop-receipt.json").read_text())
            need(stop["reason"]=="one-shot-probe-window-ended" and stop["grant_revoked"] and stop["owned_process_stopped"]
                 and stop["armed"] and stop["sample_count"]>0,"owned one-shot stop proof")
            status=json.loads((a.output_dir/"status.json").read_text())
            need(status["state"]=="stopped" and status["prepared_total_bytes"]>=size
                 and status["first_prepared_elapsed_ms"] is not None and
                 status["cipher_sha256"]==r["cipher_sha256"],"redacted final source status")
            need(sorted(p.name for p in a.output_dir.iterdir())==["receipt.json","status.json","stop-receipt.json","ticket.cms"],
                 "unexpected owner output")
            need(not list(root.glob("bc-owner-source-*")),"source private scratch persisted")
            data={"result":"pass","scope":"isolated loopback owner synthetic source lifecycle, no live/WAN/GPU",
                  "binary_sha256":sha(binary),"fixture_sha256":pin,"verified_bytes":size,
                  "origin_bytes":0,"relay_bytes":size,"independent_full_sha256":True,
                  "owner_source_stop_reason":stop["reason"],"grant_revoked":True,
                  "owned_process_stopped":True,"private_scratch_removed":True,"only_cipher_and_redacted_receipts":True,
                  "sender_sample_count":stop["sample_count"],"initial_zero_prepared_proven":True,"final_status_stopped":True}
            data["authenticated_relay_fixture"]=authenticated
            data["source_auth_configuration_confirmed"]=authenticated
            if authenticated:
                for item in (r,initial,stop,status,data):A["no_secret"](item,(token,))
                A["no_secret"]((rx.root/"node.log").read_bytes(),(token,))
                A["no_secret"]((relaydir/"relay.log").read_bytes(),(token,))
            report.write_text(json.dumps(data,indent=2))
            print("Actual isolated owner one-shot synthetic CMS -> verified relay transfer -> revoke/stop: PASS")
        finally:
            if rx:rx.stop()
            if worker and worker.is_alive():worker.join(50)
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--authenticated",action="store_true")
    for name in ("binary","relay","report"):p.add_argument("--"+name,type=Path)
    a=p.parse_args()
    try:
        if a.self_test:controls()
        else:
            need(all((a.binary,a.relay,a.report)),"fixture arguments")
            actual(a.binary.resolve(strict=True),a.relay.resolve(strict=True),a.report,a.authenticated)
    except Exception as e:raise SystemExit("Owner source fixture failed: "+type(e).__name__) from None
