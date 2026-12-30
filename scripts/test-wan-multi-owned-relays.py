#!/usr/bin/env python3
"""300s controlled multi-relay P2P: two owned authorized local routes.
Existing candidate's receiver force-relay option, distinct hybrid sources.
No real user ticket, firewall changes, external or paid relay, or WAN claim.
"""
import argparse,json,os,re,runpy,socket,subprocess,tempfile,threading,time
from pathlib import Path
from hostile_network_profiles import AGGREGATE_CAP,DURATION,gate
F=runpy.run_path(str(Path(__file__).with_name("test-wan-owner-force-relay.py")))
Node=F["Node"];M=F["M"];need=F["need"]

class MultiReceiver(Node):
    def __init__(self,root,binary,urls,parallelism=2):
        need(len(urls)==2 and len(set(urls))==2 and all(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/",u) for u in urls),"two distinct owned relay URLs required")
        need(parallelism in (1,2),"explicit bounded stream ceiling required")
        root.mkdir(mode=0o700);self.root=root;self.binary=binary
        self.env={"PATH":os.environ["PATH"],"HOME":str(root),"BURNCLOUD_MODELS":str(root/"models"),
                  "BURNCLOUD_REGISTRY":"off","BURNCLOUD_LLAMA_ENGINE_DIR":"off",
                  "BURNCLOUD_P2P":"receive-relay","BURNCLOUD_P2P_RELAY_URLS":",".join(urls),
                  "BURNCLOUD_P2P_RELAY_ONLY":"1","BURNCLOUD_P2P_PARALLELISM":str(parallelism),
                  "BURNCLOUD_P2P_DOWNLOAD_BPS":str(AGGREGATE_CAP),"BURNCLOUD_HOST":"127.0.0.1:0",
                  "TOKIO_WORKER_THREADS":"2"}
        log=root/"node.log";self.host=None
        with log.open("wb") as out:self.proc=subprocess.Popen([str(binary),"serve"],env=self.env,stdout=out,stderr=out)
        try:
            for _ in range(300):
                need(self.proc.poll() is None,"isolated receiver exited")
                match=re.search(r"http://127\.0\.0\.1:[0-9]+",log.read_text(errors="replace"))
                if match:
                    self.host=match.group();self.env["BURNCLOUD_HOST"]=self.host
                    if self.api("/api/runtime").get("inference") is False:return
                time.sleep(.1)
            raise ValueError("receiver readiness timeout")
        except BaseException:self.stop();raise

def route_counts(snapshot,ids):
    counts=[0]*len(ids)
    for source in snapshot.get("sources",[]):
        idx=ids.index(source["node_id"]);row=source["sampled_route_bytes"]
        need(row["direct"]==row["unknown"]==0 and row["relay"]==source["bytes"],"unexpected non-relay route")
        counts[idx]+=source["bytes"]
    need(sum(counts)==snapshot.get("peer_bytes",0) and snapshot.get("origin_bytes",0)==0,"invalid source totals")
    return counts

def run(binary,relay,report,parallelism=2,slow_upload_bps=0):
    need(slow_upload_bps in (0,256*1024),"explicit synthetic source cap required")
    need(F["prove_udp_reachable"](),"UDP baseline unavailable")
    with tempfile.TemporaryDirectory(prefix="bc-multi-relay-owned-") as tmp:
        root=Path(tmp);nodes=[];daemons=[];urls=[];tickets=[];ids=[];rx=None;worker=None;phase="fixture";ready_ms=[]
        try:
            model,pin,size=M["fixture"](root);outcome={};tcp_connect=[]
            for i,port in enumerate((39180,39181)):
                phase=f"relay-{i}-start"
                relayroot=root/f"relay-{i}";relayroot.mkdir()
                proc,url=F["fixture_relay"](relayroot,relay,port);daemons.append(proc);urls.append(url)
                measurements=[]
                for _ in range(5):
                    began=time.monotonic()
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=4):
                            measurements.append(round((time.monotonic()-began)*1000,2))
                    except OSError:measurements.append(None)
                tcp_connect.append(measurements)
                phase=f"source-{i}-start"
                upload_cap=slow_upload_bps if i==0 and slow_upload_bps else AGGREGATE_CAP
                node=Node(root/f"source-{i}",binary,"relay","cubic",local_relay=url,upload_cap=upload_cap);nodes.append(node)
                phase=f"source-{i}-import"
                mf=root/f"source-{i}.Modelfile";mf.write_text("FROM "+str(model)+"\n")
                node.cli("create","seed","-f",str(mf))
                proof=node.api("/api/verify",{"model":"seed"},timeout=60)
                need(proof.get("verified") is True and proof.get("digest")=="sha256:"+pin and proof.get("size")==size,"source pin mismatch")
                phase=f"source-{i}-hybrid-address-ready"
                began=time.monotonic();until=began+45
                # A noisy relay can take longer than Node's 5s online wait.
                # Only retry a missing hybrid advertisement on this owned
                # synthetic source; never ignore malformed content/addresses.
                while time.monotonic()<until:
                    ticket=node.cli("p2p","share","seed")
                    try:F["source_ticket_has_direct"](ticket,url,pin,size)
                    except ValueError as e:
                        if str(e)!="hybrid source did not advertise direct and owned relay":raise
                        time.sleep(1);continue
                    break
                else:raise ValueError("owned hybrid source relay readiness timeout")
                tickets.append(ticket);ready_ms.append(round((time.monotonic()-began)*1000))
                st=node.status();need(st.get("relay_policy")=="custom" and st.get("upload_limit_bps")==upload_cap,"source policy or cap mismatch");ids.append(st["node_id"])
            need(len(set(ids))==2,"not independent source identity")
            phase="receiver-readiness"
            rx=MultiReceiver(root/"receiver",binary,urls,parallelism);st=rx.status();need(st.get("receive_only") is True and st.get("relay_only") is True and st.get("relay_policy")=="custom","receiver explicit policy not confirmed")
            name="multi-relay-pilot:latest"
            def fetch():
                try:outcome["response"]=rx.api("/api/p2p/fetch",{"model":name,"tickets":tickets,"stream":False},DURATION+15)
                except Exception:outcome["failed"]=True
            phase="300-second-observation"
            start=time.monotonic();worker=threading.Thread(target=fetch,daemon=True);worker.start()
            samples=[];timeline=[];last={};next_sample=0;socket_checks=0
            while time.monotonic()-start<DURATION:
                st=rx.status();snap=(st.get("active")or[st.get("last")])[0]
                if snap:last=snap
                obs=st.get("network_observation")
                if obs is not None:
                    need(obs.get("bound_ipv4") is False and obs.get("bound_ipv6") is False,"unexpected IP socket")
                    socket_checks+=1
                ms=int((time.monotonic()-start)*1000);counts=route_counts(last,ids)
                row={"elapsed_ms":ms,"peer_bytes":sum(counts),"origin_bytes":0,"per_source_verified":counts,
                     "preferred_source_choices":last.get("preferred_source_choices",0)}
                samples.append(row)
                if ms>=next_sample:
                    timeline.append({"elapsed_ms":ms,"receiver":row,"sources":[M["M"]["sender_counts"](n.status()) for n in nodes]})
                    next_sample=ms+10000
                time.sleep(min(1,max(0,DURATION-(time.monotonic()-start))))
            ms=int((time.monotonic()-start)*1000)
            st=rx.status();snap=(st.get("active")or[st.get("last")])[0]
            if snap:last=snap
            counts=route_counts(last,ids);peer=sum(counts)
            samples.append({"elapsed_ms":ms,"peer_bytes":peer,"origin_bytes":0,"per_source_verified":counts,
                            "preferred_source_choices":last.get("preferred_source_choices",0)})
            full=outcome.get("response",{}).get("status")=="success" and peer==size
            sender=[M["M"]["sender_counts"](n.status()) for n in nodes]
            phase="disk-verification"
            rx.stop();worker.join(5);checked=M["disk_check"](rx.root,model,pin,size,peer,full)
            proof=(all(c>0 for c in counts) and socket_checks>0 and F["prove_udp_reachable"]()
                   and all(s.get("path",{}).get("kind")=="relay" for s in sender))
            for node in nodes:
                node.api("/api/p2p/unshare",{"model":"seed"});need(node.status().get("shares")==[],"grant not revoked")
            first=last.get("phases",{}).get("first_verified_peer_piece_ms")
            result={"scope":"controlled two authorized loopback relay paths; not WAN or automatic same-peer relay migration",
                    "binary_sha256":M["digest"](binary),"relay_binary_sha256":M["digest"](relay),
                    "fixture_sha256":pin,"elapsed_ms":ms,"peer_bytes":peer,"origin_bytes":0,
                    "reused_bytes":last.get("reused_bytes",0),"per_source_verified":counts,"receiver_no_ip_observations":socket_checks,
                    "udp_reachable":True,"shared_content_pin":True,"relay_coverage":proof,"disk_verified_bytes":checked,
                    "first_verified_ms":first,"full_hash_verified":full,"gate":gate(samples,peer,ms,first,0,checked,proof,full),
                    "stream_ceiling":parallelism,"source_upload_caps_bps":[slow_upload_bps or AGGREGATE_CAP,AGGREGATE_CAP],
                    "preferred_source_choices":last.get("preferred_source_choices",0),
                    "source_hybrid_ready_ms":ready_ms,"relay_tcp_connect_ms":tcp_connect,"sender":sender,"revoked":True,"samples":samples,"timeline":timeline}
            need(result["reused_bytes"]==0,"unexpected reused bytes")
            with report.open("x") as f:json.dump(result,f,indent=2)
            print(json.dumps({k:v for k,v in result.items() if k not in ("samples","timeline")},indent=2));need(proof,"multi-source relay route evidence absent")
        except Exception as e:
            # Fixed phase name and exception class only; no URLs/ticket/logs.
            print("multi-relay failure phase: "+phase+" ("+type(e).__name__+")",flush=True)
            raise
        finally:
            if rx:rx.stop()
            if worker:worker.join(5)
            for n in nodes:
                if n.proc.poll() is None:
                    try:n.api("/api/p2p/unshare",{"model":"seed"})
                    except Exception:pass
                    n.stop()
            for proc in daemons:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)

def self_test():
    source=lambda node,n:{"node_id":node,"bytes":n,"sampled_route_bytes":{"direct":0,"relay":n,"unknown":0}}
    frame={"peer_bytes":3,"origin_bytes":0,"sources":[source("a",1),source("b",2)]}
    need(route_counts(frame,["a","b"])==[1,2],"valid contribution mismatch")
    frame["sources"][0]["sampled_route_bytes"]["direct"]=1
    try:route_counts(frame,["a","b"])
    except ValueError:pass
    else:raise ValueError("direct route accepted")
    need(F["prove_udp_reachable"](),"local UDP proof failed")
    print("3 multi-relay fixture controls passed")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--self-test",action="store_true")
    p.add_argument("--parallelism",type=int,choices=(1,2),default=2)
    p.add_argument("--slow-upload-bps",type=int,choices=(0,256*1024),default=0)
    p.add_argument("--binary",type=Path);p.add_argument("--binary-sha256");p.add_argument("--relay-binary",type=Path);p.add_argument("--relay-binary-sha256");p.add_argument("--report",type=Path)
    a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(all((a.binary,a.binary_sha256,a.relay_binary,a.relay_binary_sha256,a.report)),"explicit exact candidate pins/output required")
            for path,pin in ((a.binary,a.binary_sha256),(a.relay_binary,a.relay_binary_sha256)):
                need(re.fullmatch(r"[0-9a-f]{64}",pin) and M["digest"](path)==pin,"fixture pin mismatch")
            run(a.binary.resolve(strict=True),a.relay_binary.resolve(strict=True),a.report,a.parallelism,a.slow_upload_bps)
    except Exception as e:raise SystemExit("multi-relay fixture failed: "+type(e).__name__) from None
