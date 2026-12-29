#!/usr/bin/env python3
"""Bounded local source process control and private receiver execution.

Management endpoints remain loopback. Source holds are capped at twelve
minutes. Recorded process ID/start time are verified with a Linux pidfd
before cleanup. Reports contain only redacted actual benchmark data and a
run-salted kernel boot hash, not private tickets, addresses or credentials.
"""
import argparse,base64,contextlib,hashlib,ipaddress,json,os,re,select,signal,subprocess,tempfile,time
from pathlib import Path
import wan_ticket as w
import wan_route_observation as route_observation
import benchmark_owned_relay as owned_relay
import wan_relay_scope as relay_scope
import wan_relay_proof as relay_proof


def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def kernel_hash(ctx):
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    w.need(re.fullmatch(r"[0-9a-f-]{36}",boot),"kernel boot identity unavailable")
    return w.digest(w.encode({"run":ctx["run"],"attempt":ctx["attempt"],"candidate_source":ctx["candidate_source"],"boot":boot}))


def process_start(pid):
    # comm may include spaces and ')' so split after the final delimiter.
    raw=Path(f"/proc/{pid}/stat").read_text()
    fields=raw[raw.rfind(")")+2:].split()
    w.need(len(fields)>19,"process start identity unavailable")
    return fields[19]


def owned_relay_args(ctx, config_path):
    pin=ctx.get("owned_relay_config_sha256")
    config=owned_relay.load(config_path,pin,ctx["mode"])
    if config is None:
        return []
    return ["--owned-relay-config",str(config_path),"--owned-relay-sha256",pin]


def safe_source_start(ctx,binary,fixture,sender,source_dir,owned_relay_config=None):
    w.need(sha(binary)==ctx["binary_sha256"] and sha(fixture)==ctx["weight_sha256"] and fixture.stat().st_size==ctx["weight_size"],"source binary/fixture mismatch")
    relay_args=owned_relay_args(ctx,owned_relay_config)
    w.mkdir(source_dir)
    command=["python3",str(sender.resolve(strict=True)),"--binary",str(binary.resolve(strict=True)),
             "--binary-sha256",ctx["binary_sha256"],"--fixture",str(fixture.resolve(strict=True)),
             "--sha256",ctx["weight_sha256"],"--mode",{"receive-direct":"direct","receive-relay":"relay"}.get(ctx["mode"],ctx["mode"]),"--ticket-file",str(source_dir/"ticket"),
             "--report",str(source_dir/"raw-report.json"),"--hold-seconds","720","--upload-bps",str(8*1024**2),*relay_args]
    with (source_dir/"private.log").open("xb") as log:
        os.chmod(source_dir/"private.log",0o600)
        proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    try:
        identity={"pid":proc.pid,"start":process_start(proc.pid),"kernel":kernel_hash(ctx),"context":ctx}
        w.write_new(source_dir/"process.json",w.encode(identity))
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            w.need(proc.poll() is None,"source exited before readiness")
            if (source_dir/"ticket").is_file():
                w.validate_ticket(w.read_file(source_dir/"ticket",w.MAX_TICKET+1,private=True).removesuffix(b"\n"))
                print("Authorized isolated source is ready; no ticket logged.")
                return
            time.sleep(.1)
        raise ValueError("source preparation timed out")
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=15)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        raise


def stop_source(ctx,source_dir,slot,report):
    w.check_slot(slot);w.private_dir(source_dir)
    identity=w.parse(w.read_file(source_dir/"process.json",w.MAX_JSON,private=True))
    w.need(set(identity)=={"pid","start","kernel","context"} and identity["context"]==ctx and
           identity["kernel"]==kernel_hash(ctx) and type(identity["pid"]) is int and identity["pid"]>1,"source process identity mismatch")
    pid=identity["pid"]
    try:fd=os.pidfd_open(pid)
    except ProcessLookupError:fd=None
    if fd is not None:
        try:
            # A reused PID must never be terminated.
            try:actual=process_start(pid)
            except FileNotFoundError:actual=None
            if actual is not None and actual==identity["start"]:
                try:signal.pidfd_send_signal(fd,signal.SIGTERM)
                except ProcessLookupError:pass
                poll=select.poll();poll.register(fd,select.POLLIN)
                w.need(bool(poll.poll(20000)),"source graceful stop did not finish before bound")
            elif actual is not None:
                w.need((source_dir/"raw-report.json").exists(),"source PID was reused without previous report")
        finally:os.close(fd)
    raw=w.parse(w.read_file(source_dir/"raw-report.json",96*1024))
    owned_relay.verify_receipt(ctx,raw)
    w.need(raw.get("share_revoked") is True and not (source_dir/"ticket").exists() and raw.get("binary_sha256")==ctx["binary_sha256"] and raw.get("weight_sha256")==ctx["weight_sha256"],"source grant not confirmed revoked or wrong candidate")
    w.need(isinstance(raw.get("local_node_id"),str) and w.HEX64.fullmatch(raw["local_node_id"]),"source identity absent")
    w.write_new(report,w.encode({"schema":1,"context":ctx,"slot":slot,"kernel":identity["kernel"],"source":raw}))
    print("Exact source stopped; private grant revoked.")


def ticket_route_counts(ticket):
    """Report only categories of addresses, never the address, port, ID or grant."""
    counts={"loopback":0,"non_global":0,"global":0,"relay":0,"unknown":0}
    try:
        encoded=ticket.split("_",1)[1]
        raw=base64.urlsafe_b64decode(encoded+"="*(-len(encoded)%4))
        addresses=json.loads(raw)["addr"]["addrs"]
        if not isinstance(addresses,list) or len(addresses)>64:
            raise ValueError()
    except (ValueError,KeyError,IndexError,TypeError):
        counts["unknown"]=1
        return counts
    for item in addresses:
        try:
            if not isinstance(item,dict) or len(item)!=1:
                raise ValueError()
            if set(item)=={"Relay"} and isinstance(item["Relay"],str):
                counts["relay"]+=1
                continue
            if set(item)!={"Ip"} or not isinstance(item["Ip"],str) or len(item["Ip"])>128:
                raise ValueError()
            host,port=item["Ip"].rsplit(":",1)
            if not port.isdecimal() or not 1<=int(port)<=65535:
                raise ValueError()
            ip=ipaddress.ip_address(host.strip("[]"))
            key="loopback" if ip.is_loopback else "global" if ip.is_global and not (ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local) else "non_global"
            counts[key]+=1
        except (ValueError,TypeError):
            counts["unknown"]+=1
    return counts


DIAG_PHASES={"preflight","startup","transfer","weight_verification","accounting",
             "embedding","isolation","shutdown","output_scan","report"}
DIAG_REASONS={"failure","http_error","no_reachable_peer_piece_table","wrong_ticket_content",
              "download_cancelled","too_many_transfers","request_timeout","request_error","transfer_incomplete",
              "loopback_refused","loopback_disconnected","loopback_reset","loopback_incomplete_response",
              "invalid_json_response","loopback_transport_error","observation_deadline",
              "invalid_source_accounting","insufficient_verified_sources","weight_verification_failed",
              "not_cold_peer_only","digest_mismatch"}


DIAG_STAGES={"none","unknown","finding peers","checking saved pieces","downloading verified pieces",
             "retrying piece on another source","verifying sha256 digest","using verified local weight"}
DIAG_TERMINAL_STATES={"none","success","interrupted"}
DIAG_SCOPES={"not_applicable","fetch_reply","status_poll","deadline","postcondition"}
DIAG_PROCESS_STATES={"not_started","running","exited","signaled"}


def validate_child_diagnostic(data,size):
    w.need(isinstance(data,dict) and set(data)=={"schema","result","phase","reason","http_status","peer_bytes_observed","observation","accounting"} and
           type(data["schema"]) is int and data["schema"]==4 and data["result"]=="inconclusive" and
           data["phase"] in DIAG_PHASES and data["reason"] in DIAG_REASONS and
           (data["http_status"] is None or type(data["http_status"]) is int and 100<=data["http_status"]<=599) and
           type(data["peer_bytes_observed"]) is int and 0<=data["peer_bytes_observed"]<=size,
           "invalid bounded receiver diagnostic")
    obs=data["observation"]
    w.need(isinstance(obs,dict) and set(obs)=={"scope","last_stage","terminal_state","endpoint_initialized","poll_samples",
                                              "receiver_parallelism","max_retries","process_before_cleanup","transfer_elapsed_ms",
                                              "verified_progress_events","first_verified_progress_ms","last_verified_progress_ms",
                                              "verified_peer_bytes_in_timed_polls","time_since_last_verified_progress_ms"} and
           isinstance(obs["scope"],str) and obs["scope"] in DIAG_SCOPES and
           isinstance(obs["last_stage"],str) and obs["last_stage"] in DIAG_STAGES and
           isinstance(obs["terminal_state"],str) and obs["terminal_state"] in DIAG_TERMINAL_STATES and
           (obs["endpoint_initialized"] is None or type(obs["endpoint_initialized"]) is bool) and
           type(obs["poll_samples"]) is int and 0<=obs["poll_samples"]<=65535 and
           (obs["receiver_parallelism"] is None or type(obs["receiver_parallelism"]) is int and 1<=obs["receiver_parallelism"]<=16) and
           type(obs["max_retries"]) is int and 0<=obs["max_retries"]<=2**32-1 and
           isinstance(obs["process_before_cleanup"],str) and obs["process_before_cleanup"] in DIAG_PROCESS_STATES and
           (obs["transfer_elapsed_ms"] is None or type(obs["transfer_elapsed_ms"]) is int and
            0<=obs["transfer_elapsed_ms"]<=86500000),
           "invalid bounded receiver observation")
    events=obs["verified_progress_events"]
    sampled_bytes=obs["verified_peer_bytes_in_timed_polls"]
    first,last,age=(obs[k] for k in ("first_verified_progress_ms","last_verified_progress_ms",
                                   "time_since_last_verified_progress_ms"))
    elapsed=obs["transfer_elapsed_ms"]
    w.need(type(events) is int and 0<=events<=obs["poll_samples"] and
           type(sampled_bytes) is int and 0<=sampled_bytes<=data["peer_bytes_observed"] and
           ((events==0 and sampled_bytes==0 and first is None and last is None and age is None) or
            (0<events<=sampled_bytes and type(first) is int and type(last) is int and
             0<=first<=last<=86500000 and (events!=1 or first==last) and
             ((elapsed is None and age is None) or
              (type(elapsed) is int and last<=elapsed and type(age) is int and age==elapsed-last)))),
           "invalid bounded receiver verified progress observation")
    acct=data["accounting"]
    if acct is not None:
        w.need(isinstance(acct,dict) and set(acct)=={"weight_verified","peer_bytes","origin_bytes","reused_bytes",
                      "positive_source_count","required_source_count","sampled_route_bytes","embedding_dimensions","receive_only_verified"}
               and acct["weight_verified"] is True
               and all(type(acct[k]) is int for k in ("peer_bytes","origin_bytes","reused_bytes","positive_source_count","required_source_count"))
               and acct["peer_bytes"]==size and acct["origin_bytes"]==acct["reused_bytes"]==0
               and 1<=acct["positive_source_count"]<=32 and 1<=acct["required_source_count"]<=32
               and (acct["embedding_dimensions"] is None or type(acct["embedding_dimensions"]) is int and acct["embedding_dimensions"]==384)
               and type(acct["receive_only_verified"]) is bool
               and (not acct["receive_only_verified"] or acct["embedding_dimensions"]==384),
               "invalid verified partial accounting")
        routes=acct["sampled_route_bytes"]
        w.need(isinstance(routes,dict) and set(routes)=={"direct","relay","unknown"} and
               all(type(v) is int and 0<=v<=size for v in routes.values()) and sum(routes.values())==size,
               "invalid aggregate route samples")
    if data["reason"]=="insufficient_verified_sources":
        w.need(acct is not None and acct["positive_source_count"]<acct["required_source_count"]
               and data["phase"]=="accounting" and data["peer_bytes_observed"]==size
               and obs["scope"]=="postcondition" and obs["terminal_state"]=="success",
               "invalid single-source-only observation")
    return data


class ReceiverFailure(ValueError):
    pass


def failure_receipt(ctx,report,diag,routes):
    w.write_new(report,w.encode({"schema":1,"context":ctx,"kernel":kernel_hash(ctx),
                                 "failure":diag,"ticket_route_counts":routes,
                                 "direct_route_assessment":route_observation.assessment(ctx["mode"],diag,routes)}))
    print("Receiver failed; wrote a bounded diagnostic only, no capability or address logged.")


def fallback_diagnostic(phase,reason):
    return {"schema":1,"result":"inconclusive","phase":phase,"reason":reason,
            "http_status":None,"peer_bytes_observed":0}


def receive(ctx,binary,receiver,public,private,bundle1,bundle2,report,relay_ownership=None,owned_relay_config=None):
    phase="candidate";routes=[]
    try:
        w.need(sha(binary)==ctx["binary_sha256"],"receiver candidate mismatch")
        restricted=ctx.get("network_profile")==w.RELAY_PROFILE
        w.need((relay_ownership is not None)==restricted,"restricted scope ownership path mismatch")
        relay_args=owned_relay_args(ctx,owned_relay_config)
        phase="authorization"
        t1=w.open_ticket(ctx,public,private,bundle1,1);t2=w.open_ticket(ctx,public,private,bundle2,2)
        w.need(t1!=t2,"duplicate capability")
        routes=[ticket_route_counts(t1),ticket_route_counts(t2)]
        phase="receiver_process"
        with tempfile.TemporaryDirectory(prefix="burncloud-wan-receive-") as t:
            result=Path(t)/"result.json";diagnostic=Path(t)/"diagnostic.json"
            # Previous receive-relay smoke prepared 3 pieces per source but
            # committed zero receiver bytes within the deadline. Run this
            # explicitly lower-lane synthetic trial to limit public dev/test
            # relay contention; differing hosted networks preclude causality.
            parallelism=2 if ctx["mode"]=="receive-relay" else 6
            cmd=["python3",str(receiver.resolve(strict=True)),"--binary",str(binary.resolve(strict=True)),
                 "--binary-sha256",ctx["binary_sha256"],"--sha256",ctx["weight_sha256"],"--size",str(ctx["weight_size"]),
                 "--mode",ctx["mode"],"--min-sources","2","--parallelism",str(parallelism),"--deadline","120","--report",str(result),
                 "--diagnostic",str(diagnostic),*relay_args]
            try:
                guard=relay_scope.scoped_udp_block(ctx,ownership_path=relay_ownership) if restricted else contextlib.nullcontext(None)
                with guard as isolation:
                    payload=(t1+"\n"+t2+"\n").encode()
                    if restricted:
                        rc=relay_scope.run_receiver_group(cmd,payload,145)
                    else:
                        rc=subprocess.run(cmd,input=payload,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=145).returncode
            except subprocess.TimeoutExpired:
                failure_receipt(ctx,report,fallback_diagnostic(phase,"child_timeout"),routes)
                raise ReceiverFailure("receiver child timed out") from None
            if rc!=0:
                try:
                    diag=validate_child_diagnostic(w.parse(w.read_file(diagnostic,2048)),ctx["weight_size"])
                    w.need(diag["observation"]["receiver_parallelism"] in (None,parallelism),"wrong receiver lane count")
                    if diag["accounting"] is not None:
                        a=diag["accounting"]
                        w.need(a["required_source_count"]==2,"wrong requested source threshold")
                        if ctx["mode"] in ("direct","receive-direct"):
                            w.need(a["sampled_route_bytes"]["relay"]==0,"direct diagnostic claims relay")
                        if diag["reason"]=="insufficient_verified_sources" and ctx["mode"] in ("receive-direct","receive-relay"):
                            w.need(a["embedding_dimensions"]==384 and a["receive_only_verified"] is True,
                                   "partial functional proof incomplete")
                except (OSError,ValueError,TypeError,KeyError):
                    diag=fallback_diagnostic(phase,"invalid_or_missing_diagnostic")
                failure_receipt(ctx,report,diag,routes)
                raise ReceiverFailure("receiver benchmark failed")
            raw=w.parse(w.read_file(result,96*1024))
            owned_relay.verify_receipt(ctx,raw)
        phase="proof"
        w.need(raw.get("binary_pin_verified") is True and raw.get("binary_sha256")==ctx["binary_sha256"] and
               type(raw.get("receiver_parallelism")) is int and raw["receiver_parallelism"]==parallelism and
               raw.get("weight_sha256")==ctx["weight_sha256"] and raw.get("peer_bytes")==ctx["weight_size"] and
               raw.get("origin_bytes")==raw.get("reused_bytes")==0 and raw.get("verified") is True and
               len(raw.get("sources",[]))==2,"receiver cold peer-only proof incomplete")
        if ctx["mode"] in ("receive-direct","receive-relay"):
            w.need(raw.get("receive_only_verified") is True and type(raw.get("embedding_dimensions")) is int and
                   raw["embedding_dimensions"]==384 and raw.get("receive_only_relay_allowed") is (ctx["mode"]=="receive-relay"),"receiver-only isolation/inference proof incomplete")
        envelope={"schema":1,"context":ctx,"kernel":kernel_hash(ctx),"receiver":raw}
        if restricted:
            relay_proof.verify_isolation(ctx,isolation)
            relay_proof.verify_routes(raw["sources"])
            envelope["isolation"]=isolation
        w.write_new(report,w.encode(envelope))
        print("Actual cold two-source receipt verified; no decrypted capability logged.")
    except ReceiverFailure:
        raise
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        failure_receipt(ctx,report,fallback_diagnostic(phase,"rejected"),routes)
        raise ReceiverFailure("receiver benchmark rejected") from None


def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="action",required=True)
    for action in ("start","stop","receive"):
        q=s.add_parser(action);q.add_argument("--context",type=Path,required=True)
        if action!="receive":q.add_argument("--source-dir",type=Path,required=True)
        if action!="stop":
            q.add_argument("--binary",type=Path,required=True)
            q.add_argument("--owned-relay-config",type=Path)
        if action=="start":q.add_argument("--fixture",type=Path,required=True);q.add_argument("--sender",type=Path,required=True)
        if action=="stop":q.add_argument("--slot",type=int,required=True);q.add_argument("--report",type=Path,required=True)
        if action=="receive":
            for name in ("receiver","public","private","bundle1","bundle2","report"):q.add_argument("--"+name,type=Path,required=True)
            q.add_argument("--relay-ownership",type=Path)
    a=p.parse_args();ctx=w.context(w.parse(w.read_file(a.context,w.MAX_JSON)))
    if a.action=="start":safe_source_start(ctx,a.binary,a.fixture,a.sender,a.source_dir,a.owned_relay_config)
    elif a.action=="stop":stop_source(ctx,a.source_dir,a.slot,a.report)
    else:receive(ctx,a.binary,a.receiver,a.public,a.private,a.bundle1,a.bundle2,a.report,a.relay_ownership,a.owned_relay_config)

if __name__=="__main__":
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError):
        raise SystemExit("Bounded WAN host operation rejected; no capability or credential logged.") from None
