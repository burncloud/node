#!/usr/bin/env python3
"""Controlled TLS peer data-plane comparator, not BurnCloud runtime or WAN.
Only numeric loopback synthetic peers; no user files/tickets or public network.
A caller-provided disposable namespace can apply TCP loss/delay. No firewall
changes here. SHA-256 verification is independent of TLS integrity.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import ssl
import struct
import tempfile
import threading
import time
from hostile_network_profiles import AGGREGATE_CAP,DURATION,PIECE,gate

# Reuse the exact standalone serial comparator's TLS/auth, validated sender,
# whole-piece deadline and exact stream primitives; only receiver request
# pipelining changes. No duplicate production transport.
BASE=runpy.run_path(str(Path(__file__).with_name("test-tls-peer-transport.py")))
COUNT=BASE["COUNT"];PORT=BASE["PORT"];MAGIC=BASE["MAGIC"]
need=BASE["need"];sha=BASE["sha"];exact=BASE["exact"];write_exact=BASE["write_exact"]
contexts=BASE["contexts"];serve=BASE["serve"]

def request_batch(index,total,pipeline):
    need(0<=index<total and 1<=pipeline<=8,"invalid request window")
    stop=min(total,index+pipeline)
    return b"".join(struct.pack(">I",i) for i in range(index,stop)),stop

def run(port,report,block_size,pipeline):
    with tempfile.TemporaryDirectory(prefix="bc-tls-lab-") as td:
        root=Path(td);src=root/"source.bin";dst=root/"receiver.bin"
        hashes=[];filehash=hashlib.sha256();blocks=COUNT*PIECE//block_size
        with src.open("xb") as f:
            for i in range(COUNT):
                data=bytes([i+1])*PIECE;f.write(data);filehash.update(data)
                hashes.extend(sha(data[j:j+block_size]) for j in range(0,PIECE,block_size))
        pin=filehash.digest();server_ctx,client_ctx,server_pin,client_pin=contexts(root)
        grant=secrets.token_bytes(32);revoked=threading.Event();stop=threading.Event();errors=[]
        server_stats={"authenticated_connections":0,"bounded_connection_failures":0,"whole_piece_write_deadlines":0,"fully_sent_bytes":0}
        lock=threading.Lock();progress={"bytes":0,"raw_bytes":0,"first":None,"verified":0,"retries":0,"connect_ms":[],"peak_requested_blocks":0}
        listener=socket.socket();listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);listener.bind(("127.0.0.1",port));listener.listen(2);listener.settimeout(.2)
        start=time.monotonic();deadline=start+DURATION
        thread=threading.Thread(target=serve,args=(listener,server_ctx,client_pin,src,grant,pin,deadline+5,revoked,server_stats,errors,blocks,block_size),daemon=True);thread.start()
        def receive():
            index=0
            with dst.open("xb") as f:
                while time.monotonic()<deadline and not stop.is_set() and index<blocks:
                    try:
                        began=time.monotonic()
                        with socket.create_connection(("127.0.0.1",port),timeout=4) as raw:
                            tcp_ms=round((time.monotonic()-began)*1000,2)
                            with lock:progress["connect_ms"].append(tcp_ms)
                            with client_ctx.wrap_socket(raw,server_hostname="127.0.0.1") as sock:
                                need(hmac.compare_digest(sha(sock.getpeercert(binary_form=True)),server_pin),"server pin mismatch")
                                sock.setblocking(False)
                                write_exact(sock,MAGIC+grant+pin,min(deadline,time.monotonic()+10),stop)
                                while index<blocks and not stop.is_set() and time.monotonic()<deadline:
                                    requests,batch_end=request_batch(index,blocks,pipeline)
                                    write_exact(sock,requests,min(deadline,time.monotonic()+180),stop)
                                    with lock:progress["peak_requested_blocks"]=max(progress["peak_requested_blocks"],batch_end-index)
                                    # A single authenticated connection, one ordered
                                    # response per request, no parallel TCP flows.
                                    # Persist only independently verified complete
                                    # blocks; retry from next index on interruption.
                                    while index<batch_end:
                                        end=min(deadline,time.monotonic()+180)
                                        length=struct.unpack(">I",exact(sock,4,end))[0];need(length==block_size,"piece length mismatch")
                                        body=bytearray()
                                        while len(body)<length:
                                            data=exact(sock,min(65536,length-len(body)),end);body.extend(data)
                                            with lock:progress["raw_bytes"]+=len(data);raw_total=progress["raw_bytes"]
                                            wait=start+raw_total/AGGREGATE_CAP-time.monotonic()
                                            if wait>0:stop.wait(wait)
                                            if stop.is_set() or time.monotonic()>=deadline:raise TimeoutError("test budget")
                                        need(hmac.compare_digest(sha(body),hashes[index]),"piece digest mismatch")
                                        f.write(body);f.flush();os.fsync(f.fileno());index+=1
                                        with lock:
                                            progress["bytes"]+=len(body);progress["verified"]=index
                                            if progress["first"] is None:progress["first"]=int((time.monotonic()-start)*1000)
                    except ValueError as e:
                        errors.append(type(e).__name__);return
                    except (OSError,EOFError,TimeoutError,ssl.SSLError):
                        if time.monotonic()>=deadline or stop.is_set():break
                        with lock:progress["retries"]+=1
                        stop.wait(1)
        worker=threading.Thread(target=receive,daemon=True);worker.start();samples=[]
        while time.monotonic()<deadline:
            with lock:row={"elapsed_ms":int((time.monotonic()-start)*1000),"peer_bytes":progress["bytes"],"origin_bytes":0}
            samples.append(row);time.sleep(min(1,max(0,deadline-time.monotonic())))
        end_ms=int((time.monotonic()-start)*1000)
        with lock:
            peer=progress["bytes"];first=progress["first"]
        samples.append({"elapsed_ms":end_ms,"peer_bytes":peer,"origin_bytes":0})
        stop.set();revoked.set();worker.join(6);thread.join(6);listener.close()
        need(not worker.is_alive() and not thread.is_alive(),"fixture process did not stop")
        disk=0
        if dst.exists():
            with dst.open("rb") as f:
                for idx in range(dst.stat().st_size//block_size):
                    data=f.read(block_size);need(hmac.compare_digest(sha(data),hashes[idx]),"disk rehash mismatch");disk+=len(data)
                need(f.read(1)==b"","unverified partial tail")
        full=disk==COUNT*PIECE
        if full:need(sha(dst.read_bytes())==pin,"whole-file SHA mismatch")
        evidence=server_stats["authenticated_connections"]>0 and not errors and disk>=peer and peer>0
        result={"scope":"synthetic standalone TLS comparator only, not Node integration or WAN","elapsed_ms":end_ms,
                "fixture_bytes":COUNT*PIECE,"block_size":block_size,"pipeline_size":pipeline,"piece_table_scope":"independently precomputed synthetic content commitments, not an implemented Node ticket","fixture_sha256":pin.hex(),"peer_bytes":peer,"origin_bytes":0,
                "disk_verified_bytes":disk,"first_verified_ms":first,"full_hash_verified":full,
                "auth":"TLS1.3, mutual certificate trust + DER pins + expiring memory-only synthetic grant",
                "aggregate_cap_bps":AGGREGATE_CAP,"retained_owner_control":True,
                "gate":gate(samples,peer,end_ms,first,0,disk,evidence,full),"server":server_stats,
                "receiver":{k:v for k,v in progress.items() if k!="bytes"},"errors":errors,"samples":samples}
        with report.open("x") as f:json.dump(result,f,indent=2)
        print(json.dumps({k:v for k,v in result.items() if k!="samples"},indent=2))
        need(not errors,"fixture integrity failure")

def self_test():
    BASE["self_test"]()
    req,end=request_batch(3,6,8)
    need(end==6 and struct.unpack(">III",req)==(3,4,5),"bounded window at tail")
    req,end=request_batch(0,20,8)
    need(end==8 and struct.unpack(">8I",req)==tuple(range(8)),"exact ordered window")
    print("2 pipelined request-window controls passed")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--port",type=int,default=PORT);p.add_argument("--report",type=Path);p.add_argument("--block-size",type=int,choices=(256*1024,PIECE),default=PIECE);p.add_argument("--pipeline",type=int,choices=(1,4,8),default=1);p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(a.report is not None and 1024<=a.port<=65535,"explicit fixture output required")
            need(a.pipeline==1 or a.block_size==256*1024,"pipelining comparator uses small blocks only")
            run(a.port,a.report,a.block_size,a.pipeline)
    except Exception as e:raise SystemExit("TLS comparator failed: "+type(e).__name__) from None
