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
import secrets
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from hostile_network_profiles import AGGREGATE_CAP,DURATION,PIECE,gate

COUNT=192
PORT=39178
MAGIC=b"BC-TLS-LAB1"

def need(ok,reason):
    if not ok:raise ValueError(reason)

def sha(data):return hashlib.sha256(data).digest()

def valid_claim(header,grant,pin,expiry,revoked):
    return (not revoked.is_set() and time.monotonic()<expiry
            and hmac.compare_digest(header,MAGIC+grant+pin))

def wait_socket(sock,read,deadline):
    remaining=deadline-time.monotonic()
    if remaining<=0:raise TimeoutError("bounded socket deadline")
    select.select([sock] if read else [],[] if read else [sock],[],min(.25,remaining))

def exact(sock,n,deadline):
    b=bytearray()
    while len(b)<n:
        if time.monotonic()>=deadline:raise TimeoutError("bounded read deadline")
        try:part=sock.recv(min(n-len(b),65536))
        except TimeoutError:continue
        except (ssl.SSLWantReadError,BlockingIOError):
            wait_socket(sock,True,deadline);continue
        except ssl.SSLWantWriteError:
            wait_socket(sock,False,deadline);continue
        if not part:raise EOFError("peer closed")
        b.extend(part)
    return bytes(b)

class WriteDeadline(TimeoutError):
    pass

def write_exact(sock,data,deadline,revoked):
    # One elapsed deadline for the whole piece, not a 1s sendall deadline
    # per chunk. Nonblocking SSL retry preserves the same buffer/offset until
    # SSL confirms bytes written; no unsafe replay of unknown plaintext.
    view=memoryview(data);offset=0
    while offset<len(view):
        if revoked.is_set():raise InterruptedError("fixture revoked")
        if time.monotonic()>=deadline:raise WriteDeadline("bounded whole-piece write")
        try:n=sock.send(view[offset:offset+65536])
        except (ssl.SSLWantWriteError,BlockingIOError):
            try:wait_socket(sock,False,deadline)
            except TimeoutError as e:raise WriteDeadline("bounded whole-piece write") from e
            continue
        except ssl.SSLWantReadError:
            try:wait_socket(sock,True,deadline)
            except TimeoutError as e:raise WriteDeadline("bounded whole-piece write") from e
            continue
        if not n:raise EOFError("peer closed during write")
        offset+=n

def cert(root,name):
    crt=root/(name+".pem");key=root/(name+".key")
    subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                    "-nodes","-days","1","-subj","/CN="+name,"-addext","subjectAltName=IP:127.0.0.1",
                    "-keyout",str(key),"-out",str(crt)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    key.chmod(0o600)
    return crt,key,sha(ssl.PEM_cert_to_DER_cert(crt.read_text()))

def contexts(root):
    sc,sk,sp=cert(root,"burncloud-lab-server");cc,ck,cp=cert(root,"burncloud-lab-client")
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.minimum_version=ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(sc,sk);server.load_verify_locations(cafile=str(cc));server.verify_mode=ssl.CERT_REQUIRED
    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);client.minimum_version=ssl.TLSVersion.TLSv1_3
    client.load_verify_locations(cafile=str(sc));client.load_cert_chain(cc,ck)
    return server,client,sp,cp

def serve(listener,ctx,client_pin,path,grant,pin,expiry,revoked,stats,errors,blocks,block_size):
    try:
        while not revoked.is_set() and time.monotonic()<expiry:
            try:raw,addr=listener.accept()
            except TimeoutError:continue
            with raw:
                need(addr[0]=="127.0.0.1","nonloopback connection")
                raw.settimeout(4)
                try:
                    with ctx.wrap_socket(raw,server_side=True) as sock,path.open("rb") as f:
                        sock.setblocking(False)
                        need(hmac.compare_digest(sha(sock.getpeercert(binary_form=True)),client_pin),"peer certificate mismatch")
                        header=exact(sock,len(MAGIC)+64,min(expiry,time.monotonic()+10))
                        need(valid_claim(header,grant,pin,expiry,revoked),"invalid fixture grant")
                        stats["authenticated_connections"]+=1
                        while not revoked.is_set() and time.monotonic()<expiry:
                            try:index=struct.unpack(">I",exact(sock,4,min(expiry,time.monotonic()+180)))[0]
                            except EOFError:break
                            need(index<blocks,"invalid chunk index")
                            f.seek(index*block_size);data=f.read(block_size);need(len(data)==block_size,"source piece length")
                            write_end=min(expiry,time.monotonic()+180)
                            write_exact(sock,struct.pack(">I",len(data)),write_end,revoked)
                            write_exact(sock,data,write_end,revoked)
                            stats["fully_sent_bytes"]+=len(data)
                except WriteDeadline:
                    if not revoked.is_set():
                        stats["whole_piece_write_deadlines"]+=1
                        stats["bounded_connection_failures"]+=1
                except (ssl.SSLError,OSError,EOFError,TimeoutError,ValueError):
                    if not revoked.is_set():stats["bounded_connection_failures"]+=1
    except Exception as e:errors.append(type(e).__name__)

def run(port,report,block_size):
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
        lock=threading.Lock();progress={"bytes":0,"raw_bytes":0,"first":None,"verified":0,"retries":0,"connect_ms":[]}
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
                                sock.settimeout(1);sock.sendall(MAGIC+grant+pin)
                                while index<blocks and not stop.is_set() and time.monotonic()<deadline:
                                    sock.sendall(struct.pack(">I",index))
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
                "fixture_bytes":COUNT*PIECE,"block_size":block_size,"piece_table_scope":"independently precomputed synthetic content commitments, not an implemented Node ticket","fixture_sha256":pin.hex(),"peer_bytes":peer,"origin_bytes":0,
                "disk_verified_bytes":disk,"first_verified_ms":first,"full_hash_verified":full,
                "auth":"TLS1.3, mutual certificate trust + DER pins + expiring memory-only synthetic grant",
                "aggregate_cap_bps":AGGREGATE_CAP,"retained_owner_control":True,
                "gate":gate(samples,peer,end_ms,first,0,disk,evidence,full),"server":server_stats,
                "receiver":{k:v for k,v in progress.items() if k!="bytes"},"errors":errors,"samples":samples}
        with report.open("x") as f:json.dump(result,f,indent=2)
        print(json.dumps({k:v for k,v in result.items() if k!="samples"},indent=2))
        need(not errors,"fixture integrity failure")

def self_test():
    grant=b"g"*32;pin=b"h"*32;revoked=threading.Event();expiry=time.monotonic()+1
    need(valid_claim(MAGIC+grant+pin,grant,pin,expiry,revoked),"valid grant")
    need(not valid_claim(MAGIC+b"x"*32+pin,grant,pin,expiry,revoked),"wrong grant")
    need(not valid_claim(MAGIC+grant+b"x"*32,grant,pin,expiry,revoked),"wrong content")
    need(not valid_claim(MAGIC+grant+pin,grant,pin,time.monotonic()-1,revoked),"expired grant")
    revoked.set();need(not valid_claim(MAGIC+grant+pin,grant,pin,expiry,revoked),"revoked grant")
    with tempfile.TemporaryDirectory() as d:
        contexts(Path(d))
    a,b=socket.socketpair()
    try:
        a.setblocking(False);b.setblocking(False);revoked.clear()
        write_exact(a,b"synthetic",time.monotonic()+1,revoked)
        need(exact(b,9,time.monotonic()+1)==b"synthetic","nonblocking exact stream mismatch")
        try:write_exact(a,b"x",time.monotonic()-1,revoked)
        except WriteDeadline:pass
        else:raise ValueError("write deadline not enforced")
        revoked.set()
        try:write_exact(a,b"x",time.monotonic()+1,revoked)
        except InterruptedError:pass
        else:raise ValueError("revoked write accepted")
    finally:a.close();b.close()
    print("9 TLS comparator authorization/context/whole-piece write controls passed")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--port",type=int,default=PORT);p.add_argument("--report",type=Path);p.add_argument("--block-size",type=int,choices=(256*1024,PIECE),default=PIECE);p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    try:
        if a.self_test:self_test()
        else:
            need(a.report is not None and 1024<=a.port<=65535,"explicit fixture output required")
            run(a.port,a.report,a.block_size)
    except Exception as e:raise SystemExit("TLS comparator failed: "+type(e).__name__) from None
