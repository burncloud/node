#!/usr/bin/env python3
"""Same-host real GGUF through two owned UDP impairment proxies.

Does not modify a firewall, qdisc, host routing or network namespace.
Only fresh loopback tickets and local test processes; no public relay.
The measured proxy traffic is not a physical link/NAT/WAN benchmark.
"""
import argparse
import base64
import heapq
import json
from pathlib import Path
import re
import runpy
import select
import socket
import sys
import tempfile
import threading
import time

B = runpy.run_path(str(Path(__file__).with_name("test-real-peer-resume.py")))
L = runpy.run_path(str(Path(__file__).with_name("test-live-peer-failover.py")))
SHA, SIZE = B["SHA"], B["SIZE"]
DIRECTIONS = ("receiver_to_source", "source_to_receiver")
DELAY_SECONDS = 0.015
DROP_EVERY = 100
MAX_QUEUE = 8192


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class Proxy:
    def __init__(self, source, *, delay=DELAY_SECONDS, drop_every=DROP_EVERY, forward_only_loss=False, bind_port=0):
        need(source[0] == "127.0.0.1" and 1 <= source[1] <= 65535, "not a test loopback source")
        need(0 <= delay <= .15 and 2 <= drop_every <= 1000 and type(forward_only_loss) is bool, "invalid impairment")
        need(type(bind_port) is int and (bind_port == 0 or 1024 <= bind_port <= 65535), "invalid loopback proxy port")
        self.source = source
        self.receiver = None
        self.delay = delay
        self.drop_every = drop_every
        self.forward_only_loss = forward_only_loss
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
        self.sock.bind(("127.0.0.1", bind_port))
        self.sock.setblocking(False)
        self.address = self.sock.getsockname()
        self.stop_event = threading.Event()
        self.failure = False
        self.metrics = {k: {"received_packets": 0, "intentionally_dropped": 0,
                            "delivered_packets": 0, "delivered_bytes": 0} for k in DIRECTIONS}
        self.max_pending = 0
        self.unexpected = 0
        self.pending_on_shutdown = 0
        self.thread = threading.Thread(target=self.work, daemon=True)
        self.thread.start()

    def work(self):
        queue, serial = [], 0
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                while queue and queue[0][0] <= now:
                    _, _, dst, direction, data = heapq.heappop(queue)
                    sent = self.sock.sendto(data, dst)
                    need(sent == len(data), "partial UDP send")
                    row = self.metrics[direction]
                    row["delivered_packets"] += 1
                    row["delivered_bytes"] += sent
                timeout = min(.01, max(0, queue[0][0]-now)) if queue else .01
                if not select.select([self.sock], [], [], timeout)[0]:
                    continue
                for _ in range(128):
                    try:
                        data, remote = self.sock.recvfrom(65536)
                    except BlockingIOError:
                        break
                    if not data or remote[0] != "127.0.0.1":
                        self.unexpected += 1
                        continue
                    if remote == self.source:
                        if self.receiver is None:
                            self.unexpected += 1
                            continue
                        direction, dst = DIRECTIONS[1], self.receiver
                    else:
                        if self.receiver is None:
                            self.receiver = remote
                        if remote != self.receiver:
                            self.unexpected += 1
                            continue
                        direction, dst = DIRECTIONS[0], self.source
                    row = self.metrics[direction]
                    row["received_packets"] += 1
                    if row["received_packets"] % self.drop_every == 0 and (not self.forward_only_loss or direction == DIRECTIONS[1]):
                        row["intentionally_dropped"] += 1
                        continue
                    serial += 1
                    need(len(queue) < MAX_QUEUE, "proxy queue overflow")
                    heapq.heappush(queue, (time.monotonic()+self.delay, serial, dst, direction, data))
                    self.max_pending = max(self.max_pending, len(queue))
        except Exception:
            # No address, packet, capability or raw exception is reported.
            self.failure = True
        finally:
            self.pending_on_shutdown = len(queue)

    def stop(self):
        self.stop_event.set()
        self.thread.join(3)
        need(not self.thread.is_alive(), "proxy shutdown timeout")
        self.sock.close()

    def receipt(self):
        need(not self.failure and self.unexpected == 0, "proxy compromised or failed")
        return {"directions": self.metrics, "peak_pending_packets": self.max_pending,
                "pending_on_shutdown": self.pending_on_shutdown,
                "unexpected_datagrams": self.unexpected, "proxy_failure": self.failure}


def rewrite_owned_ticket(ticket, proxy_address=None, *, sha=SHA, size=SIZE, allow_loopback_ipv6=False, small_pieces=False, expected_index=None):
    # The test source is owned by this harness. Only the local IP address
    # changes. The authenticated identity, capability and weight/piece pin stay
    # byte-for-byte equal. Never modify any externally supplied capability.
    prefix = "burncloud2_" if small_pieces else "burncloud1_"
    need(type(small_pieces) is bool and ticket.startswith(prefix) and len(ticket) <= 8192, "unexpected owned ticket format")
    need(not small_pieces or proxy_address is None, "small-piece comparison must use direct loopback identity")
    raw = ticket.split("_", 1)[1]
    obj = json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
    need(set(obj) == {"addr","cap","content"} and set(obj["addr"]) == {"id","addrs"} and
         re.fullmatch(r"[0-9a-f]{64}", obj["addr"]["id"]) and
         re.fullmatch(r"[0-9a-f]{64}", obj["cap"]), "unexpected owned ticket identity")
    addrs = obj["addr"]["addrs"]
    need(type(allow_loopback_ipv6) is bool and isinstance(addrs,list)
         and 1<=len(addrs)<=(2 if allow_loopback_ipv6 else 1),
         "test source not exact loopback")
    v4=[];v6=[]
    for item in addrs:
        need(isinstance(item,dict) and set(item)=={"Ip"}
             and isinstance(item["Ip"],str),"test source not exact loopback")
        a=item["Ip"]
        m=re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})",a)
        if m:
            v4.append(int(m.group(1)))
        else:
            m=re.fullmatch(r"\[::1\]:([0-9]{1,5})",a) if allow_loopback_ipv6 else None
            need(m is not None,"test source not exact loopback")
            v6.append(int(m.group(1)))
    need(len(v4)==1 and len(v6)<=1 and all(1<=port<=65535 for port in v4+v6),
         "wrong source port")
    source=("127.0.0.1",v4[0])
    need(obj["content"]["digest"] == "sha256:"+sha and obj["content"]["size"] == size, "wrong weight pin")
    if small_pieces:
        need(set(obj["content"])=={"digest","size","index","layout"} and obj["content"]["layout"]=="v2-1m",
             "experimental source did not advertise exact layout")
    else:
        need(set(obj["content"])=={"digest","size","index"},"legacy source geometry changed")
    if expected_index is not None:
        need(obj["content"]["index"]=="sha256:"+expected_index,"source table differs from independent fixture")
    if proxy_address is None:
        return source
    need(proxy_address[0]=="127.0.0.1" and 1<=proxy_address[1]<=65535 and proxy_address != source,
         "not a fresh loopback test proxy")
    obj["addr"]["addrs"] = [{"Ip": f"127.0.0.1:{proxy_address[1]}"}]
    encoded = base64.urlsafe_b64encode(json.dumps(obj,separators=(",",":")).encode()).rstrip(b"=").decode("ascii")
    return "burncloud1_"+encoded


def run(args):
    need(sys.platform=="linux" and __debug__, "native Linux with asserts required")
    binary, fixture = args.binary.resolve(strict=True), args.fixture.resolve(strict=True)
    m=json.loads(args.manifest.read_text())
    need(m["source_sha"] == args.source_sha and re.fullmatch(r"[0-9a-f]{40}",args.source_sha)
         and m["result"]=="bytes-verified" and m["packaging_tree"]=="clean"
         and m["binary_sha256"]==B["digest"](binary), "exact candidate mismatch")
    need(fixture.stat().st_size==SIZE and B["digest"](fixture)==SHA, "fixture mismatch")
    daemons, proxies = [], []
    with tempfile.TemporaryDirectory(prefix="burncloud-udp-impaired-owned-") as td:
        root=Path(td)
        try:
            originals, rewritten, ids = [],[],[]
            for label in ("a","b"):
                source=B["Daemon"](root/("source-"+label),"direct",binary,fixture,2*1024*1024)
                daemons.append(source)
                t=source.seed()
                originals.append(t)
                ids.append(source.status()["node_id"])
                proxy=Proxy(rewrite_owned_ticket(t))
                proxies.append(proxy)
                rewritten.append(rewrite_owned_ticket(t,proxy.address))
            need(ids[0]!=ids[1], "sources are not independent identities")
            receiver=B["Daemon"](root/"receiver","receive-direct",binary,fixture)
            daemons.append(receiver)
            B["verify_status"](receiver.status())
            name="udp-impaired:latest"
            start=time.monotonic()
            response=receiver.api("/api/p2p/fetch",{"model":name,"tickets":rewritten,"stream":False},120)
            elapsed=round((time.monotonic()-start)*1000)
            need(response["status"]=="success", "actual peer fetch incomplete")
            last, counts=L["complete"](receiver,name)
            need(set(counts)==set(ids) and min(counts.values())>0, "both sources did not contribute")
            need(all(row["sampled_route_bytes"]["direct"]==row["bytes"] for row in last["sources"]),
                 "non-direct verified piece path")
            dimensions=B["verify_embedding"](receiver.api("/api/embed",{"model":name,"input":"verified impaired peer GGUF"},120))
            L["no_persistence"](receiver,originals+rewritten)
            source_metrics=[]
            for i,proxy in enumerate(proxies):
                proxy.stop()
                r=proxy.receipt()
                outbound=r["directions"]["source_to_receiver"]
                need(outbound["intentionally_dropped"]>0 and outbound["delivered_bytes"] >= counts[ids[i]],
                     "proxy traffic cannot substantiate impairment for this source")
                r["verified_piece_bytes"]=counts[ids[i]]
                source_metrics.append(r)
            for d in daemons[:-1]:
                L["revoke"](d)
            report={"schema":1,"result":"pass","scope":"same-host local user-space UDP impairment; no assertion of no path migration, physical network, NAT, WAN, GPU or production",
                    "candidate":m,"weight_sha256":SHA,"weight_bytes":SIZE,
                    "delay_ms_each_direction":int(DELAY_SECONDS*1000),"drop_every_packet_per_direction":DROP_EVERY,
                    "source_metrics":source_metrics,"elapsed_ms":elapsed,
                    "origin_bytes":last["origin_bytes"],"reused_bytes":last["reused_bytes"],
                    "verified_piece_bytes":last["peer_bytes"],"embedding_dimensions":dimensions,
                    "receiver_no_persisted_capability_or_identity":True,"all_source_grants_revoked":True}
            with args.report.open("x",encoding="utf-8") as f:
                json.dump(report,f,indent=2);f.write("\n")
            print(json.dumps(report,sort_keys=True))
        finally:
            for d in reversed(daemons):
                d.stop(True)
            for proxy in proxies:
                if proxy.thread.is_alive():
                    proxy.stop()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("binary","fixture","manifest","report"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--source-sha",required=True)
    run(p.parse_args())
