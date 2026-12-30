"""Actual owned IPv4 loopback-only user-space hostile UDP proxy.
No external destinations/host route changes. Controlled drop reasons separate.
"""
import heapq
import random
import select
import socket
import threading
import time

DIRECTIONS=("receiver_to_source","source_to_receiver")
MAX_QUEUE=8192
QUEUE_DELAY_MAX=2.0

class SharedBottleneck:
    """One synthetic forward serialization queue for multiple local proxies."""
    def __init__(self,rate):
        if not 16384<=rate<=2*1024*1024:raise ValueError("invalid shared rate")
        self.rate=rate;self.next_due=0.0;self.lock=threading.Lock()
        self.admitted_bytes=0;self.admitted_packets=0;self.queue_drops=0
    def reserve(self,now,earliest,size):
        with self.lock:
            due=max(earliest,self.next_due)+size/self.rate
            if due-now>QUEUE_DELAY_MAX:
                self.queue_drops+=1;return None
            self.next_due=due;self.admitted_bytes+=size;self.admitted_packets+=1
            return due
    def receipt(self):
        with self.lock:
            return {"wire_rate_bps":self.rate,"admitted_bytes":self.admitted_bytes,
                    "admitted_packets":self.admitted_packets,"queue_drops":self.queue_drops}

class HostileProxy:
    def __init__(self,source,profile,seed,shared=None):
        if source[0]!="127.0.0.1" or not 1<=source[1]<=65535:raise ValueError("nonloopback source")
        self.source=source;self.profile=profile;self.rng=random.Random(seed);self.shared=shared
        self.receiver=None;self.arm_at=None;self.next_due=0.0
        self.sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
        self.sock.bind(("127.0.0.1",0));self.sock.setblocking(False);self.address=self.sock.getsockname()
        self.stop_event=threading.Event();self.failure=False;self.unexpected=0;self.peak_pending=0;self.pending_at_stop=0
        self.metrics={k:{"received_packets":0,"received_bytes":0,"loss_drops":0,"outage_drops":0,
                         "queue_drops":0,"delivered_packets":0,"delivered_bytes":0} for k in DIRECTIONS}
        self.thread=threading.Thread(target=self.work,daemon=True);self.thread.start()

    def arm(self,at):
        if self.arm_at is not None:raise ValueError("proxy already armed")
        self.arm_at=at

    def work(self):
        queue=[];serial=0
        try:
            while not self.stop_event.is_set():
                now=time.monotonic()
                while queue and queue[0][0]<=now:
                    _,_,dst,direction,data=heapq.heappop(queue)
                    if self.sock.sendto(data,dst)!=len(data):raise RuntimeError("partial datagram")
                    row=self.metrics[direction];row["delivered_packets"]+=1;row["delivered_bytes"]+=len(data)
                delay=min(.01,max(0,queue[0][0]-now)) if queue else .01
                if not select.select([self.sock],[],[],delay)[0]:continue
                for _ in range(128):
                    try:data,remote=self.sock.recvfrom(65536)
                    except BlockingIOError:break
                    if not data or remote[0]!="127.0.0.1" or self.arm_at is None:
                        self.unexpected+=1;continue
                    if remote==self.source:
                        if self.receiver is None:self.unexpected+=1;continue
                        direction,dst=DIRECTIONS[1],self.receiver
                    else:
                        if self.receiver is None:self.receiver=remote
                        if remote!=self.receiver:self.unexpected+=1;continue
                        direction,dst=DIRECTIONS[0],self.source
                    row=self.metrics[direction];row["received_packets"]+=1;row["received_bytes"]+=len(data)
                    now=time.monotonic();t=max(0,now-self.arm_at);forward=direction==DIRECTIONS[1]
                    if self.profile.blocked or (forward and self.profile.pause(t)):
                        row["outage_drops"]+=1;continue
                    if forward and self.profile.loss(row["received_packets"],self.rng):
                        row["loss_drops"]+=1;continue
                    due=now+self.profile.rtt(t)/2000
                    rate=self.profile.rate(t) if forward else None
                    if forward and self.shared:
                        due=self.shared.reserve(now,due,len(data))
                        if due is None:
                            row["queue_drops"]+=1;continue
                    if rate:
                        due=max(due,self.next_due)+len(data)/rate
                        if due-now>QUEUE_DELAY_MAX:
                            row["queue_drops"]+=1;continue
                        self.next_due=due
                    if len(queue)>=MAX_QUEUE:
                        row["queue_drops"]+=1;continue
                    serial+=1;heapq.heappush(queue,(due,serial,dst,direction,data));self.peak_pending=max(self.peak_pending,len(queue))
        except Exception:
            self.failure=True
        finally:self.pending_at_stop=len(queue)

    def stop(self):
        self.stop_event.set();self.thread.join(3)
        if self.thread.is_alive():raise RuntimeError("proxy shutdown timeout")
        self.sock.close()

    def receipt(self):
        if self.failure or self.unexpected:raise ValueError("owned proxy failed")
        for row in self.metrics.values():
            accounted=row["loss_drops"]+row["outage_drops"]+row["queue_drops"]+row["delivered_packets"]
            if accounted>row["received_packets"]:raise ValueError("invalid proxy packet counts")
        return {"directions":self.metrics,"peak_pending":self.peak_pending,"pending_at_stop":self.pending_at_stop,
                "unexpected_datagrams":self.unexpected,"failed":self.failure}
