"""Reproducible, synthetic, owner-local network profiles.
No public network calls. Test definitions describe impairment, not guarantees.
"""
from dataclasses import dataclass
import random

DURATION = 300
AGGREGATE_CAP = 2*1024*1024
MIN_BPS = 512*1024
PIECE = 4*1024*1024
FIXTURE_PIECES = 192  # 768MiB; cannot complete 300 seconds at aggregate cap.
MIN_RECENT_MS = 120000
MAX_GAP_MS = 60000

@dataclass(frozen=True)
class Profile:
    rtt_ms:int
    loss_percent:float
    distribution:str="random"
    pauses:tuple=()
    rates:tuple=()
    variable_delays:tuple=()
    blocked:bool=False
    burst_offset:int=0

    def __post_init__(self):
        if not(200<=self.rtt_ms<=400 and 0<=self.loss_percent<=15 and
               self.distribution in ("random","periodic","burst") and 0<=self.burst_offset<100):
            raise ValueError("invalid synthetic impairment profile")
        for lo,hi in self.pauses:
            if not(0<=lo<hi<=DURATION):raise ValueError("invalid outage interval")
        for lo,hi,rate in self.rates:
            if not(0<=lo<hi<=DURATION and 16384<=rate<=AGGREGATE_CAP):
                raise ValueError("invalid synthetic rate interval")
        for lo,hi,delay in self.variable_delays:
            if not(0<=lo<hi<=DURATION and 200<=delay<=400):
                raise ValueError("invalid synthetic RTT interval")

    def rtt(self,t):
        return next((ms for lo,hi,ms in self.variable_delays if lo<=t<hi),self.rtt_ms)

    def rate(self,t):
        return next((v for lo,hi,v in self.rates if lo<=t<hi),None)

    def pause(self,t):
        return self.blocked or any(lo<=t<hi for lo,hi in self.pauses)

    def loss(self,n,rng):
        p=self.loss_percent/100
        if p<=0:return False
        if self.distribution=="random":return rng.random()<p
        # Deterministic period of 100 datagrams with distributed or burst loss.
        if self.distribution=="periodic":
            return int(n*p)!=int((n-1)*p)
        return (n-1+self.burst_offset)%100 < round(self.loss_percent)


@dataclass(frozen=True)
class Scenario:
    name:str
    paths:tuple
    expect_progress:bool=True
    description:str=""
    shared_rate:int|None=None
    parallelism:int|None=None
    neighbor_seed:bool=False

    def __post_init__(self):
        if self.shared_rate is not None and not (16384<=self.shared_rate<=AGGREGATE_CAP):
            raise ValueError("invalid shared wire capacity")
        if self.parallelism is not None and not (1<=self.parallelism<=4):
            raise ValueError("invalid experimental stream ceiling")
        if self.neighbor_seed and len(self.paths)!=1:raise ValueError("neighbor fixture expects one verified downstream peer")
        if self.shared_rate and any(p.rates for p in self.paths):
            raise ValueError("do not stack independent and shared caps")

SCENARIOS={
    "baseline-210":Scenario("baseline-210",(Profile(210,0),),description="fixture/device baseline without loss"),
    "low-loss-210":Scenario("low-loss-210",(Profile(210,1),),description="single independent lower-loss control"),
    "rtt200-loss5":Scenario("rtt200-loss5",(Profile(200,5),)),
    "rtt300-loss10":Scenario("rtt300-loss10",(Profile(300,10),)),
    "rtt400-loss15":Scenario("rtt400-loss15",(Profile(400,15),)),
    "rtt400-burst15-startup":Scenario("rtt400-burst15-startup",(Profile(400,15,"burst"),),description="burst starts with first packet; handshake starvation may occur"),
    "rtt400-burst15":Scenario("rtt400-burst15",(Profile(400,15,"burst",burst_offset=50),),description="first 50 packets can pass, then 15-packet burst per 100"),
    "mixed-path":Scenario("mixed-path",(Profile(210,6.25),Profile(210,1)),description="one high-loss and one healthy independent synthetic path"),
    "long-outage":Scenario("long-outage",(Profile(300,10,pauses=((55,130),)),Profile(210,1)),description="75s primary outage and independently healthy alternative"),
    "udp-throttled":Scenario("udp-throttled",(Profile(300,5,rates=((0,300,128*1024),)),),False,"sole controlled route physically below minimum"),
    "throttled-alternate":Scenario("throttled-alternate",(Profile(300,10,rates=((0,300,128*1024),)),Profile(210,1))),
    "variable-paths":Scenario("variable-paths",(Profile(200,5,rates=((60,180,128*1024),),variable_delays=((60,180,400),)),Profile(300,1,rates=((0,60,128*1024),(180,300,256*1024)),variable_delays=((0,60,400),(180,300,400))))),
    "shared-single-serial":Scenario("shared-single-serial",(Profile(210,1),),shared_rate=1024*1024,parallelism=1,description="one authenticated QUIC connection, one stream ceiling, controlled shared queue"),
    "shared-single-streams":Scenario("shared-single-streams",(Profile(210,1),),shared_rate=1024*1024,parallelism=4,description="same connection, up to four adaptive streams"),
    "shared-two-connections":Scenario("shared-two-connections",(Profile(210,1),Profile(210,1)),shared_rate=1024*1024,parallelism=2,description="two authenticated source connections sharing one capped queue"),
    "shared-severe-serial":Scenario("shared-severe-serial",(Profile(200,5),),shared_rate=1024*1024,parallelism=1,description="severe-loss single connection reference"),
    "shared-severe-two":Scenario("shared-severe-two",(Profile(200,5),Profile(200,5)),shared_rate=1024*1024,parallelism=2,description="severe-loss two connections sharing same capped wire capacity"),
    "neighbor-cache":Scenario("neighbor-cache",(Profile(210,1),),neighbor_seed=True,description="authorized neighbor acquires full pin over P2P, origin source revoked and stopped before cold downstream 300s"),
    "udp-blocked":Scenario("udp-blocked",(Profile(300,0,blocked=True),),False,"no authorized alternate; safe fail, observe whole budget"),
}
# These scenarios explicitly require actual authorized local test endpoints.
# Do not synthesize a passing receipt without exercising the corresponding path.
PENDING={
    "relay-only":"run test-wan-relay-only-matrix.py with an exact owned local relay executable and UDP-blocked disposable fixture; never public relay",
    "tcp-tls-fallback":"actual owner-allowed TLS/TCP peer transport, no registry fallback or policy bypass",
    "fec-small-block":"version-compatible small blocks/FEC, loss/accounting and exact old-cache reuse proof",
}

def gate(samples,peer,elapsed_ms,first,origin,disk_checked,coverage,full_verified):
    if not samples:return {"pass":False,"overall_bps":0,"recent_bps":0,"recent_ms":0,"max_gap_ms":elapsed_ms}
    end=samples[-1]
    earlier=[s for s in samples if s["elapsed_ms"]<=end["elapsed_ms"]-MIN_RECENT_MS]
    old=earlier[-1] if earlier else samples[0]
    recent_ms=end["elapsed_ms"]-old["elapsed_ms"]
    overall=round(peer*1000/max(1,elapsed_ms))
    recent=round((end["peer_bytes"]-old["peer_bytes"])*1000/max(1,recent_ms))
    points=[0]+[s["elapsed_ms"] for i,s in enumerate(samples) if i==0 or s["peer_bytes"]>samples[i-1]["peer_bytes"]]+[elapsed_ms]
    gap=max(b-a for a,b in zip(points,points[1:]))
    ok=(elapsed_ms>=DURATION*1000 and recent_ms>=MIN_RECENT_MS and overall>=MIN_BPS and recent>=MIN_BPS and
        first is not None and first<=MAX_GAP_MS and gap<=MAX_GAP_MS and origin==0 and
        disk_checked>=peer and coverage and not full_verified)
    return {"pass":ok,"overall_bps":overall,"recent_bps":recent,"recent_ms":recent_ms,"max_gap_ms":gap}
