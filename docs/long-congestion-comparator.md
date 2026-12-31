# Long direct-connection degradation comparator

This is an isolated diagnosis motivated by the real 3060/Salt Lake City
transfer: approximately 175 ms RTT, sustained late congestion-window
collapse and an observed timeout. It is not a claim that the physical
network has the same loss distribution or that a new default is better.

The original #199 comparison used four independent jobs, all using the **same already verified #198 ELF**:
CUBIC and BBR3, each with receiver adaptive parallelism ceilings of 1
and 6 on a single authenticated QUIC connection. A ceiling of 6 is not
a promise of six simultaneously active streams. Upload and download
caps both remain 2 MiB/s. Each run starts cold with a valid synthetic
2 GiB GGUF; a run cannot finish before the measurement window at this
cap. The private namespace has only loopback. All IPv4 and IPv6 UDP
passes through kernel netem; no shared host rules, relay, origin,
external seed, real model, or user credential is used.

| Phase | Duration | Nominal RTT | Random UDP loss |
| --- | --- | --- | --- |
| Initial | ≥300 s (305 s nominal) | 175 ms | 0.77% |
| Degraded | ≥300 s (305 s nominal) | 175 ms | 6% |
| Recovery | ≥300 s (305 s nominal) | 175 ms | 0.77% |

Total nominal 915 seconds, without a new download after a terminal
failure. Each receipt records independently verified persisted pieces
and first progress, actual sampled per-phase verified goodput and maximum
gap, 5-second source ACK and selected-path RTT/cwnd/packet-loss counters,
actual kernel settings/counters, retries, and zero origin/relay/unknown
accounting. A failed performance gate is a valid measured result, not a
green product acceptance. Missing impairment coverage invalidates the
corresponding performance comparison. A short or unproven initial
impairment run fails the fixture.

Use the full-duration and recovery numbers, not a short peak. Promote
no congestion algorithm or stream ceiling from one observation alone.
Keep 3060's existing cache and source authorization unchanged while this
controlled test runs. The real cross-border gate remains 0.5 MiB/s
overall and recent, first verified piece and maximum stall ≤60 seconds,
full SHA and zero origin. No CUDA compilation or candidate rebuild.
The independent test-only workflow triggers only for the comparator
script/workflow, never ordinary client PRs. Subsequent use requires a
new explicitly pinned still-available original candidate artifact.

## Mixed outage and sustained loss (post-#209 candidate)

The original 915-second `--profile loss` remains available and its source,
artifact and measured evidence remain intact in history. The new
`--profile outage` uses the independently verified #209 ELF (artifact
18326877044, run 52956423371, ELF SHA-256
`e9ab8c21a4c306a9fdc825f89e32c91e4b1ef9f34c9a31ea1d37c171bbbe702e`).
It exercises recovery **into continuing packet loss**, not just a clean
network after blackout. CUBIC ceiling 1 is the control; BBR3 ceilings 1 and 6
compare the previously strongest candidate and the new re-ramp behavior.
No CUBIC ceiling-6 repetition. All use the same artifact and existing caps.

| Phase | Nominal duration | RTT | UDP loss |
| --- | --- | --- | --- |
| Initial | 305 s | 175 ms | 0.77% |
| Blackout | 42 s | 175 ms | 100% |
| Degraded after blackout | 305 s | 175 ms | 6% |
| Recovery | 305 s | 175 ms | 0.77% |

957 seconds total. The blackout must show actual kernel drops; forwarding or
selected-path samples are not required when all UDP is dropped. Each other
phase retains the original traffic, loss, RTT and duration coverage checks.
Responses publish live-at-end status, observed serial/retry/re-ramp evidence,
and verified byte counts. A ceiling of 1 cannot prove parallel re-ramp; a
ceiling of 6 must earn it from observed verified pieces, not mere elapsed time.
Performance results and coverage misses are reported honestly; no real WAN
acceptance, no algorithm or parallelism default change and no deployed host.

## Follow-up: post-blackout sender path attribution

The original #210 results and performance gates remain unchanged: verified
receiver bytes, time and gap are independently valid. The old helper
concatenated active and recently closed sessions and selected the last
path; after a reconnect this could return a frozen closed-session path
while real verified bytes or counters advanced. Thus historical per-phase
Cwnd/RTT medians from that helper must not be used as proof of the current
connection after a reconnect. The aggregate source counters remain history
sums and can become discontinuous when bounded recent history is evicted.

This diagnostic-only follow-up prefers the sole active payload connection,
labels active-idle and closed-history snapshots separately, returns no
attributed path if multiple active payloads are ambiguous or current path
is missing, and records anonymous attempt ordinals. Phase medians and
coverage use only unambiguous live payload paths; ACK deltas require
monotonic samples across the window. No runtime, scheduler, grant or
performance threshold changes. Repeat only the best #210 BBR3/1 candidate
with the same exact #209 ELF, 957s profile and cap to establish live-path
evidence and see whether the 64.193s stall recurs; do not repeat the two
weaker cases or claim measured WAN/release approval.


## Two independently authenticated sources, one shared impaired path

The next controlled comparison uses two isolated Node source identities and
separate QUIC connections, each capped at 1 MiB/s, receiver aggregate cap
2 MiB/s and ceiling 2. The same #209 binary and 957-second kernel-netem profile
are retained. This is **not** two physical WAN paths or two ISPs. Per-source
verified totals must add to the receiver's validated total, each source must
contribute in both degraded and recovery phases and expose active payload
path telemetry, and both grants must be revoked. Inactive/closed history
and counter resets cannot be credited as current path or ACK progress.
Capture raw body deltas inside the longest verified gap (diagnostic only,
including rejected/retried bytes) without weakening verified goodput, hash,
duration, route or gap acceptance. Compare against #212's actual one-source
result; if both sources collapse together, do not infer that further streams
on the same bottleneck resolve the measured loss.


## Fixed geometry causal comparison (only after exact candidate attestation)

Run two parallel 957-second controlled measurements from the same newly
verified #214 build: legacy 4 MiB and explicit experimental 1 MiB manual
direct source. Two independently authenticated sources share the same
impaired path, each 1 MiB/s, receiver 2 MiB/s / ceiling 2; independent pin and
piece table for each geometry verified from the identical synthetic source
file. The v2 bitmap is independently rehashed against exact source bytes
and checked with the correct shorter final piece; old v1 disk check retained.
Do not reuse #209 as a v2 binary; this run pins the exact #214 candidate.

In addition to original total/recent/first/max sampled gap, both arms must
meet every observed 120–150s rolling window >=524288 B/s with <=30s sample
gaps. Report the minimum window and coverage even when strict gates fail.
Test-only measured evidence, not a physical WAN or GPU acceptance, nor a
reason to deploy an experimental source. Raw-body gaps are diagnostics;
no raw unverified data enters the acceptance calculation.
