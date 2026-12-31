# Long direct-connection degradation comparator

This is an isolated diagnosis motivated by the real 3060/Salt Lake City
transfer: approximately 175 ms RTT, sustained late congestion-window
collapse and an observed timeout. It is not a claim that the physical
network has the same loss distribution or that a new default is better.

Four independent jobs, all using the **same already verified #198 ELF**:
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
This independent test-only workflow triggers only for the comparator
script/workflow, never ordinary client PRs. Subsequent use requires a
new explicitly pinned still-available original candidate artifact.
