# Distinct-path controlled long experiment

The previous two sources in #213 and #215 used the same impaired loopback
queue. They demonstrated independent QUIC sessions but not independent
physical uplinks. #215 gave a 4 MiB pass and a 1 MiB failure on one random
loss realization; #213 4 MiB had failed. Do not repeat that experiment just
to find a favorable outcome, and do not promote the experimental 1 MiB
layout or change congestion control defaults.

This test isolates a different hypothesis on the **same byte-pinned** Node
ELF and 4 MiB geometry, BBR3 as an explicit experiment, two independently
authenticated owned sources at 1 MiB/s each and receiver ceiling 2. A
disposable Linux network namespace has only loopback; two independent
kernel netem queues select both directions of the respective synthetic
UDP ports and unmatched UDP is dropped. Both Node sources/receiver run
under the unprivileged CI owner. This does not alter any physical host
network configuration, external firewall or user tickets. Distinct virtual
queues still are not distinct real ISPs, NATs or physical WAN routes.

Five phases total 999 seconds (175 ms nominal RTT):

| Phase | A | B | Seconds |
|---|---:|---:|---:|
| Initial | 0.77% | 0.77% | 305 |
| A outage | 100% | 0.77% | 42 |
| A degraded | 6% | 0.77% | 305 |
| B outage | 0.77% | 100% | 42 |
| Recovery | 0.77% | 0.77% | 305 |

The two source identities and exact independently computed model/table
digest, all source contributions, per-queue counters and filter rules,
actual phase samples, verified disk rehash and zero origin/relay/unknown
or reuse are mandatory. Each healthy path must contribute in its phases.
The outage queue must actually drop packets, other exercised queues must
show traffic and loss, and no unclassified UDP may be forwarded. Strict
min all sampled 120–150 s rolling verified speed ≥524,288 B/s, overall
and recent ≥524,288, first/max observed gap ≤60s and sample gaps ≤30s.
We retain a measured fail rather than declaring CI success to be a
performance pass. Raw body bytes never count as verified bytes. The
synthetic 2 GiB test intentionally does not complete the model, cannot
prove full-model hash, GPU or production; the real model and inference
gates remain separate. Both temporary grants are revoked on completion.
No new external resources, tickets or deployment actions are required.
