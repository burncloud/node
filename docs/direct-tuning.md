# Explicit direct-source congestion experiment

The 915-second controlled loopback experiment in PR #199 found BBR3 at a
receiver stream ceiling of 1 the only passing cell. This is one synthetic
measurement, not evidence of a production WAN fix or a new default.
The physical RTX 3060 full transfer remains subject to the independent
authorization and actual receiver/report acceptance gates.

For a **new separately authorized** direct-only owner window, the existing
source helper accepts the optional `--sender-cc bbr3` (or `cubic`) in addition
to the existing exact candidate, original model SHA, recipient's public
certificate, local private output directory, approved UDP port and bounded
lease flags. Omission preserves the candidate default. The helper validates
the actual reported sender algorithm before handing off the encrypted ticket,
checks it during sampling, and records requested/confirmed algorithm in ready,
status and stop receipts. Relay settings cannot be combined with the new flag.

On the already authorized native Windows receiver, use the existing exact
binary, original WorkParent/cache, verified local ticket file and remaining
lease budget. The new optional `-ReceiverParallelism 1` (range 1–6) sets the
adaptive receiver ceiling only for direct acquisition, is checked against
the actual local Node status before ticket handoff and during/final receipt,
and cannot be combined with relay/dual-relay or follow-on source flags.
Omission leaves the existing candidate default. Ambient environment variables
are deliberately cleared by the pilot, so changing them manually does not
establish the requested policy. No download limit or source cap is changed.

The BBR3/ceiling-1 combination changes two explicit knobs; do not infer
single-variable causality from the next WAN run. Do not retest a verified
complete model; proceed to the physical 900-second GPU pilot. When a new
window truly is needed, preserve all previously verified cache pieces and
require a valid new separately authorized ticket. Never weaken full SHA-256,
zero-origin, actual route/lease/cleanup, or GPU offload checks. This script
change does not issue any ticket, open a port, deploy a resident service,
or automatically start a new transfer.

## Finish acquisition versus proving sustained WAN speed

First reconcile the latest physical attempt and its actual source-stop receipt.
The last reported verified 3060 cache was 2,277,507,072 of 2,497,280,256 B,
leaving 219,773,184 B. At approximately 0.699 MiB/s this remainder lasts
only 300 seconds; at 2 MiB/s it lasts about 105 seconds. These are
arithmetic bounds, not predicted live-network performance.

A separately authorized **full acquisition** uses the existing cache and
normal transfer mode, not `-ProbeOnly`. If the full transfer finishes before
300 seconds, accept the completed length/SHA and fresh-peer/reused byte
accounting if valid; do not mark sustained 300-second WAN stability as measured,
wait idle to inflate duration, discard cache, or repeat a completed download.
Then run the actual 900-second physical GPU pilot. If a new long WAN
measurement is still decision-changing afterward, use a separate authorized
known-pin fixture with >600 MiB of new payload at 2 MiB/s (e.g. 640 MiB),
an independent cache, no origin, and the same strict existing gates.
For causal congestion-control comparison, keep receiver ceiling 1, exact
binaries, authorized route and cap fixed; compare CUBIC/1 to BBR3/1. A
combined configuration improvement is not a single-variable attribution.

During a resident-source experiment, align read-only source observations
by PID, uptime and anonymous session attempt and retain a final sample before
explicit stop; if using the one-shot source, retain its own stop receipt.
No transport ACK or source expiry substitutes for independently verified
receiver bytes and whole-file SHA or an actual stop/revoke receipt.
