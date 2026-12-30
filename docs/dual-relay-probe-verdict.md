# Explicit dual-source / relay-endpoint observation for the next physical probe

The current short probe already checks whole/recent verified goodput, first
and longest sampled progress gap, independent model pin, zero origin, and
strict warm reuse or explicitly cold zero reuse. Those default requirements
are unchanged.

For the planned two-owned-source forced relay probe, add
`-RequireTwoRelayEndpoints` with `-ProbeOnly -RelayOnly`. The additional
diagnostic requires two contributing sources in the last verified sample
and at least two simultaneously observed anonymous selected relay endpoint
slots across the probe; all verified bytes must be relay. Missing or
ambiguous telemetry fails this profile but does not overwrite the independent
network/cache verdicts.

The report also records each positive source's verified bytes and direct,
relay, unknown breakdown in descending byte order, without identifiers,
addresses or ticket contents. Counts and slot labels cannot be linked to
specific hosts or compared across processes. This does not prove two
independent ISP routes, nor does it prove that both selected endpoints carried
particular verified pieces. It is a conservative diagnostic to catch
one-source or shared-endpoint results, not an excuse to lower the original
acceptance criteria. No real new source, grant or external connection is
authorized by this option.

The explicit dual-relay probe also fixes the receiver to the same bounded
two concurrent stream ceiling (2) and 2 MiB/s aggregate byte-rate pacing
used by the controlled dual-owner relay comparison. The Windows script
clears ambient source settings, sets these two variables itself, then checks
the Node's actual reported parallelism and download_limit_bps at initial
readiness and every sampled receipt. Missing or mismatched limits fail
closed before a transfer can pass. The default single/warm/cold probe
remains unchanged; the cap is not a claim about measured actual goodput.

A separate recent-progress observation tracks local anonymous source ordinals
only within the probe. Both halves of the recent two-minute verified window
must show the same at least two sources making positive new verified
progress, and each half must have a simultaneous two-endpoint observation.
The sorted final contribution summary and anonymous per-window bytes remain
redacted. A peak two-endpoint observation and one early piece from the
second source can pass the original dual observation but must fail this
separate recent-progress label. Missing legacy per-source telemetry is
unavailable, not a pass. The new label does not change the original
aggregate, warm/cold, or endpoint diagnostic gate and does not associate
particular pieces with physical paths.
