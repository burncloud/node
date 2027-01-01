# Verified route health observation
The active transfer reports `verified_route_health` for recently published, successfully verified and persisted peer pieces. The cumulative and conservative 120-second rate count only newly verified peer bytes. Cache reuse, raw reads, origin payload and transport ACKs are excluded. Direct, relay and unknown observations remain separate. The bounded one-second buckets discard a partly overlapping or exact lower-bound bucket rather than overstate recent goodput. Polling advances elapsed time and the current gap even when no new piece arrives, without crediting unpublished progress.

The threshold is 524,288 bytes/s and maximum observed gap is 60 seconds including the first piece and the current tail. Healthy-observed requires 300 seconds of observation and both rates at threshold. The result is not a source ranking, automatic migration, physical WAN acceptance or a release claim. A completed small transfer may remain observing. No additional destinations are contacted and no source authorization, TLS verification, hash, or firewall policy changes.

## Observed relay endpoint grouping

The selected QUIC path may include a numeric `relay_endpoint_slot` in the range 0–63. It groups observations of the same relay URL inside one running process; the process-local table never persists, never reuses a slot, saturates at 64 and then returns unknown for a new endpoint. Direct and unknown paths have no assigned slot. The URL, address, peer identity, ticket and deterministic URL hashes are never included in this diagnostic. Slots from different processes cannot be compared.

The native redacted 300-second report keeps the anonymous selected slots for each sample and `max_sampled_distinct_relay_endpoints` (null if unavailable from an older client or no known relay slot). Two observed peers on the same selected relay endpoint count as one. Distinct endpoint slots are useful for detecting shared relays, not proof of physically independent transit providers, shared-last-mile separation or adequate bandwidth. They never change route authorization, source selection, transfer gates or integrity. A missing or saturated slot is unknown, not a separate route. The sender redaction accepts the same bounded optional field without leaking addresses.

## Correlating verified contributions and transport attempts

A contributing source row also carries its anonymous `attempt`: the dial
ordinal assigned before the concurrent handshakes, not its place in the
scheduler or order of first verified bytes. It stays stable when the first
ticket is slow, a later ticket verifies sooner, or a connection redials.
The strict native full-acquisition report validates the complete
`source_attempts` rows against the observed transport ordinals, preserving
only anonymous verified/direct/relay/unknown counts. Across sampled intervals
these cumulative values cannot regress or disappear; the legacy contribution
list remains supported without inventing attribution. `source_attempts` and
`receiver_transport` can be compared by attempt within the same acquisition
only. Receiver-side QUIC counters are not sender counters, and sampled path
selection is not packet-level accounting or physical-path proof. No source
identity, address, capability or actual ticket enters these new report rows.
This diagnostic does not change routing, authorizations, integrity checks, or
throughput gates.

## Reading recent progress in the transfer interface

The P2P transfer panel distinguishes the verified transfer lifetime average from
newly verified P2P bytes in the available recent window (at most 120 seconds).
It shows the gap at the sample and the historical maximum gap separately. A
previous interruption does not itself mean the current transfer is stalled.
For a peer-only transfer with a complete recent window, the remaining-time
estimate uses that recent verified rate; if no new verified piece was seen for
over 60 seconds, the ETA is withheld and the owner can retain verified cache.
An initial short observation or a transfer using registry payload keeps the
explicitly labeled lifetime-average estimate. The warning below 512 KiB/s
is a diagnostic, not a throughput promise or an automatic route change. Raw
body reception, cache reuse, and origin bytes do not count as recent P2P data.
A completed transfer does not display an active stall warning or remaining ETA.
Inconsistent or missing recent observations do not produce a fabricated recent
rate. Neither the display nor any estimate establishes production acceptance.

A newly verified piece is counted only after its payload write and filesystem
data sync succeed, followed by the checkpoint marker write and sync. A local
storage error stops the transfer before crediting that piece; an unmarked
payload is not assumed reusable on reopening. Every marked piece is still
rehash-verified on resume. This ordering does not establish power-loss safety
of the underlying storage device or prove a physical deployment durability
test. Disk synchronization time is included in receiver-observed goodput.
