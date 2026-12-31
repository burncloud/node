# Weak-network verified piece geometry: decision draft

Status: opt-in first runtime candidate for isolated synthetic validation, not a new live source grant or a release/default choice.
Keep the existing exact #211 physical 900-second run unchanged.

## Measured problem and hypothesis

#212 measured 957.016 s on the same verified #209 ELF. The sender's live
median congestion window was 11,616 B at RTT 175 ms (6% impaired phase);
degraded verified goodput was 206,314 B/s. The worst observed verification
gap was 91.79 s between two samples, with one source and one active request.
Under 4 MiB full-piece granularity, a 91.79-second piece corresponds to
45,695 B/s. This is a useful bound for sizing an experiment, not an exact
raw wire rate because QUIC retransmits and progress is sampled.

At that rate, a 1 MiB block would ideally take 22.95 s rather than 91.79 s.
It would reduce the bytes that need to be re-fetched on interrupted requests
by up to 75% for a single request, and could make verified cache progress
more frequent. It does not create bandwidth: 45,695 B/s remains far below
524,288 B/s. A smaller piece must never cause a slow link to pass the
throughput gate. It also costs more requests, SHA table entries and round
trips. #213 first compares two independent sessions on the same shared
loss path; physical multipath/TLS and smaller pieces are separate hypotheses.

## Exact compatibility constraints

At main 983e3483:
- `src/p2p/mod.rs` fixes PIECE=4 MiB and Content checks size 24..=1 TiB,
  index SHA256 and exactly 32 bytes per piece. Serde denies unknown
  fields. Tickets use burncloud1_ / olama1_.
- `src/transport.rs` bounds piece bodies to 4 MiB, table to 32 MiB; wire
  requests are capability+optional big-endian u32 index, current ALPN v1.
- Download cache and bitmap names currently key by model digest, with
  fixed geometry (`.swarm.part`, `.swarm.map`, `.swarm.hashes`). Current
  resume already rehashes each marked piece against the pinned table.
- Official archived engines, ordinary model sharing, and resident source
  all use the same content/index logic; changing only reader or writer would
  create incompatible tickets or incorrect offsets.
- Existing direct/relay capability, owner opt-in, maximum size, pinned
  official SHA and whole-file verification remain mandatory.

## Bounded format design (current and future scope)

1. Preserve burncloud1_ and olama1_ exact existing semantics and serialization.
   Add explicit versioned burncloud2_ for a fixed 1 MiB geometry. Do not
   infer geometry from table length or permit arbitrary advertised sizes.
   A v1 client must reject v2 before dialing; no implicit downgrade.
2. Add validated layout to content identity and use it consistently for
   number of pieces, byte offsets and exact tail, index creation, verify,
   serving and registry ranges, scheduler recovery thresholds and progress.
   At max 1 TiB the 1 MiB table is exactly 32 MiB (current transport bound);
   512 KiB makes it 64 MiB and is therefore not proposed. For the 4B pin:
   4 MiB -> 596 entries / 19,072 B; 1 MiB -> 2,382 entries / 76,224 B.
   Validate limits before allocation, use checked arithmetic and bound index.
3. Use explicit, opt-in source profile and fresh grant. Bind geometry and
   exact table digest in capability-to-content mapping, independently
   verify every piece and final SHA. Never mix different geometries in one
   multi-source request even if full file SHA matches. No new default.
4. Preserve v1 cache files and avoid duplicate large payload. Hold the
   existing digest-wide exclusive transfer lock. For v2, use a distinct
   geometry/version + pinned-table-specific bitmap and saved table. Do
   not reinterpret or truncate old bitmap. If v1 partial exists, reuse
   complete ranges only after reading/re-hashing each candidate v2 piece
   against independently pinned v2 table. Lock across read/write and
   publication; stale bitmap marks are not proof. On mismatch don't credit.
   Keep original archives/model intact; do not delete old cache or artifacts.
5. Recovery thresholds derived from verified B/s rather than fixed time
   intended for 4 MiB. Keep the 0.5 MiB/s threshold (4 MiB <=8 s, 1 MiB <=2 s).
   Require comparable total verified volume (12 MiB) of serial success
   rather than just three smaller pieces before opening another slot.
   Global caps, retry budgets, no origin fallback, and release gates stay.
6. Existing wire response max can remain 4 MiB while caller validates exact
   expected <=1 MiB; enforce version/piece geometry through ticket and grant.
   Cap table reads by expected length, pin hash, reject malformed and off-end
   requests. No new dependency or vendor engine in client.

## Tests before promoting

- Boundary sizes 24, 1MiB-1, exact 1MiB, tail 1 byte, max 1TiB,
  out-of-bounds u32 and arithmetic overflow; 32MiB table cap.
- v1/v2 encode/decode and canonical prefix version rejection, old decoder
  fail-closed for v2, exact index hash+piece length/tail, malformed/mixed
  geometry denied before network; old v1 unchanged.
- Native Windows sharing, cache lock, unclean interruption, rehash of v1
  cached bytes into v2 map, corrupted range rejected, rollback v1 safe;
  no existing cached file deletion and independent final SHA.
- Resident model/official archives, authenticated lease expiry/revoke,
  exact local path locks, same release pin; v1 unchanged.
- One exact candidate A/B against 4MiB using same seed geometry, algorithm,
  RTT/loss profile and 2MiB/s cap; 957-second phase comparison, including
  raw body, actual verified bytes/retried bytes, metadata/protocol overhead,
  first/max sampled gap, each rolling 120–150s speed, disk integrity.
  Do not loosen any performance requirement. Avoid repeat GPU/CPU tests
  unrelated to P2P. Only after controlled evidence and separately approved
  live route, test real cross-border; no additional customer fees.

## First opt-in implementation scope

The first candidate is deliberately narrower than the full design: manual
Linux direct source only, with explicit `BURNCLOUD_P2P=direct`,
`BURNCLOUD_P2P_EXPERIMENTAL_LAYOUT=1m`, and nonzero upload cap; no automatic
seeding, no persistent source grant, no saved v2 peer, no registry fallback,
no engine/archive v2, no resident v2, and no relay v2. A v2 receiver must be
explicit `receive-direct` and supply `expected_digest` and
`expected_bytes` to `/api/p2p/fetch`. Legacy v1 generation and all existing
official-engine and resident source behavior remain the default. Native
receiver script/CLI envelope support and authenticated, bounded live pilot
are separate work; do not use the experimental source on customer machines
or replace already-issued #211 credentials.

The test transfers a synthetic GGUF across distinct owned loopback daemons,
seeds a deliberately damaged legacy partial, proves three intact 1 MiB
ranges reused and the damaged range fetched, checks full independent SHA,
rejects mixed geometry and unpinned requests before a receiver endpoint is
created, proves the v1 bitmap remains intact, and checks that the v2 source
grant does not return after restart. This is not a throughput or WAN proof.
