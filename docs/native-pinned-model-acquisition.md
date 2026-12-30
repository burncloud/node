# Physical Windows pinned model acquisition helper

Use only after a candidate with independent P2P model pin support is verified.
No live Qwen3-4B seed is established by this helper. The operator must already
have an expressly approved, reachable source and provide its small private
ticket through the approved channel. No origin fallback, new paid service,
manual large archive copy, or public share is performed.

The helper starts a distinct local receiver with inference and registry disabled.
It checks native EXE SHA-256, the exact pinned official Qwen model SHA and length,
the model store and sampled transfer accounting, and an independent final disk
readback. It emits a private JSON report with numerical/redacted route totals
and no ticket, endpoint ID, or local path. The console separately shows the
verified GGUF path. A completed existing exact model is reused without transfer;
interrupted downloads retain the dedicated cache and are resumed using the
same WorkParent. A conflicting model or invalid cache fails, not overwrites.
No GPU availability or performance is claimed by this acquisition report.

If a transfer fails or reaches the bounded timeout, the report remains
`result: fail`. If the isolated receiver is still available, the helper reads
one bounded loopback progress snapshot before cleanup, validates the pinned
identity and byte conservation, and records `partial_observation` with redacted
verified-piece bytes, reuse, sampled direct/relay/unknown route totals, elapsed
time, speed and retry counts. No peer IDs, addresses, bearer tickets or local
paths are recorded. This is a sampled observation, not final model verification
or attestation of network throughput; preserve the same cache for a later
authorized attempt. An unavailable or inconsistent snapshot is explicitly
marked, not fabricated. A timeout is marked `transfer_timeout: true`.

A runtime that supplies `phases` additionally records relative monotonic
observations for identity-authenticated handshake, first pinned verified piece
table, saved-piece scan completion, first positive peer payload read (before
verification), and first newly verified/persisted peer piece. The live
`verified_table_sources` count is distinct from `peers`, which counts only
positive verified contributors. A payload read is not a packet arrival,
complete piece, or verified delivery. A phase value is null when unobserved.
Live phase observations have their own `observed_elapsed_ms` because the
byte progress frame may be older. The helper strictly validates time bounds
and consistency with sampled verified-byte accounting. Older candidates
remain compatible but report phase observations as unavailable.

Newer runtime phases may include a separate `peer_payload_observation`:
raw body bytes delivered to the application reader (including rejected,
duplicated and retried pieces), time of the latest positive read, current
and peak outstanding peer-piece requests, peak requests for any one source
(no source identity), and typed body-deadline count. These numbers never
increase verified byte totals. Compare last payload time with the live
observation clock: recent raw progress but no verified piece suggests
trickle/competition, while an old last payload suggests inactivity. Active
requests include sender admission, not just body streams. The counters
are application samples, not packet-level telemetry, acknowledgements or
proof of a specific relay's rate limiter. Older clients lack this observation;
the helper does not fabricate it.

Example (PowerShell 5.1 or later):

```powershell
& .\test-native-pinned-model-p2p.ps1 `
    -Binary $exe -BinarySha256 $verifiedExeSha -SourceSha $verifiedSourceSha `
    -WorkParent $pilotRoot -TicketFile $privateTicket
```

Add `-Relay` only if the owner explicitly allows the public development relay
discovery route. Direct is default. An existing, owner-approved private relay
may instead be used by supplying **both** `-OwnedRelayConfig` and
`-OwnedRelaySha256` with `-Relay`. Supply a regular local file in an
owner-controlled directory, containing the exact single-line, printable ASCII
comma-separated HTTPS relay URL configuration (no BOM or trailing newline).
Obtain the SHA-256 independently from the owner; the file must be 1–4096 bytes.
Use the same independently pinned configuration on the approved source.
The Node runtime applies its existing URL validation and configured allowlist;
the helper rejects any mismatch with the requested `custom` policy. It never
inherits an ambient relay URL or silently falls back to the public relay.
The report records requested/confirmed policy and the custom configuration
SHA-256, not the URLs. Treat the digest as integrity evidence, not secrecy.
A relay policy is not a route or throughput proof; actual route samples remain
separate. This does not deploy a relay or authorize a new external endpoint.

```powershell
& .\test-native-pinned-model-p2p.ps1 `
    -Binary $exe -BinarySha256 $verifiedExeSha -SourceSha $verifiedSourceSha `
    -WorkParent $pilotRoot -TicketFile $privateTicket -Relay `
    -OwnedRelayConfig $approvedLocalConfig -OwnedRelaySha256 $independentConfigSha
```

The script waits up to 7200 seconds by
default; if a source expires or cannot be reached, obtain a new approved ticket
and retry using the same cache. No automatically prolonged seed lease is implied.

After an actual PASS, use the console's verified model path for
`-Chat` with the existing native official CUDA pilot and
`-ChatProfile qwen3-4b-q4km -EnduranceSeconds 900`.
Reuse the already SHA-verified official CUDA engine and embedding model.
No new official engine or model package is needed via manual transfer.

The companion native PowerShell controls are synthetic receipt/case checks,
not a physical download or GPU performance test. Actual receiver success
and physical GPU acceptance require their respective original reports.
