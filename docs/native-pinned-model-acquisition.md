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

Example (PowerShell 5.1 or later):

```powershell
& .\test-native-pinned-model-p2p.ps1 `
    -Binary $exe -BinarySha256 $verifiedExeSha -SourceSha $verifiedSourceSha `
    -WorkParent $pilotRoot -TicketFile $privateTicket
```

Add `-Relay` only if the owner explicitly allows the configured default relay
discovery route. Direct is default. The script waits up to 7200 seconds by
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
