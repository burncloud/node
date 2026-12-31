# Qwen3-4B P2P physical GPU pilot (not a release claim)

This is a controlled test procedure, not a running seed service. Do not rent machines,
create a new public seed, or transfer the large file by hand. Run the seed-side steps
only on an approved, already available seed host with an authorized storage budget,
network path and explicit sharing consent. The receiver never needs Hugging Face
access. Only the small, private capability ticket crosses the approved control
channel.

## Independent model identity

Official Qwen repository: [Qwen/Qwen3-4B-GGUF fixed revision](https://huggingface.co/Qwen/Qwen3-4B-GGUF/blob/bc640142c66e1fdd12af0bd68f40445458f3869b/Qwen3-4B-Q4_K_M.gguf).
Use the exact published file, not a same-name conversion.

- Filename: `Qwen3-4B-Q4_K_M.gguf`
- SHA-256: `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`
- Bytes: `2497280256`
- Official revision: `bc640142c66e1fdd12af0bd68f40445458f3869b`

The upstream LFS metadata at this revision specifies both digest and size.
A matching digest establishes the exact bytes, not proof that any model or parser
is free of vulnerabilities. No download, speed, seed reachability or GPU result
is claimed by this document.

## Approved seed operator (Linux)

In an isolated owner-controlled model root with sufficient free space, start
Node with explicit P2P sharing enabled, but no inference engine required.
In a second terminal connected to that isolated Node:

```sh
burncloud pull qwen3-4b-pilot:q4_k_m \
  --url https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/bc640142c66e1fdd12af0bd68f40445458f3869b/Qwen3-4B-Q4_K_M.gguf \
  --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5
burncloud deploy qwen3-4b-pilot:q4_k_m --offline --verify-only --json
umask 077
burncloud p2p share qwen3-4b-pilot:q4_k_m > qwen3-4b.ticket
```

Before sharing, require the verified result's digest and size to equal the
independent identity above. Share the ticket(s) only through the approved private
channel. Do not expose a running seed automatically. When the authorized test
ends, revoke this model share through the same Node. Do not delete model files
or other users' shares.

### Bounded, measured LAN source when the exact GGUF is already available

For a previously authorized existing Linux host, use the verified full candidate
package (not the runtime-only archive) and its bundled test-only sender helper.
The source host may retrieve the official file using the preceding pinned
procedure; the Windows receiver must not download it from the origin. Preserve
the exact verified file and allow enough temporary space for the isolated source
store. Confirm that the approved network already permits the required UDP path;
do not change firewall rules or expose the management port.

```sh
# Set NODE and GGUF to the verified executable and exact local file.
# BIN_SHA is the independently verified SHA from the actual candidate manifest.
# IFACE is an already-approved Linux interface (optional host TX sampling).
set -euo pipefail
: "${NODE:?verified Node executable required}" "${GGUF:?exact GGUF required}" "${BIN_SHA:?independent executable digest required}"
test "$(stat -c %s -- "$GGUF")" = 2497280256
printf '%s  %s\n' 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 "$GGUF" | sha256sum -c -
umask 077
PRIVATE=$(mktemp -d -p "$HOME" burncloud-qwen4b-seed.XXXXXXXX)
python3 /path/to/verified-candidate/scripts/benchmark-peer-sender.py \
  --binary "$NODE" --binary-sha256 "$BIN_SHA" \
  --fixture "$GGUF" --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 \
  --mode direct --hold-seconds 1200 --upload-bps 8388608 \
  --ticket-file "$PRIVATE/qwen3-4b-lan.ticket" --report "$PRIVATE/sender.json" \
  --sample-interval-seconds 5 --observe-interface "$IFACE"
```

The 20-minute hold and 8 MiB/s application upload cap above are examples,
not new authorization or promised throughput. Use a smaller approved cap or
shorter session if required; omit `--observe-interface` if only prepared-byte
samples are desired. The sender shares only the pinned model in an isolated
temporary directory, publishes a private 0600 ticket, revokes it on normal
stop, and writes numerical diagnostics. Preserve the verified input GGUF.
Transfer only the small ticket through an authorized private channel. An
existing receiver cache with the same exact file and table can be independently
rehashed and resumed; the Windows physical helper accepts the new ticket without
a new model directory. Try a brief direct-only timed probe first, compare actual
verified goodput and phase timing, and stop if the authorized hold window
cannot accommodate the remaining bytes plus verification. No automatic
public-relay or HTTP fallback, no new seed created by these instructions.
Application prepared bytes and host interface TX are not receiver ACKs or
proof of the actual limiting link. Use an independently allowed, pinned
owned relay configuration on both ends only for a separate approved contrast.

## Approved receiving Windows Node

Use the verified native client with independent-pin support and an isolated
model directory; opt into receiving only. Keep the existing verified CUDA
engine and small models unchanged. For native Windows PowerShell 5.1 or 7,
use the pinned acquisition helper
rather than a text pipeline for the private ticket. It validates and forwards
the exact no-BOM bytes to the native client in an isolated receive-only Node.
Do not print the ticket or change console encoding.

A valid transfer receipt must report zero origin bytes and an exact verified
model digest and size. The separate status shows peer/reused bytes and sampled
route; cache reuse is not new transfer. Interrupt and rerun the same command
only if testing recovery; do not replace an unrelated existing model.
A missing/revoked/unreachable approved source fails without registry fallback.
Relay requires separate owner-approved receiver configuration. The actual
seed's availability and network speed must be measured, not inferred.

The receiver initially allows only one piece stream per seed, including
unconfirmed or relay-selected paths. It expands gradually, one additional
slot at a time, only after a verified full 4 MiB piece completes within 20
seconds on a path sampled as direct and the current path still samples as
direct. The sample covers slot allocation through verified persistence,
including local pacing and source admission; it is application goodput,
not proof that every byte used that path. A slow verified piece taking
60 seconds or more resets that source to one slot. Route changes also
reset the limit; older in-flight completions cannot reopen a reset budget.
Independent sources remain eligible. A small final tail cannot prove
full-piece capacity. Existing requests drain without starting new surplus
streams. A piece body has a 180-second deadline after READY
in addition to the 30-second per-read inactivity timeout; valid sender
PENDING admission heartbeats remain separate. Even a continuous trickle
cannot keep an incomplete body alive forever. A timed-out piece is not
published or marked in the cache, and existing bounded retry rules apply.
A full 4 MiB body needs about 23.3 kB/s to complete in that budget;
do not interpret that as guaranteed WAN throughput.

If the service is using a known explicit model root, the resulting blob is
`<BURNCLOUD_MODELS>\blobs\sha256-7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`.
Verify exact length and hash again before using this file for the already
provided physical GPU pilot, with `-ChatProfile qwen3-4b-q4km`. Begin with
900 seconds and retain the original JSON report. Physical 4B, long-duration,
concurrent and production acceptance remain separate requirements.

## Explicit combined WAN acceptance

The combined native test has a separate opt-in `-WanAcceptance` branch. It
runs a new 300-second warm-cache P2P probe from the same locally held approved
ticket, with the same explicit transport policy, before starting the full
model acquisition. A fresh receipt must reconcile monotonic sampled peer,
reuse and route bytes, zero origin, both overall and recent verified goodput
at least 524,288 B/s, first verified progress and maximum stagnation no
greater than 60 seconds, and reuse at least 64 MiB. Any failure preserves the
dedicated cache and prevents continuation into full acquisition or GPU test.
If a very fast source unexpectedly completes the model before the full probe
window, keep the verified cache but do not treat it as a passing 300-second
proof. A successful probe is not a complete model verification.

Supply `-SourceLeaseRemainingSeconds` as the actual remaining authorized
source window at invocation (not the original lease duration; use the
shortest authorized window if several tickets are supplied). The wrapper
subtracts real elapsed time and a 120-second startup/verification reserve,
and caps the full-transfer wait by the owner window. It refuses when the
estimated remaining model cannot fit at the lower of the two observed
rates. This is a planning ceiling, not a lease guarantee or an automatic
renewal. The source must already be authorized, and expired grants require
a new separately authorized source and a fresh probe; preserve old cache.

The WAN branch requires a fresh private ticket and its independent hash, a
native RTX 3060, at least 900 seconds of endurance, and new verified peer
bytes on the full transfer with the probe's verified cache preserved.
For a separately authorized custom relay use `-Relay -OwnedRelayConfig
$relayMap -OwnedRelaySha256 $relayMapSha -OwnedRelayAuthFile $protectedAuth`;
optionally add `-RelayOnly` to require forced-relay route proof. Public relay
fallback is refused in this branch. The wrapper only passes the auth path
to the protected native child; do not display the file. No relay or sharing
is automatically started.

Example with the already authorized direct source (all paths and hashes are
owner-supplied and independently verified; no new source is created):

```powershell
& .\test-native-qwen4b-p2p-gpu.ps1 -Binary $exe -BinarySha256 $exeSha -SourceSha $sourceSha -P2PScriptSha256 $p2pScriptSha -GpuScriptSha256 $gpuScriptSha -WorkParent $existingWorkParent -MaxTransferSeconds 3600 -Embed $embed -EngineDirectory $engine -TicketFile $ticket -TicketSha256 $privateTicketSha -WanAcceptance -SourceLeaseRemainingSeconds $remainingLease -EnduranceSeconds 900
```

The combined report binds the fresh probe, completed acquisition, and GPU
receipts by SHA. It is an owner-triggered receiver/physical GPU observation,
not an independent geographical path proof or production release claim.
After GPU unload, a separately approved reverse-direction source can use
the native model source helper; do not serve during the timed GPU
measurement. The reverse test remains a separate required observation.

## Explicit Linux reverse receiver after successful GPU unload

The reverse direction is an independent physical observation, not the
original sender's receive-only embedding benchmark. On an already approved
overseas Linux host, use a **new private non-root work root** separate from
all existing source/model/legacy data. The Windows owner source must already
be explicitly authorized and running with the independently verified Qwen
model. Do not create a new public relay, change firewall rules, or buy
resources. A private bind alone is not a claim of cross-border reachability;
use owner-approved, independently pinned authenticated relay configuration
only when that transport is authorized.

The receiver helper does not install or run inference, create a new grant,
read ticket contents in Python, or download from HTTP. It passes the private
owner-only ticket file descriptor to native Node. Speak only through an
approved recipient-encrypted ticket handoff; do not upload a raw ticket.
Example for an authorized direct source:

```sh
python3 scripts/physical-wan-model-receiver.py --binary "$NODE" --binary-sha256 "$LINUX_BINARY_SHA" --source-sha "$SOURCE_COMMIT" --work-root "$NEW_PRIVATE_ROOT" --ticket-file "$LOCAL_PRIVATE_TICKET" --profile cold --source-lease-remaining-seconds "$REMAINING_LEASE" --max-transfer-seconds 3600
```

For an authenticated owner relay add the independently pinned
`--owned-relay-config "$RELAY_MAP" --owned-relay-sha256 "$RELAY_PIN"
--owned-relay-auth-file "$PROTECTED_AUTH"` and optionally `--relay-only`.
The auth file stays local. The receiver requires the native receive-only
policy and rejects unapproved relay routes. Its 300-second probe checks
overall and recent verified application goodput >= 524,288 B/s, first piece
and stagnation <= 60 s, and zero origin. Cold requires zero reuse. Resume
requires an existing exact marked cache and at least 64 MiB verified reuse.
A passing probe is not full verification. `--probe-only` stops after the
probe. Otherwise the remaining source lease (actual shortest remaining at
invocation, not original duration) must fit the measured ETA plus 120 s
reserve. The full test restarts the isolated receiver, retains the verified
probe pieces and requires fresh peer bytes, exact size and full SHA.

On failure or interruption keep the dedicated marked cache. A later
explicitly authorized retry uses the same root with `--profile resume`.
No existing roots are adopted or deleted; a new attempt has a separate
sanitized reverse-report.json. Return the report, not tickets, auth, raw
status or model files. The observation proves application accounting and
hash on the receiver only; both real host locations and source authorization
remain operator facts, not independently attested by the script. A local
synthetic test uses the same receiver to interrupt and resume a small model
but is never accepted as WAN evidence.

### Explicit full-acquisition window

A one-shot probe's idle expiry is not the first-payload cutoff. Never use that
grant for full acquisition. An independently authorized full source may
provide a redacted full-acquisition receipt with a real remaining lifetime
up to 7,200 seconds. Both native WAN and Linux reverse receiver planners
accept that explicitly supplied remaining lifetime (not a default grant).
For an authorized larger window, set the maximum transfer seconds to at
most 7,200 as well; the planner still subtracts elapsed setup/probe time
and a 120-second reserve and uses the lower of the measured rates. The
300-second probe, measured rate thresholds, first/gap bounds, zero origin,
resume and independent full SHA checks remain unchanged. A passing probe
with inadequate remaining lifetime is not a network failure. Stop, preserve
the verified cache, and obtain separate owner authorization rather than
automatically renewing or restarting.

### Explicit 900-second cold direct link diagnostic

After a complete model and GPU check, a new, separately approved direct
source grant can be used for a sustained-link observation. Use a fresh
`WorkParent`/Cold cache and the current exact verified client and source
SHA; leave the previous model and every existing cache intact. This does
not automatically seed or authorize a source lease. Source owner must
approve enough remaining grant time including safety/cleanup reserve and
cap upload at 2 MiB/s (2.497 GB fixture cannot complete within 900 seconds
at this cap). An unexpected early exit is not a long-probe pass. Use only
a valid recipient-sealed new grant for the exact pinned resource.

```powershell
& .\test-native-pinned-model-p2p.ps1 -Binary $verifiedExe `
  -BinarySha256 $verifiedExeSha -SourceSha $verifiedSourceSha `
  -WorkParent $newSeparateWorkParent -TicketFile $ownerApprovedTicket `
  -ProbeOnly -LongDirectProbe -ProbeProfile Cold -MaxTransferSeconds 900 `
  -ReceiverParallelism 1
```

`-ReceiverParallelism 6` is a separate explicitly chosen comparator; do not
change it within a run. No relay, no warm cache, no follow-on seeding or
origin fallback permitted in this 900-second profile. Ordinary probes keep
the original 300–600 second bound. The long report retains the original
0.5 MiB/s overall/recent and ≤60 second first/maximum stall limits, and
additionally requires **every observed rolling ≥120-second window** to
reach 0.5 MiB/s, ≤30-second sample gaps, no relay/unknown bytes and zero
reuse. Missing observations invalidate the long probe. This is sampled
verified-piece throughput only; neither a full-model SHA verification nor
production/WAN release approval. Preserve cache and report after an
unsuccessful run, do not repeatedly retry or change defaults. A real
measurement must be separately authorized; do not activate after an
unrelated lease or without an explicit operator grant.
