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
engine and small models unchanged. In PowerShell, in the receiver's normal
local Node service, import only its approved ticket(s):

```powershell
$ticket = 'C:\approved-private\qwen3-4b.ticket'
Get-Content -LiteralPath $ticket | .\burncloud.exe p2p fetch qwen3-4b-pilot:q4_k_m --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 --bytes 2497280256 -
.\burncloud.exe deploy qwen3-4b-pilot:q4_k_m --offline --verify-only --json
.\burncloud.exe p2p status --json
```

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
