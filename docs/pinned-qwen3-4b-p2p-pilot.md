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

If the service is using a known explicit model root, the resulting blob is
`<BURNCLOUD_MODELS>\blobs\sha256-7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`.
Verify exact length and hash again before using this file for the already
provided physical GPU pilot, with `-ChatProfile qwen3-4b-q4km`. Begin with
900 seconds and retain the original JSON report. Physical 4B, long-duration,
concurrent and production acceptance remain separate requirements.
