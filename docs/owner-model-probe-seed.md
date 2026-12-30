# Existing owner Linux source: readiness and one-shot probe

For a future explicitly approved cross-border multi-source trial, use
already available owner-controlled Linux nodes and owner-approved HTTPS
relay endpoints. No new host, paid resource, public development relay,
or external communication is created by this helper. The runtime remains
the existing small Rust executable; the script is a test/operational helper.

Each owner host requires an independently verified exact Node executable,
the pinned Qwen3-4B Q4_K_M GGUF (2,497,280,256 bytes, SHA-256
7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5),
and the receiver's public certificate and SHA-256. Do not send a private
key, password, or plaintext ticket. Supply a local private (0600)
single-line HTTPS owner relay allowlist file and its digest. The helper
does not decide that a URL is owned simply because it appears in a file;
that authorization must come from the owner.

## Offline preflight (default, no source process or network)

```sh
python3 scripts/owner-model-probe-seed.py \
  --binary "$EXACT_EXE" --binary-sha256 "$EXE_SHA" --source-sha "$SOURCE_SHA" \
  --model "$VERIFIED_GGUF" \
  --recipient "$RECIPIENT_PUBLIC_PEM" --recipient-sha256 "$RECIPIENT_SHA" \
  --owned-relay-config "$OWNER_RELAY_CFG" --owned-relay-sha256 "$CFG_SHA" \
  --output-dir "$NEW_PRIVATE_OUTPUT_DIR"
```

Local model/binary/certificate/relay configuration hashes, certificate
expiry and isolated import disk space must pass. The source commit field
is provenance supplied with the already verified binary; the binary SHA
is independently checked. No origin download or registry is enabled.
An offline preflight does not prove a network route or successful relay.

Only after explicit owner authorization, add `--serve-probe`. This runs an
isolated loopback API, shares only the exact independently rehashed model,
paces at 2 MiB/s, seals the opaque grant directly to the recipient's public
certificate without reading it, and writes only an encrypted CMS plus
redacted readiness and stop receipts. A newly minted grant has a bounded
idle lifetime (up to 75 minutes, at least 60 minutes for a ready receipt),
and the source ends roughly six minutes after first sampled prepared data,
regardless of its own per-source throughput. This avoids misclassifying one
slow member of a useful aggregate. A separate hard process timeout bounds
the source even if the wrapper is interrupted. Explicit unshare and
process stop are recorded independently; unfinished source cleanup does not
count as a pass. Do not reuse the output directory or grant.

Run the two owner source hosts only with their own approved allowlists.
On the receiver, combine the two encrypted files locally via `DecryptMany`
and run the unchanged warm 300-second probe. The result must show zero
origin, both source contributions with actual selected endpoint grouping,
verified whole/recent rates and first/gap requirements. Two URLs are not proof
of distinct physical Internet paths. No full model or GPU test is authorized
by this one-shot probe workflow. CI uses only a synthetic local GGUF,
synthetic certificate and owned loopback relay; no real user's key or ticket,
no cross-border claim.
