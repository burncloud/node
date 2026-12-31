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
redacted readiness, live timing status and stop receipts. A newly minted grant has a bounded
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


## Before the actual 3060 one-shot probe

Do not smoke-test the live final grants. A source starts the six-minute
one-shot stop window when it first reports **prepared** payload, even if
the receiver verifies no data yet. Use separate disposable/synthetic
preflight grants and actual relay qualification, then mint the explicitly
approved final grants only when both sources and the receiver are ready.

Each source now atomically refreshes its redacted `status.json`. Immediately
before the 3060 begins use the offline checker with both source receipt
and status pairs (no ciphertext or ticket is read):

```sh
python3 scripts/verify-owner-probe-overlap.py \
  --ready-a "$READY_A" --status-a "$STATUS_A" \
  --ready-b "$READY_B" --status-b "$STATUS_B"
```

Require fresh samples (within 20 seconds, clocks aligned), both prepared
counters zero, same exact independently pinned Qwen and public recipient,
distinct encrypted grant hashes and owner relay config hashes, and at
least 420 seconds common remaining idle window (setup margin plus 300s).
A stale or already-started grant is not ready for a new full probe.
This does not establish reachability or physical path diversity. A pair
of HTTPS URLs or hashes is not proof of functioning Iroh relays or
independent network exits. Never retry an expired/consumed final grant.

## Private relay authorization (opt-in, exact compatible runtime)

A restricted owner-controlled relay may require the shared-token admission
supported by the exact native Node. The owner creates the local protected
JSON configuration described in `docs/owner-relay-auth.md`; do not send
the contents, token, or token hash to anyone. On Linux add
`--owned-relay-auth-file "$OWNER_AUTH_FILE"` to the preflight and explicit
one-shot start. On Windows add `-OwnedRelayAuthFile $ownerAuthFile` to the
same explicit pinned owner relay probe, along with `-Relay -RelayOnly`
and the unchanged model/cache/speed gates. The optional path must be an
absolute local file; the native runtime performs protected-handle validation
and exact relay URL matching. The helpers inspect metadata only, pass
only the path, and verify the actual service's boolean
`relay_auth_configured` at readiness and during sampling. Missing or
mismatched status refuses the requested run; an older binary cannot
silently ignore requested authorization. The boolean is a configuration
proof only, not a relay admission or true cross-border performance claim.

Windows uses a strict native protected ACL: the dedicated NTFS directory
must have the current owner SID as sole explicit FullControl ACE with
container/object inheritance, and the credential file must have the
same sole owner ACE without inheritance. Both DACLs must be protected;
even an additional SYSTEM ACE is not accepted by this specific native
storage policy. Do not modify an existing user's folder ACL or change
the firewall. Create a new dedicated folder and locally provision it
through approved owner access. This stricter relay credential ACL is
separate from the existing CMS recipient directory policy.

## Owner-authorized direct-only single-source test

The offline preflight and bounded one-shot source also accept `--direct-only`
with an explicit, dedicated owner-approved `--udp-port` (1024–65535), instead
of all relay arguments. Run only in a newly isolated non-root Linux account
or VM with no existing service/data mounts. This mode refuses relay options
and does not change firewall rules or attempt to bypass network restrictions.
The Node admin API remains loopback-only, the source upload cap stays 2 MiB/s,
and the same independent file pin, CMS envelope, first-prepared window,
expiry, revocation and own scratch cleanup are preserved. Qualify the actual
already-approved listener and return path before publishing a real grant.

On the receiver, decrypt the single CMS privately and run the pinned warm
300-second probe without `-Relay`, `-RelayOnly` or `-RequireTwoRelayEndpoints`.
Preserve every existing acceptance gate: zero origin, independent expected
size/SHA, at least 64 MiB warm reuse, both rate windows and first/gap limits.
The one-source controlled loopback proof is not proof of cross-border
performance or a reason to retry a consumed, rejected or expired grant.

Do not use this helper against an existing model store or shared services.
Stop only the process created by this script and share only the redacted
receipt or the intended recipient's sealed ticket, not a plaintext ticket or
private key.

## Separately approved full acquisition source (not the probe)

A passing 300-second network probe does not extend the probe source's grant.
Its six-minute first-prepared window and its idle expiry are separate clocks.
For Qwen3-4B, even at 0.5 MiB/s, approximately 77 minutes of payload remain
after reusing 76 MiB (plus setup/verification reserve). Never pass the probe
receipt's idle expiry as a full-download lease.

Once the owner has independently approved a full acquisition following a
passing physical probe, an operator in a new isolated non-root account may
use the same pinned binary, model, public certificate, direct or authenticated
owner-relay settings, and new output directory from the preflight command.
Replace only `--serve-probe` with
`--serve-full --full-lease-seconds N` where N is the actual authorized
ready lifetime (480–7200 seconds). This starts a new private source, not an
extension or renewal of the earlier source. Do not reuse an output directory,
open a plaintext ticket, change existing services or firewall, or start a
new paid resource. The full profile is never automatically selected.

The redacted ready/status records identify `source_profile=full-acquisition`,
`first_probe_stop_ms=null`, `effective_ready_seconds`, and
`expires_at_utc`. The lifetime starts at ready, not first data; setup is
separately bounded. The advertised usable lifetime reserves 60 seconds
for shutdown within the explicitly requested lease. The 2 MiB/s source cap, pinned model, CMS recipient,
private scratch cleanup and grant revocation are unchanged. The source
ends at the effective ready deadline or explicit operator stop, does not
auto-renew, and does not assert that a receiver finished or passed WAN.
Use only the shortest actual remaining authorized lifetime with the
receiver, with the 120-second reserve; do not infer duration from this cap.
For the combined acceptance helper on a newly authorized grant, its own
300-second network gate still applies. Report a network pass with insufficient
time separately and retain verified pieces.
