# Resident model and official archive sources on one Linux host

This is an operator design and isolated acceptance procedure, not a live host
installation or approval. Do not modify unrelated containers, databases,
firewall, keys, ports, or historical data.

## Independent service lifetimes

- `deploy/burncloud-resident-seed.service` owns a single immutable GGUF.
- `deploy/burncloud-resident-archives.service` owns the pinned official CUDA
  and llama.cpp archive pair. Its backend/target are selected from the compiled
  catalog, not arbitrary filenames. Each archive has an independent grant.
- The services use different dedicated non-root accounts, files, state roots,
  sockets, network ports and upload limits. They may run indefinitely, but the
  client grants remain individually time-bounded (60–7200 seconds), revocable,
  and are invalidated on process restart. The operator issues a fresh grant
  when authorized. Do not store or disclose its plaintext.
- On a new isolated host, the operator checks absence of the planned users,
  roots, ports and units before creating them, verifies the exact prebuilt ELF
  and immutable model/official ZIP pins, installs root-owned unit and 0600 env
  files, and starts only the explicitly approved service. No automatic boot
  enablement is performed by the examples. A separate operator decision is
  required for boot enablement and any second network listener.
- A stop of one unit must not stop the other. Use the named service and its
  owner-scoped `seed-control status/observe` for inspection. Stop before editing
  a configured identity, file pin, or cap; the persistent configuration marker
  refuses silent changes. Preserve the original data, state and grants' privacy.

## Sender congestion control

The fixed units explicitly default to CUBIC, not an inherited manager variable.
A trusted root-owned EnvironmentFile may explicitly select
`BURNCLOUD_P2P_SENDER_CC=bbr3` for direct-only evaluation after operator
approval. The selected policy participates in the persistent configuration
marker and the actual startup/observe receipt; switching policy under an
existing root fails closed. Historical markers without this field mean CUBIC
and remain readable without modification. Use a fresh isolated state root for
a different policy; do not delete or edit an existing root or revive grants.
The current BBR3 candidate is not a new default or a WAN performance claim.

## Issue a recipient-sealed short grant without a plaintext file

The Linux resident control command accepts only a pinned recipient **public**
X.509 certificate. The private key stays on the recipient device. Use the
owner's dedicated private output folder (0700), exact already verified local
binary, owner-scoped source root, and independently known resource SHA-256.
The system `/usr/bin/openssl` must provide CMS AES-256-GCM and RSA-OAEP SHA-256.
The command never writes the plaintext generated grant to a file: it is
passed through an in-memory pipe to OpenSSL. No ticket is printed.

Example model grant for an already authorized resident source (fill the
actual independently approved absolute paths and public hashes):

```sh
burncloud seed-control --root "$APPROVED_MODEL_ROOT" issue-cms \
  --seconds 7200 --recipient-public "$RECIPIENT_PUBLIC_PEM" \
  --recipient-sha256 "$RECIPIENT_PUBLIC_SHA256" \
  --expected-digest "$MODEL_SHA256" \
  --cms-file "$OWNER_PRIVATE_OUTPUT/fresh-model.ticket.cms"
```

For the official archive resident source, repeat `--expected-digest` once
per catalog archive; both digests must match the pinned resident selection.
Do not reuse an existing output path. A changed or missing recipient pin,
wrong resource set, expired public certificate, pre-existing destination,
or encryption failure fails closed. If encryption or publication fails
after issuance, the command revokes only the newly issued grant IDs; if
revocation cannot be confirmed, it reports failure and the original bounded
expiry remains. No other grants are revoked, and the resident source is not
started or stopped by this command.

The local owner receipt lists grant IDs for explicit revocation, cipher
SHA/size, recipient pin, resource pins, expiry and lease duration. Keep IDs
private; send the encrypted CMS and only the necessary redacted fields to
the authorized recipient, never plaintext tickets or private keys. No
external message, automatic renewal or unlimited grant is implied. The
recipient can decrypt with the existing CMS-compatible native PowerShell
path; successful transport and real GPU acceptance are separate.

For an explicit recipient handoff, write the local owner result with
`umask 077` to a new owner-private file (do not upload that file). Then
generate a separate allow-listed metadata record without any grant IDs:

```sh
python3 scripts/resident-cms-handoff.py \
  --owner-receipt "$OWNER_PRIVATE_OUTPUT/owner-private.json" \
  --cipher "$OWNER_PRIVATE_OUTPUT/fresh-model.ticket.cms" \
  --expected-recipient-sha256 "$RECIPIENT_PUBLIC_SHA256" \
  --expected-digest "$MODEL_SHA256" \
  --minimum-remaining-seconds 120 \
  --output "$OWNER_PRIVATE_OUTPUT/ready.json"
```

The helper verifies the existing **encrypted** bytes (not decrypted ticket
contents), independent recipient/resource pins, private-file permissions,
expiry and remaining time. The minimum receive reserve is 120 seconds;
use a longer minimum if the transfer size and measured speed require it.
For an archive pair repeat both expected digest flags. The new `ready.json`
contains only cipher SHA/length, recipient/resource SHA pins and bounded
expiry/check time. The recipient must re-evaluate remaining time immediately
before downloading. The helper never starts, renews, revokes, sends or
decrypts a grant and never modifies the ciphertext or existing receipt. A
rejected export means no handoff. Only the approved encrypted CMS and
redacted metadata may be shared.

## Changing the resident sender policy on an existing approved bind

Keep these two operations separate. The #201 one-shot source and original
Windows EXE are the conditional warm-cache completion path; an explicit
BBR3 resident source is an independent operational rollout, not a change to
that already-delivered test.

| Stage | Unit / root | Network / identity / grant |
| --- | --- | --- |
| Known-good CUBIC | Record exact installed ELF SHA, original unit, original environment file, state root, pinned immutable resource, CUBIC cap | Record the approved exact IP/UDP port and identity locally; prior grants remain short-lived. |
| Staged BBR3 | Separate named unit, environment, dedicated state root, same verified ELF and original read-only file. Select BBR3 explicitly. | Same approved bind is reused sequentially, never concurrently; explicit owner-approved cap, fresh identity and fresh independent grants. |
| Rollback | Original CUBIC unit and exact original root/ELF/environment/cap | Reuse original approved bind and verify original identity. Issue fresh grants; old ones never revive. |

The fixed unit templates hard-code their state roots. Copy/render a **distinct**
operator-approved instance of the template with matching `StateDirectory`,
`EnvironmentFile`, `ExecStart --root`, and unique unit name. Do not edit an
existing root marker to change the policy. Record paths and identities in the
operator's private checklist only, never include plaintext tickets or keys.

1. Before staging, independently verify the chosen executable and model/ZIP
   lengths and SHA-256. Verify the proposed root is absent and explicitly
   authorized, with no overlap with other services or historical data. Keep
   the original model and CUBIC root unchanged. Review the actual host cap
   allocation and obtain approval for any additional port or unit.
2. With a single approved bind, stop only the named CUBIC unit and confirm
   its MainPID is zero, inactive, control socket closed, and the exact
   approved UDP bind is free. Keep its root and files. Do not stop unrelated
   services to make a port available.
3. Start only the staged BBR3 unit. Check owner, executable SHA, bound IP/port,
   new identity, source PID, observed congestion control and rate. Issue a
   fresh short grant. Old CUBIC ticket must be rejected. Test full independent
   SHA and peer-only accounting before broader use.
4. If the stage fails, or the owner chooses rollback, stop only the BBR3
   unit and verify it released the binding. Restore the original CUBIC unit,
   original marker/root and environment. Confirm original identity and
   actual CUBIC policy; issue fresh grant and verify full transfer. Neither
   old CUBIC nor BBR3 grant may be revived.

The disposable hosted fixture exercises these three steps against one
private loopback namespace and the same read-only GGUF. It does not install
on a real server, enable boot startup, change a firewall, or validate WAN
performance. No test or deployment is authorized simply by this checklist.

## Allocate the configured payload budget first

Each process enforces its own payload cap, **not a shared host cap**. Two
2 MiB/s processes could configure 4 MiB/s aggregate before protocol overhead.
This offline planner cannot shape OS traffic, measure actual external-link
capacity, authorize a listener, or constrain other processes. Its purpose is
to reject an overcommitted configuration before either service is started.

For example, if the owner authorizes only 2 MiB/s of aggregate application
payload and the urgent model needs the full 2 MiB/s, leave archives stopped:

```sh
python3 scripts/plan-resident-host.py \
  --host-payload-bps 2097152 --model-upload-bps 2097152 --archive-upload-bps 0 \
  --model-port 45831 --archive-port 45832
```

A zero allocation means the service stays stopped; never pass zero as an
unlimited rate to a source. For simultaneous sharing of the same approved
2 MiB/s payload budget, an example allocation is 1.5 MiB/s model plus
0.5 MiB/s archives. If the model's acceptance requires 2 MiB/s, do not use
that split during the measurement. For separate sequential authority,
stop the currently active unit first and obtain the approved cap for the
next one. Never assume the example port 45832 is open or owner-authorized.

Monitor actual source PID, uptime, prepared/submitted/ACK and receiver
verified bytes independently. Account for protocol overhead and other
traffic if a hard physical interface limit is required. The planner and
unit limits do not enforce such a wire limit. Keep the CUDA and llama.cpp
packages out of the small Node client; use the official prebuilt archives
and verify every SHA before installation or further seeding.

## Disposable automated evidence

The hosted-Linux fixture creates unique test-only users, directories and
services, and a private shared loopback network namespace. It checks
individual control-socket isolation, independent actual pinned payload
transfers, simultaneous progress, full peer-only byte accounting and
stopping archives while retaining the model process and its grant. The
test uses synthetic 2 + 8 MiB/s allocations, not the owner-approved
bandwidth for any live host. The model is a synthetic GGUF container;
the official archive pair is independently pinned. It does not exercise
GPU inference, Windows installation, production deployment or actual WAN.
