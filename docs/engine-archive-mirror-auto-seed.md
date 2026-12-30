# Owner-opted original engine archive mirror/cache and seed chain

The embedded immutable official llama.cpp release catalog is the authority
for all CUDA, CPU and Vulkan archive names, exact sizes and SHA-256 digests.
A mirror may supply bytes for the selected original asset, but cannot change
its name, pin, target platform, or inventory. No arbitrary executable URL,
no implicit origin fallback from a peer-only transfer, no installation or
execution in this acquisition path.

`engine mirror-fetch` is an explicit operator action, with an owner-private
local JSON file mapping exactly one URL to each selected asset name. The map
must contain exactly the selected catalog entries, no duplicates or unknown
assets. URLs must be public HTTPS without credentials, queries or fragments
(or numeric loopback HTTP for owned local fixtures); redirects cannot escape
their approved origin. The payload is first staged privately and checked
against independent catalog size and whole SHA; corrupt data never enters
the pinned cache/export. Existing verified archives or cache are reused
offline, unmarked/corrupt existing content is refused rather than overwritten.

Example for an owner-approved mirror of Windows CUDA 13.5 assets, on a Linux
first node (example URLs are placeholders, not verified mirror addresses):
```json
[
  {"name":"llama-b13799-bin-win-cuda-13.5-x64.zip","url":"https://owner-approved.example/llama-b13799-bin-win-cuda-13.5-x64.zip"},
  {"name":"cudart-llama-bin-win-cuda-13.5-x64.zip","url":"https://owner-approved.example/cudart-llama-bin-win-cuda-13.5-x64.zip"}
]
```

Use an absolute new owner-private file and cache directory:
```sh
umask 077
burncloud engine mirror-fetch --backend cuda13 --target-os windows \
  --mirror-map "$OWNER_PRIVATE_PUBLIC_MIRROR_MAP" --cache-dir "$CACHE"
```

To explicitly become a new source automatically after **all** selected
archives are independently verified, on a currently supported Linux sender:
```sh
BURNCLOUD_P2P_UPLOAD_BPS=2097152 burncloud engine mirror-fetch \
  --backend cuda13 --target-os windows --mirror-map "$OWNER_PRIVATE_PUBLIC_MIRROR_MAP" \
  --cache-dir "$CACHE" --seed-ticket-output "$NEW_PRIVATE_TICKET_FILE"
```
An existing P2P receiver may likewise append `--seed-ticket-output` to
`engine peer-fetch`. No new public endpoint/discovery is created; direct
is the default and relay auto-seeding requires an explicit custom authenticated
owner relay. A nonzero upload cap is mandatory. The Linux process prepares
a new private ephemeral isolated seed store from the verified original
archive(s), creates the new local owner-only file only after all selected
grants are ready, and stays active until stopped. Acquisition and seed-ready
JSON report status and file path only; do not send private ticket contents,
keys or tokens. Stopping the process invalidates tickets and removes the
ephemeral seed scratch; the verified archive cache remains reusable. The
private ticket file is not overwritten or automatically distributed/deleted.

Archive mirror receipt counts verified accepted HTTP origin bytes separately
from verified reused cache bytes and peer bytes (zero). Subsequent explicit
peer fetch must report zero origin. Windows remains receiver-only; native
safe sender support is a separate verified stage, not a relaxation of the
existing Windows guard. The actual controlled archive acceptance reuses the
same already-downloaded, officially pinned Windows Vulkan original archive
for mirror A→B→C, without a second upstream download and without GPU/CUDA
compilation. This is not a claim about real WAN speeds or commercial mirrors.


## Metadata-only qualification before a large mirror download

Run this command from the actual authorized first-node network, with a private
map containing the exact selected official catalog asset names and approved
stable mirror URLs (never credentials, signed URL queries, or fragments):

```sh
burncloud engine mirror-probe --target-os windows --backend cuda13 --mirror-map "$approved_map"
```

This sends bounded HTTP HEAD requests only, follows the same explicitly approved
same-origin redirect policy as mirror-fetch, refuses non-200, nonidentity
encoding or missing/incorrect advertised lengths. It prints per-archive metadata
and latency without disclosing the URL. It neither opens nor creates a cache,
reads archive bodies, publishes a seed, or verifies the actual digest. A pass
therefore reports `metadata_eligible:true`, `verified:false`, `payload_bytes:0`.
A refused HEAD is not permission to weaken the origin or hash policy. A mirror
can advertise the correct length yet return corrupted data: follow only with
explicitly authorized `engine mirror-fetch` and full independent catalog size and
SHA verification before any publication. A HEAD pass is not bandwidth or
cross-border acceptance. The synthetic test uses the two CUDA catalog sizes but
no actual upstream archives, CUDA, or model execution.

## Native leased follow-on source after a completed acquisition

The original archive set can be shared for a bounded session on native Windows
(or Linux), with explicit owner opt-in, upload cap, private address or approved
authenticated relay, and a new private work directory **outside** the receiver
cache. Every selected official archive is independently verified before the
source listener is opened; no extraction or execution. A directly verified
archive directory can also be used with `engine seed-once`.

For `engine mirror-fetch` or `engine peer-fetch`, add
`--seed-once-work-dir <new-absolute-work-directory> --seed-bind-ip <private-IPv4>`
(or `--seed-via-relay`, with explicit owner relay/auth settings), optionally
`--seed-seconds 900 --seed-min-ready-seconds 420`. These flags opt into the
separate foreground lease, not persistent background sharing. The exact
archive receipt is produced first, and only after full re-verification does
the lease publish a new protected local ticket file and remaining duration.
No tickets appear on stdout. A source stopped or expired cannot serve
subsequent requests; only fresh owned scratch is removed. No owner grant is
restored on restart. Do not combine this option with legacy Linux
`--seed-ticket-output`. Ordinary Windows server remains receive-only/off.

Native mirror acquisition uses separate exact ownership recovery metadata for
a protected blob copy; it never renames over a guarded Windows directory,
never overwrites an unrelated file, and refuses a corrupt unmarked blob.
The native regression verifies the official original Vulkan archive (not a
real CUDA pair), mirror shutdown, B receives from A and auto-seeds, A expires,
then C receives from B, downstream origin zero and full independent SHA;
offline A cache reuse and both source cleanup. It is same-host controlled
evidence, not physical WAN/GPU acceptance.

Use `engine mirror-map-import --target-os windows --backend cuda13 --output <new-absolute-private-map-file>`
with the explicit approved JSON map on stdin. This validates all catalog names
and URLs before creating an owner-protected file through the same checked
native ACL API as private ticket registration. It refuses replacement, prints
only the count, and performs no networking. No manual ACL scripting is needed.

### Interrupted native export recovery

An incomplete Windows export is eligible for local recovery only when the
protected recovery record matches the exact catalog archive name, size and
SHA-256. The independently verified original is retained and the interrupted
copy is regenerated locally, without another mirror request. An unmarked
existing output, even an empty file, or an incorrect marker is ambiguous:
refuse it without modifying it. A crash between exclusive output creation
and recovery-record creation may therefore require a fresh isolated cache
directory; do not delete unrelated output or weaken the ownership check.
A complete copy must still pass the full independent checksum before use.
The native regression exercises both eligible recovery and refusal cases
using only synthetic archive bytes.

### Keep a successful download when follow-on seeding fails

Acquisition and the foreground seed session are different outcomes. If the
original archive acquisition succeeds but the leased source fails later, the
command exits unsuccessfully and emits a separate `archive_verified:true`,
`seed_session:"failed"` receipt referencing the previously verified archive
directory. Retain those original archives. After fixing the source condition,
use `engine seed-once` with the same archive directory and a fresh private
work directory; the source will verify all pins again before any listener or
grants. The recovery does not require another mirror or peer download.

### Source workspace space

The lease needs a separate additional full copy of the selected originals,
plus the exact 32-byte hash table entries per 4 MiB piece and a 16 MiB metadata
allowance. The work directory's filesystem is checked after acquisition and
before creating seed scratch, using caller-available space (Windows quota-aware
space, Unix `f_bavail`), not the receiver cache volume or volume-wide free
space. The ready receipt records the required and available bytes as a
snapshot, not an allocation guarantee. A same-volume cold acquisition for
the two catalog Windows CUDA13 originals can have three copies totaling
1,971,564,387 bytes before tables and metadata (download blob, exported archive,
leased work copy). With a warm verified cache, the separate leased work copy
requires at least 657,188,129 bytes plus tables and metadata, not a new
download. If the source workspace is insufficient, use the previously verified
receipt and choose another private work directory.

At 0.5 MiB/s, sending both CUDA archives alone takes at least 1,253.5 seconds;
at 2 MiB/s at least 313.4 seconds. A 300-second route probe is not a full
archive test. Select a bounded lease with enough remaining time for actual
transfer and verification.

A Windows interruption while exporting to `archives/` is treated the same by
mirror and peer acquisition: a protected exact export record allows a partial
owned export to be rebuilt from the independently verified local blob while
the mirror is offline. Invalid or absent records still refuse replacement.
The native end-to-end regression corrupts only its own synthetic test-cache
export and marker, checks refusal and preservation, then restores the record
and confirms the original official ZIP returns with zero source traffic.

### Receiver cache capacity and scratch lifetime

Cold archive acquisition now checks the caller-available space of the actual
cache blob and export locations before starting the network transfer. A
mirror acquisition also checks the actual temporary filesystem. Unix groups
by filesystem device ID; Windows groups by the canonical local drive prefix.
The same group includes both copies; separate groups check each location.
Different Windows drive prefixes are not proof of physically separate volumes
(e.g. aliases). Every actual publication rechecks caller-available bytes,
so the grouping is only a conservative planning snapshot, not a reservation. Current snapshots include the
full pinned size per copy, the P2P hash table where applicable, and a 16 MiB
metadata allowance. These are planning snapshots rather than a reservation.
The verified mirror scratch is released after the exact cache blob is
independently verified and **before** exporting. Thus a single cold archive
acquisition does not retain three simultaneous temporary/original copies. A
separately requested one-shot source still needs its own extra copy, checked
by the leased work-volume preflight.

An owned resumable checkpoint can be sparse; its logical length is not proof
of physical allocation. Existing checkpoints deliberately defer the cold
estimate. The exact export is checked at the actual copy, using the verified
source. On Windows a marked owned partial export may be reset for a local
copy after its exact marker and complete independent source have been verified;
wrong or absent markers remain refused. If a copy lacks storage, retain the
verified original and use the cache again, rather than fetching it from the
network. Results report the cold capacity snapshot or the explicit reuse /
deferred mode. The native official archive chain checks actual cold plans for
A/B/C, zero-origin warm reuse and scratch release before export.
