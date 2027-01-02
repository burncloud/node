# Node receive authorization boundary (D06/D12)

The sections preceding “Default-off native receiver candidate” record the
historical component fixtures. The new runtime command in that final section
is implemented but remains disabled without independent provisioning; it has
not been deployed or passed the real D06/D12 field gate.

This is a Node-side integration contract, not a deployed endpoint or a
replacement for the resource authority owned by the first-edition service.
The resource service remains the authority for identity, approved distribution
sources and lifecycle; the Node remains the authority for the independently
pinned bytes and local owner consent. The provider transport/wire format and
issuer verification must be agreed before automatic acquisition is enabled.

## Inputs and lifecycle

- Local receive intent binds the authenticated receiving subject, device, one acquisition
  intent, and a fresh process-local cryptographic challenge. Never serialize
  the active capability material or persist it as a reusable login.
- Select the engine archive pins solely from the approved official catalog and
  the model pin from the approved model catalog, not from a ticket. The
  Windows CUDA 13.5 first-edition sample requires both official b13799 ZIPs and
  the independently pinned Qwen3-4B Q4_K_M file. The three required resource
  groups must be complete and individually consistent before dialing.
- A verified provider grant must bind that exact request and receive-only
  scope, a strictly increasing generation, the previous generation (on
  renewal), and an authenticated expiry reduced to a conservative monotonic
  deadline at Node. The two-hour ceiling is only a local per-grant safety
  bound; the provider may issue shorter grants. Reject missing, wrong-size,
  wrong-digest, inconsistent piece-table, duplicate or replayed capabilities.
- A natural expiry stops the owned acquisition future (rather than an
  independent task continuing with stale capability); a fresh authenticated
  status for the previous generation and a newer grant of the same scope can
  restart the acquisition with the same digest cache. Local verification
  rehashes all marked pieces. A corrupt marked piece is fetched again.
- Revocation, status loss, wrong binding, bad grant, or other terminal errors
  stop the intent. A terminal status must never be overwritten by a later
  apparently active update. Do not refresh on an ordinary transport failure.
  A process restart has a new challenge and cannot replay the prior response.
- The provider must actually enforce expiry/revocation at the sender, rotate
  capabilities and authenticate both the lease and status events. Merely
  decoding a transport ticket or hashing the returned JSON does not prove
  authorization. Do not use an untrusted URL, a manually pasted ticket, or an
  origin fallback to impersonate this provider.

## Local proof, and what remains

The shared resource-group validation is used by the real official-engine
receive preflight. The lease coordinator/adapter seam remains compiled for
tests only until a real authenticated provider is wired. The controlled
fixture exercises three exact synthetic resource pins, initial and fresh
generation, natural expiry cancellation, the existing partial-file resume
and per-piece rehashing, tamper rejection, final digest commit, and
source-capability refusal on Unix (direct in-process source service, no
network sockets). On native Windows the same receiver cache fixture uses
synthetic source bytes without starting a sender. The mock provider is not a
production authorization service. No production API, provider URL, real
ticket, credential, engine/model download, cross-network route or actual GPU
is asserted by these tests.

An additional inference-build regression exercises the production archive
and pinned-model download entry points over actual loopback QUIC, rather
than manually calling the partial-file writer. It uses two small synthetic
archive byte objects and a structurally valid synthetic GGUF, with their
independently computed SHA-256 pins, no public origin or relay. A test-owned
sender timer removes the complete first generation from the serving grant
table at the authenticated monotonic deadline. After expiry the receiver
obtains a fresh same-binding generation, checks old table and piece requests
are explicitly refused before and after reissue, rechecks both verified
archive caches, and resumes a real model checkpoint with one deliberately
damaged marked piece. The model receipt must preserve its local task ID,
credit only independently rehashed bytes, account for the remaining peer
bytes exactly, and commit the independently known SHA-256 without enabling
sharing. A separate active-revocation case must refuse the old capability
and never refresh or publish a model manifest. These controlled tests use a
synthetic in-process provider and separate temporary files; the sender is
bound only to loopback. They exercise the actual transport and local cache
entry points on inference builds, with no real issuer, production wire,
customer authorization, real official package, cross-network or GPU proof.
They are nested under `p2p::lease::tests` so the existing native Windows
lease regression selection includes them without adding a workflow.

D06/D12 remains open until the real service contract is connected and a
frozen clean client automatically obtains all three independently pinned
resources under an authenticated account, proves expiry/refresh with verified
cache reuse, proves revocation and restart refusal, and produces redacted
receipts. D06 additionally requires the actual signed, dual-upstream-blocked
clean-device first answer. Do not replace any of these field requirements
with the component fixture.

## Alignment with the public next contract

At `burncloud/next` commit
[`c116e4136118963ee5096bfbc686dc7a9fdd500d`](https://github.com/burncloud/next/tree/c116e4136118963ee5096bfbc686dc7a9fdd500d),
[Assignment and ArtifactDigest](https://github.com/burncloud/next/blob/c116e4136118963ee5096bfbc686dc7a9fdd500d/crates/kernel/src/model.rs)
and [Artifact/Deployment/Checkpoint](https://github.com/burncloud/next/blob/c116e4136118963ee5096bfbc686dc7a9fdd500d/crates/inference/src/model.rs)
define semantic boundaries. The test-only Node session additionally binds
opaque account, workload, assigned device, assignment epoch, deployment
generation, intent, trusted artifact-manifest digest, and a fresh local
challenge. The transport-grant generation is **separate** from assignment
epoch and deployment generation; on renewal none of the assignment or
artifact identity may silently change. Tests inject changes in those
fields on initial and renewed grants, preserving existing terminal refusal
semantics. The actual three-resource local-cache fixture uses the same
binding (synthetic identity only).

The trusted artifact's manifest digest is not a raw GGUF digest or a
P2P piece-table hash. The authority must validate ordered shards and
independently approved engine archive identities and lengths. A P2P
checkpoint can contain non-contiguous verified pieces. The aggregate
completed-byte count is not the verified **prefix** required by the
Next Checkpoint; an adapter must rehash contiguous bytes and bind the
source version, not substitute the aggregate. No cross-tenant cache or
private ticket is exported. These ports do not specify the real wire
issuer, signing keys, authenticated status channel, endpoint, consent
UI integration or service-side deduplication. The local UI intent guard
described in [local engine intent](local-engine-intent.md) is deliberately
not a substitute for the trust/assignment authorization contract.

## Resource object version and contiguous checkpoint projection

The public Next Checkpoint semantic contract requires a *verified prefix*
of the same remote object version. The Node's test-only receive provider
boundary now includes independently approved opaque source version values
for every ordered resource, and requires the authenticated initial or
renewed grant to echo the exact resource set including those versions.
Changing a source version while retaining the same bytes/digest,
reordering the independently pinned resource set or omitting a member
ends the intent before any source use. The capability's transport
generation is not the object version.

The controlled cache projection rechecks the pinned table, then rehashes
actual marked data from the first piece until the first missing or corrupt
piece, under the digest lock. A sparse verified aggregate (for example,
the first 4 MiB and a 31-byte tail with a missing middle piece) is not a
prefix of 4 MiB + 31 bytes. A changed version or table is refused; a stale
positive bit cannot extend the prefix. The projection returns the prefix
SHA and precise length without publishing, rewriting or authorizing any
cache entry. It is an internal proof for the future authenticated adapter,
not a deployed interface; production must supply the actual agreed source
version and artifact/part binding. No local test value is a real provider
identity and no cache data is exported or sent.

## Renewal status continuity boundary

The old authenticated status channel must remain observable during an automatic
refresh, even after local expiry cancelled the owned transfer. A natural-expiry
notice cannot erase a subsequent revocation or unknown status; loss of the old
watch is a terminal refusal. If the provider publishes a terminal notice while
its fresh response is becoming ready, the Node checks the old watch again before
using any new capabilities. A refused initial status is checked before invoking
the acquisition entry point. The provider must retain and authenticate the
previous status through this handoff, and the real authority must perform an
atomic revocation/expiry check at issuance. The local race controls do not prove
a real service transaction or authorization channel.


## First local receive subject is not commercial owner binding (D05/D06/D12)

The v1.5 product acceptance standard permits downloading the public Setup
without signing in. It requires authorized delivery of the public resources
without any GitHub, Hugging Face or cloud API key, and states that owner
binding, payment and accepting shared work are separately confirmed login
operations. This does not by itself specify anonymous resource grants.

The external resource authority and Console must agree the exact first
receive identity: either an ordinary authenticated BurnCloud account or a
restricted authenticated receiving session supported by that authority.
The latter is not assumed to exist; the current test-only account field is
an opaque trusted subject, not an implemented visitor protocol. Do not
synthesize an account from a machine ID, use a public bearer, reuse an
operator ticket or require commercial owner registration merely to prepare
an ordinary local download. Do not grant upload, marketplace admission or
billing authority as a consequence of a receive-only lease. The initial
subject/assignment, device-local confirmation, issuer trust and real wire
mapping are external contract decisions that remain open.

Keep these acceptance cases separate:
- A logged-out user can retrieve the approved signed installer independently
  of a resource grant. A fresh Node starts closed to shared work and acquires
  the three independently pinned resources only after explicit local receive
  consent and the agreed, authenticated resource-service subject.
- An authorized request for the wrong account, receiving device, local
  intent, process challenge or resource version is refused before starting
  the transfer. A page reload or replay may show an existing task, never
  create a second authorization or upgrade its scope.
- Mid-transfer natural expiry can renew the same authenticated receive
  assignment in the next generation and rehash verified cache pieces.
  Changing the account or device on the old status or renewed grant, changing
  scope to non-receive, or replaying a different process challenge refuses
  every resource and leaves the intent terminal. A new permitted local
  request, not a replay of the terminal intent, is needed to reuse cache.
- The fixed three files total 3,154,468,385 bytes. At the strict 0.5 MiB/s
  minimum, even pure payload transfer takes about 100.3 minutes; at
  0.4 MiB/s it takes about 125.3 minutes. A bounded two-hour lease is not a
  promise of completion. Automatic renewal is part of the real D12 gate,
  not an optional manual extension; do not weaken the speed or SHA gates.

The local unit controls inject these identity and renewal mismatches using
synthetic data. No external account, first-receive service, anonymous grant,
commercial device binding or remote authorization is created or claimed.


## Final local publication gate

A completed receive is not yet permission to activate a model or choose a
new engine. The production model downloader separates its verified cache
result and digest lock from manifest registration. A new manifest can be
written and synced to a hidden temporary file with the local write lock
held, then published with a synchronous no-clobber operation. The existing
manually requested replacement behavior remains separate. Official engine
extraction likewise verifies its private staging directory before renaming
it into its final bundle destination; selection prepares an uncommitted
fixed-catalog record before writing the commit marker. None of these
preparation steps creates a new visible model manifest or engine selection.

The test-only authority adapter can return this prepared work with its
still-live status watch and exact generation and expiry. Immediately
before short synchronous local publication it rechecks binding, active
status, channel availability and monotonic expiry, holding the watch read
guard through the callback. A refused or cancelled prepared value must
leave the independently verified cache and previous active state intact.
The controlled test uses actual loopback pinned model acquisition into
a fresh cache, actual manifest preparation, a verified synthetic ZIP extraction, and isolated engine selection
records, then checks active revocation, status loss, wrong generation,
expiry, cancellation, late manifest conflict (no overwrite), and success between preparation and activation.
No account, provider wire, signed release or GPU is involved. This is a
local final-check boundary, not a remote atomic transaction, not a
cross-filesystem two-resource commit, and not permission to replace an
existing model. The real provider still must authenticate status and
coordinate revocation and activation policy before automatic deployment is
exposed.

## Default-off native receiver candidate

The candidate command `burncloud receive-authorized` is a native Windows x64
CUDA-only runtime entry, not an automatic registration service, public release
or production deployment. It has no endpoint, task, certificate or key
argument, no environment override for issuer trust and no browser endpoint.
An absent enrollment fails before networking or opening a model store.
The local owner must separately confirm receive at an interactive terminal and
publication after complete verification. Piped confirmation is refused.

The independent enrollment/commissioning procedure still requires product and
operations approval. Only a trusted operator may provision the fixed protected
`~/.burncloud/receive-authority/` directory, with four owner-private files:

- `issuer.json`: schema 1, exact approved canonical HTTPS origin as `origin`,
  lowercase SHA-256 `ca_sha256` of the independently distributed CA.
- `authority-ca.der`: that exact trusted DER CA certificate; no system-CA or
  redirect fallback.
- `assignment.json`: schema 1, positive task, `device_public_key` as canonical
  unpadded base64url Ed25519 public key, and the seven exact Console scope
  fields from the trusted registration/inventory channel.
- `device.key`: the corresponding owner-private 32-byte raw device signing
  credential, independently provisioned; the Node never prints or generates it
  as enrollment, never self-registers and never treats this file placement as
  proof of Console registration.

The runtime uses real receive-only P2P entry points with the fixed two
official archives and pinned Qwen GGUF; no registry fallback or auto seeding.
It holds the local model-store owner lock, prepares the engine bundle and
manifest without publication, independently verifies exact peer+cache byte
accounting, then recomputes full SHA and piece-table identity before activation.
Only a verified current authorized decision with a live monotonic deadline
allows model-last local publication. Known conflicts are checked before any
commit. This is not a multi-filesystem transaction: I/O failure or an
independent privileged writer can still interrupt partial engine publication;
no existing manifest or installed bundle is overwritten. A subsequent ordinary
engine start independently verifies the installed bundle again.

On native Windows the authorized receiver additionally requires protected
owner-only local NTFS model storage and its `blobs` and `manifests` directories,
and protected engine destination ancestors. Fresh final directories are
created with the existing owner-private policy; pre-existing broad ACLs,
reparse points and shared or removable storage are refused without repairing,
moving or deleting them. An independently provisioned private model path may
be supplied through the existing storage configuration; ordinary Node mode
and legacy caches are unchanged. Before the activation request the exact
three files are independently rehashed from deny-write/delete handles with
pinned private parents, and the official engine members are held/verified
through the decision. Holds survive publication; for the fresh bundle rename,
the protected engine parent remains pinned, then installed members are held,
identified and verified before its startup marker. The model manifest and
engine rename destination directories use write-compatible handles that
still deny delete/rename sharing. Their exact private ACL and held identity
are checked before and after child rename operations, with the restrictive
ancestor and resource file handles still held. This protects against
ordinary unrelated local accounts, not the current owner or administrators.
A filesystem failure after installing a verified bundle still does not imply
a successful model or startup activation.

The output contains only the three verified resource digests, table hashes,
lengths, peer/reused/origin counters, generation, activation receipt digest
and reported source-revocation outcome, with no ticket, key, endpoint,
source identity or account fields. Source revocation may be unconfirmed.
The command does not start inference or authorize GPU sharing. The operator
enrollment channel, real Console/PG and resident-source integration, native
physical test, and signed D06 delivery remain separate acceptance gates.

### D18 startup commit foundation (not grouped deployment)

The ordinary owner-local startup preference uses the same protected
append-only choice records as before. Writers now coordinate through a
short-lived owner generation lock in a private sibling directory, independent
of the model-store daemon lock. A staged complete marker is synced outside
the choice inventory before a no-clobber publication. Abandoned records
and marker staging files do not select a different engine. Corrupt committed
legacy records still require explicit default reset.

The reserved group record format binds the fixed Windows CUDA and Qwen
resources, exact model-store identity, prepared manifest digest, piece-table
digests and activation receipt. This layer does not write any production
group or expose a group-backed model. A committed group is refused by the
legacy reader rather than selecting an engine or reverting to an older choice.
A valid or recognizable corrupt group cannot be reset through the old
legacy preference writer; group-aware readers and retirement are subsequent
changes. Manual preferences retain their existing format.

The final marker is one no-clobber publication, not a proof of physical
power-loss durability. Linux uses rename without replacement and directory
sync; the existing Windows tempfile primitive uses a no-replace move after
syncing the marker file. Native process termination tests are distinct from
physical power-loss acceptance. The authorized runtime still has its
documented separate engine/model publication boundary until the grouped
readers and actual single-commit writer are connected.

The root-aware group journal protects the fixed model alias and the pinned weight from ordinary Store operations while group-aware visibility is not yet implemented. A pending record reserves no alias; its pinned weight is retained conservatively. A complete root-matched record and marker deny ordinary list, get, import, replace, copy and remove of that alias, including publication of a previously staged candidate. Independent model roots retain their ordinary manifests. The marker's root index is not authorization; an uncertain journal cannot create an available group or an absent fixed alias. Only a complete verified record and marker can identify a different root safely. A damaged or unknown group withholds the fixed alias even if its prior ordinary manifest exists; its bytes stay retained and unrelated ordinary aliases remain usable. Explicit group retirement and cleanup remain separate from this read-only foundation.

A later complete, canonical legacy preference may clear an earlier known legacy-only marker error, preserving explicit default recovery. It cannot clear an unidentifiable group generation, a recognized group marker or an unreadable record/marker.


The group journal now binds the observed local owner home directory identity
while the process is alive. An absent or changed identity is not an empty
journal; the fixed alias and fixed-weight association remain unavailable,
without removing prior ordinary manifests. A separate content-addressed
owner-private manifest directory in the model root is checked against the
canonical fixed-model metadata and group record hash. Missing, noncanonical,
wrong-pinned, linked or mismatched manifests cannot establish group
availability. There is no production group publisher or group-backed
inference in this layer. The seal staging helper is exercised only in test
fixtures, including concurrent no-replace and process termination; no real
authority or resource is issued.

Ordinary copy, push, share, delete-before-unload and create-from use the
ordinary-only reader. A raw blob digest cannot establish a new ordinary
association with the fixed group pin while this root is protected, its
group identity is uncertain, or a pending record retains that pin. Existing
ordinary model aliases remain usable until actually protected.
Final staged ordinary publication rechecks this guard. The eventual group
writer must still coordinate all local publication under the common owner
generation lock, and persist an owner/root-bound refusal witness before
publication to fail closed across a replaced or lost HOME after restart.
Older and peer-only binaries require safe upgrade/rollback or explicit
refusal before any grouped production deployment.


The owner-private root refusal witness binds the exact local generation,
canonical group record SHA and root, owner HOME and journal identities. It
is not authority: a missing or mismatched marker, witness, journal or seal
cannot expose the fixed alias or permit raw fixed-pin reuse. Witnessed but
uncommitted generations remain unavailable until a valid matching marker
or explicit authorized retirement/recovery. Unsupported builds refuse
fixed-pin publication, transfer and forwarding on either group residue,
retain its weights and hidden ordinary references, and preserve other
ordinary data. Historical binaries and signed upgrade/rollback entry
points still need explicit launch guards before a group writer can be
enabled.

The root guard binds the actual model-directory identity when the live ordinary store opens, after directory creation. It checks two bounded observations of the same owner journal, including generation bounds, canonical record and marker byte digests, witness data, and directory identities. Change or an unverifiable root refuses only the fixed group alias and retains its bytes; no startup choice or group permission is created by scanning. This is a read-consistency check, not a durable transaction or authorization.

A daemon's automatic ordinary engine selection uses the same root-bound
read observation as its Store guard. The newest verified ordinary choice may
remain usable for an independent root when a complete marker identifies a
different root; same-root or unknown group state refuses automatic startup.
The typed group generation and canonical record digest are denial-only in
this layer. Explicit owner engine configuration retains its ordinary
precedence but never releases a protected model alias. Unsupported builds
also recheck saved ordinary grants before binding a sender and before
returning index or piece data, preserving grant files and unrelated shares.
Standalone owner-source authority and group-aware execution are not enabled
by this observation.

An immutable group preflight may read the exact already committed metadata
under the same existing owner generation lock, without creating or repairing
its storage. It releases that lock before hashing the fixed weight and
verifying the pinned installed official engine bundle with held private
resource handles, then reacquires and rechecks the exact root/generation/
record/marker/witness plus both resource identities. This does not re-download
or rehash the original archive copies at startup; their identities and
receipt are separate fields in the group record. This stage exposes no model
or executable startup and refuses group execution even after successful
local verification. Synthetic byte and metadata regression fixtures are not
a positive proof of the physical fixed 4B model or CUDA bundle.

Both local verification phases bind the exact existing lock-file and
lock-directory identities, not just their byte content. Persistent binding
of those identities across restarts belongs to the future writer; old
metadata without that proof cannot authorize group execution.
Before group execution is enabled, the same typed matched snapshot must reach
Store and Engine without the ordinary resolver. Off, explicit CPU/Vulkan,
an alternate CUDA root, or even one explicit Worker override must refuse any
conflicting group launch before process or network activity while preserving
ordinary owner settings. The final launch must recheck exact bundle inventory
and separately validate existing grants and every forwarding boundary.

### Ordinary model-source checks while grouped startup remains disabled

The store and its ordinary P2P service inspect the same live, root-bound group
journal. Windows model daemons retain their existing off or receive-only policy;
this change does not restore or enable Windows ordinary sharing. An isolated
engine archive or explicitly leased independent source retains its own authority
boundary. Neither a local ordinary model alias nor an old saved model share
establishes permission to transfer a group-retained fixed model digest.

Ordinary copy, create, import, upload, direct model URL acquisition, registry
model layers, and peer acquisition check the fixed model digest before the
applicable network or publication step. A registry manifest may have to be
retrieved first to discover its digest, but a blocked layer is not requested.
Known existing independent ordinary aliases can still be read or explicitly
removed; this does not permit new associations with or transfer of the fixed
protected weight. A valid unrelated model root remains independent; an
unverifiable owner/root/disposition refuses the protected digest and keeps the
existing bytes. An old authorized resource receiver uses its separate verified
receipt path to receive and stage the fixed resources; a public receive-only
setting alone does not confer that authority.

These are source and local publication checks, not a claim of atomic group
activation. A future group writer must serialize final ordinary alias guard and
publication with the single owner commit marker, without holding the owner lock
through network I/O. A future group runtime must independently check the shared
model and engine snapshot before launch. Ordinary saved grant restore, service
preflight and queued service return are guarded, but the actual QUIC READY and
subsequent accepted bytes require a short epoch-bound authorization at each
nonblocking submission. Bytes already submitted cannot be recalled; an aborted
local queue must not be treated as sent or acknowledged. Production group
publication remains disabled until those paths, independent owner-source file
authority, native Windows coverage and lifecycle tests are complete.
