# Local resource continuity (D13/D17 component)

The explicit independently pinned P2P model receiver now holds the digest
transfer lock from destination preflight through complete SHA-256 verification,
model registration and the terminal receipt. A competing request for the
same weight (even under another alias) gets HTTP 409 with
`weight_transfer_in_progress` before starting a second peer transfer.
This is a conflict, not a successful second install. The hybrid path must
not treat lock contention as permission to fetch from its origin. A repeat
after a successful install still refuses replacement without explicit
authorization. The ordinary local verification route rehashes installed
bytes and refuses corruption; it needs no new payload or source connection.

For an independently pinned explicit model fetch, a small atomic
`swarm.task` record holds a random seed under the existing digest lock.
The progress and completion frames include its domain-separated
`local_resource_task_id`, which remains the same for the same locally
cached resource across cancellation, process restart, an independently
authorized replacement source or a different valid piece table. This is
a *local resource* identifier, not a deploy-intent, device identity, user
account, authorization grant or globally unique job across copied stores.
It contains no ticket, path, capability or key. Invalid task records
fail closed; ordinary or hybrid unpinned transfers do not claim such an
identifier. A valid task identifier never substitutes for a current valid
source grant or final independent SHA-256. No source is automatically
authorized by the mere existence of cached bytes.

During a pinned model receive with an unfinished peer body, the stream
publishes an elapsed-time observation every four seconds without counting
unverified bytes. Both the local starter and transfer views can display the
same local resource identity and warn once observed time without a new
verified peer piece reaches 55 seconds. The warning advises cancellation,
cache retention and checking reachable authorized sources. It does not
infer that a peer is definitely offline, change the owner's relay policy,
claim path failover or relax the required 60-second field gate.

Controlled tests use new synthetic loopback fixtures only: concurrent
same-digest requests produce one real transfer and one manifest; offline
post-restart verification consumes no network payload; a corrupt cached
copy is refused. A deliberately stalled P2P source yields one verified
4 MiB piece, then only protocol-pending heartbeats; the actual local HTTP NDJSON
stream must report no new verified bytes by 60 seconds. Cancel,
supply a different independently authorized fixture source, reuse precisely
4 MiB, retain the same local task identifier, receive only missing pieces,
and verify complete SHA. The prior 85 MiB abrupt-process-exit/corrupt-piece
test also checks the same task identity after process restart.

D13 remains open for automatic source switching between **actual independent
failure domains** under the strict real-network speed/60s gate, and for
the real authenticated service's account/deployment intent identifier
(D05/D12). D17 remains open for signed clean first installation, true
fixed 4B/official-CUDA cold deployment and real network/user acceptance.
These controlled tests neither create a public source nor prove WAN,
GPU, commercial use, production authorization or formal release.

## Local storage exhaustion

An actual Linux kernel `ENOSPC` injection uses the existing character
device `/dev/full` (not a filled host volume) only as the data-write handle
of an isolated two-piece temporary fixture. A previously marked 4 MiB
piece stays marked, the failing piece remains unmarked, no new final blob
is published, and the unrelated previous model bytes remain intact.
Restoring the normal file handle permits writing the missing piece and
verifying the exact complete raw bytes. This is a component kernel-error
regression, not a physical full-volume or Windows disk exhaustion claim.

The model pull/fetch boundary classifies actual storage-full errors and
typed cold-capacity refusal as `insufficient-storage`. Before any streaming
frame it returns HTTP 507; after headers are sent the NDJSON terminal
failure includes the same fixed code/message instead of leaking a local
path. The UI advises retaining verified pieces and freeing space before an
explicit retry. No automatic deletion, origin fallback or replacement.
Actual native volume exhaustion and the pinned physical 4B test remain
part of D14 acceptance.
