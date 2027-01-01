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

## Single-stream automatic alternate

A pinned explicit receive with a configured single stream and no receiver
rate cap can otherwise be monopolized by a PENDING or slow peer despite a
second independently authorized peer having supplied the exact same
verified piece table. After 30 seconds with an unfinished piece, when a
distinct table-verified nonretired idle peer is available, the scheduler
cancels the existing read before requesting that piece on the alternate.
The stream cap stays one. A deliberate switch is not classified as a
transport failure or physical route outage. Unfinished bytes do not set
the bitmap or increase verified bytes; the complete alternate piece
must hash against the same table. The alternate is preferred serially
until it fails, at most one strategic switch per piece and at most eight
per acquisition. Existing actual transport retry budgets still apply.
The same bounded, single-stream alternate applies to an isolated receive-only
official archive fetch (or approved fixed file) with independently pinned
catalog identity and a live verified table from each distinct source. Its
archive progress now emits elapsed observations while stalling. It does not
mint a model task ID, register a model, activate an engine or bypass final
full-file verification. No change for unpinned/hybrid transfers, a receiver
rate cap, multiple configured streams, or a single reachable source; no
origin, new rendezvous or unauthorized relay is introduced.

The new `serial_source_handoffs` and `last_serial_handoff_ms` report
observed scheduling decisions, not corroborated remote failures.
The controlled 13 MiB two-source native loopback test reports the same
task, first source's 4 MiB, automatic alternate progress at about 30s,
full SHA and zero origin, peak one active piece stream. An explicit
extended synthetic 216 MiB paced alternate profile can be invoked as:

```sh
cargo test --locked --no-default-features --test peer_transfer serial_pinned_handoff_long_paced_alternate_profile -- --ignored --exact --nocapture
```

The long profile uses a distinct source's intentionally paced piece
preparation, not actual cross-border congestion or independent ISP
failure domains. It requires at least 300 seconds, independently
recomputed 120s rolling windows after 300s, >=524288 B/s both overall
and recent, <=60s progress gap, exact SHA, one stream and zero origin.
It is an explicit long engineering profile rather than an additional
300s in every ordinary build; the shorter real loopback switch is
required in native CPU CI. The separately pinned 31,226,193-byte original
official Windows Vulkan archive is also tested through the actual archive
receiver CLI, with two independent authenticated loopback sources: the first
serves 4 MiB then PENDING, the alternate provides the same pinned table,
only one piece stream is active, the export must match the whole SHA and
exact bytes, and zero origin or persisted source capability is accepted.
The native Windows test reuses the already fetched official fixture and
runs when the scheduler or its test changes (and on frozen release runs).
The engine installation panel now uses the same verified recent-rate and
stall warning as the model transfer view. Its public receipt projects only
consistent numeric observations and fixed stages; no raw source identity,
path or bearer capability. It distinguishes a verified alternate switching
decision from current goodput and never claims an engine was launched.
The controlled file transfer is not an engine activation or a GPU test.
Field D13/D15/D16 remain open.
