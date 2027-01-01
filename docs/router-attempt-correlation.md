# Authenticated loopback chat attempt correlation (T02/D24 component)

The public Router draft at burncloud/router #184
[`7286154eb590a56b849ed378fbc9677678e44015`](https://github.com/burncloud/router/tree/7286154eb590a56b849ed378fbc9677678e44015)
defines a current Router dispatch trace with PostgreSQL `gen_random_uuid()`
in `crates/relay-server/src/billing/dispatch.rs`, and transmits it through
[`relay-http/src/lib.rs`](https://github.com/burncloud/router/blob/7286154eb590a56b849ed378fbc9677678e44015/crates/relay-http/src/lib.rs)
as the `x-client-request-id` header. Node handles that observed header
without inventing a production identity or authority. The Router draft
uses local claims separately and does not require supplier usage lookup
for its self-hosted route; Node does not impersonate that billing endpoint.

For authenticated loopback chat, a caller may provide exactly one
canonical lower-case UUID v4. Malformed/duplicate headers are refused
before admission. After verified resident model/profile and current
owner consent, a process-local set of up to 131,072 binary trace IDs
consumes the trace once; duplicate requests fail closed, including after
an owner lease reactivation. No eviction permits replay within the process.
A consumed trace is not proof of admission after a queue/shutdown race.
An exhausted correlation book refuses new correlated work. The trace is
not logged, used as authorization, stored on disk, or substituted for an
account, assignment epoch or GPU identity. Restart intentionally loses
this local book, and cannot establish durable exactly-once execution.

An actually successful HTTP response head echoes the trace, verified
weight and serving-profile SHA-256, current process instance and local
consent epoch. For SSE, these headers describe the admitted context only,
not completion or chargeability. The independent valid protocol terminal
and owner-local completed Token counts remain mandatory. Legacy local
chat without a trace retains its prior behavior; embedding's separate
opt-in recovery protocol is unchanged. The worker remains loopback-only
and private-key authenticated, and no new public HTTP listener is created.

The unit tests exercise exact canonical format, ambiguity, duplicate and
bounded-capacity behavior. The existing real same-host CPU Worker fixture
adds trace checks to its existing JSON and SSE samples (no additional warmup
or model downloads), checks the actual profile headers, invalid/replayed
trace with unchanged admission and usage, and replay across owner
reactivation. Actual external Router verification, authenticated device
assignment/region and physical GPU identity, durable request/attempt
receipt and settlement remain open. Neither the route nor these local
headers attest a physical GPU or prove commercial delivery.


## Bounded process retirement and external contract

The process-local book deliberately never evicts. An authenticated
chat Worker exposes a bounded numeric capacity snapshot as
`burncloud_chat_attempt_capacity` in its existing authenticated
model-readiness response and `chat_attempt_capacity` in the owner-local status. It reports the limit,
unique observed attempts consumed, exact remaining slots and a
deterministic advisory retirement threshold (10% remaining, capped at
8192 and at least one). The snapshot is not a reservation, completed job
count, usage, or bill. A trace that passes the local correlation boundary
may still fail later admission; its consumed slot is not refunded.

Default limit remains 131,072. An explicitly configured
BURNCLOUD_WORKER_ATTEMPT_LIMIT may only lower it to a canonical positive
integer, and is accepted only for chat mode. The existing local GUI
warns near retirement, disables fresh owner activation on exhaustion,
and retains the ability to pause an open consent. At exhaustion the
authenticated model listing reports not ready with no model advertised;
new correlated attempts and new legacy uncorrelated attempts are refused
with worker_attempt_capacity (HTTP 503). Known already observed IDs
remain refused as replays. An owner reactivation in the same exhausted
process is refused before warming or changing consent. A request whose
capacity check preceded exhaustion and already admitted jobs may finish;
the state is a snapshot, not a global dispatch transaction. The actual
low-limit fixture exercises JSON and SSE completion, exhausted refusal
without new admission or usage, pause, same-process reopen refusal and
fresh-process default-closed restart. No automatic process restart,
attempt eviction or cross-process replay permission exists. The external
Router must drain, remove the old instance, reconcile ambiguous prior
attempts and explicitly authorize a fresh registered identity.

Read-only review of the public Router main file
crates/relay-http/src/lib.rs (blob 2469e0e9d6ad3863062e12d62fdb40a2d5da50a9)
still shows HttpUpstream::send transmitting x-client-request-id but
constructing UpstreamReply with only status and body. The returned
authenticated correlation headers are not retained in that revision.
The external Router integration must retain and check them against its
assigned attempt, model, profile, registered Node instance and consent
epoch **before** forwarding a successful response from a self-built
route. A missing or conflicting head is an unknown outcome requiring
reconciliation and routing withdrawal, not permission to retry or
charge. An SSE head is not a terminal usage record. These changes and
real Router/GPU/T10 acceptance are outside this local Node component;
no other repository, production service, or commercial ledger is changed.

## Authenticated process/consent readiness observation (T02/T09)

The actual Router main after #180, commit
[`2f9d371a5ee4988aa89e21513ac5eaab0e786041`](https://github.com/burncloud/router/tree/2f9d371a5ee4988aa89e21513ac5eaab0e786041),
requires an independently verified GPU probe receipt and heartbeat strictly
less than 30 seconds old for the exact registered binding. Its database
contract remains owned by the separate Router workstream: Node does not
write the database, nominate a probe UUID, or treat an HTTP health check
as an actual GPU receipt. The verifier must independently run the
authorized physical inference and match assigned device/region, model,
profile, process and consent, before maintaining the Router heartbeat.

The existing authenticated loopback GET /v1/models has an additive
`burncloud_readiness_observation` field (schema 1), non-null only when the
verified resident profile and exact current owner epoch remain available.
It exposes only the process-local instance ID, consent epoch (canonical
decimal string), independently pinned model digest, verified serving
profile digest, required-GPU flag and locally observed full GPU offload
boolean. Not-ready has null binding/profile and empty data. A profile
missing its weight binding, full-GPU observation or canonical digest
cannot advertise readiness; owner pause, expiry, thermal refusal,
capacity exhaustion and crash withdraw the observation. No raw physical
GPU identity, customer, credential, path, or actual Router assignment is
included. HTTP response heads for correlated chat must match a freshly
observed process/epoch/model/profile; a new instance or epoch cannot
renew an old independent receipt. A snapshot is not a lease, reservation,
signed attestation or proof of a completed request. The Router's
independent monitor must fail closed on mismatch or unreachable Node
and obtain a new actual verified receipt before resuming. The actual
same-host CPU Worker fixture checks these relationships without claiming
GPU or cross-network production acceptance.

## Transient queue pressure versus verified identity (T09)

The readiness listing used by scheduling remains deliberately strict. A
healthy consented Worker with a full bounded queue still returns
`ready=false`, empty model data, and null readiness/profile observations.
The actual admission boundary rejects an additional request with HTTP 429
before admission or metering. Do not dispatch using the liveness field.

The same authenticated loopback listing additionally exposes
`burncloud_liveness_observation` with schema 1, a typed state
(`dispatchable` or `queue_saturated`) and the exact verified local
instance/epoch/model/profile binding. This is present only after the live
resident verification, GPU-required policy, thermal guard, exact current
consent and non-exhausted process attempt-capacity checks. Admission
availability is classified under the same lock: a transient full queue
does not erase an otherwise healthy identity. Closed admission, consent
expiry/revocation, invalid profile, child loss, thermal fault, restart or
permanent trace-capacity exhaustion all withhold liveness. A subsequent
actual admission still requires its existing reservation checks.

Router #180 distinguishes a 429 from an invalid physical probe and demands
a matching independent GPU receipt refreshed strictly less than 30 seconds
apart. An external independent verifier may use this proposed additional
observation to distinguish bounded temporary pressure from unavailable or
changed identity while it validates its existing receipt under its own
policy. It must not mint a receipt, renew a stale or changed binding, infer
physical health from a Node response, or send work while readiness is
closed. The external monitor and its receipt/heartbeat/dispatch logic
remain to be independently agreed and tested; this repository does not
write its database or change Router authorization. The actual same-host
CPU bounded-queue test checks authenticated saturation, 429, same-epoch
natural drain, in-flight owner pause and withdrawal; it is not real
Router, GPU receipt, WAN, or a measured 30-second overload guarantee.
