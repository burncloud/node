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
