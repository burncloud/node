# Local engine installation intent freshness (D05/D17 component)

The Node-side direction is consistent with the public, semantic Rust
contracts in `burncloud/next`, inspected at commit
[`c116e4136118963ee5096bfbc686dc7a9fdd500d`](https://github.com/burncloud/next/tree/c116e4136118963ee5096bfbc686dc7a9fdd500d):
[inference ports](https://github.com/burncloud/next/blob/c116e4136118963ee5096bfbc686dc7a9fdd500d/crates/inference/src/ports.rs)
require exact artifact pinning, same-object deduplication, verified local
preparation, proper owner/generation and recovery instead of replay.
[Kernel Assignment](https://github.com/burncloud/next/blob/c116e4136118963ee5096bfbc686dc7a9fdd500d/crates/kernel/src/model.rs)
binds the account, workload, execution node, and lease epoch.
[Identity access control](https://github.com/burncloud/next/blob/c116e4136118963ee5096bfbc686dc7a9fdd500d/crates/identity/src/ports.rs)
requires the current trusted session and role to be verified.
These are semantic interfaces, not a deployed HTTP grant protocol.

This local browser control uses the existing same-origin/loopback safety
boundary plus an independently random process instance and the current
displayed job serial. Owner confirmation must include that snapshot.
The same exact confirmed (instance, prior serial, backend, source
generation) returns the original job ID/receipt, while running or
after termination, and never starts a second transfer. A changed backend,
generation, stale instance, older serial or new competing intent refuses.
Cancellation is bound to the current instance and exact active job ID.
The owner may observe the state after a refresh, and explicitly confirm a
new retry using a fresh displayed snapshot. A replayed terminal receipt
is historical and does not prove that the on-disk bundle still verifies.

A browser close does not create a second owner operation; existing
request-cancellation and atomic finalization rules still apply. No
background continuation, new source permission, or model/engine launch
is granted by the replay control. Instance guards are non-secret local
freshness observations, not credentials, account IDs, signatures, or
physical device attestation. They are not persisted in browser storage.
A process restart invalidates earlier local confirmations.

Real Node account/device assignment, authorization-grant issuance/status,
authenticated revocation/renewal, resource manifest selection, price
agreement, and website deep-link recovery remain external contract
integration. The local guard must not be presented as the central
Assignment/Authorization or a proof of D05/D06 production acceptance.

## Source registration and new acquisition handoff

A browser registration may not run during an active installation, including
preflight, acquisition, cancellation or finalization. A bounded private
registry commit owns a separate process-local slot; duplicate registration
and a new install both refuse until the slot is released, without holding a
synchronous lock during file I/O. The browser disables competing controls;
server-side exclusion remains authoritative for stale tabs. The existing
local intent guard remains required for actual installs. Immediately before
new archive acquisition the previously captured source registration is
compared against the most recent committed owner-local generation and exact
links. A changed, missing or unverified source refuses before payload. An
uncommitted interrupted registration does not replace the last committed
generation. Explicit independently configured sources and existing verified
installations retain their separate boundaries. No existing files are
deleted or automatic authorization created. A local snapshot is not atomic
against a hostile concurrent filesystem editor, nor is it remote revocation
or real authenticated resource authority (D12).
