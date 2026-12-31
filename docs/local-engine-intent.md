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
