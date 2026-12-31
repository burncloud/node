# Smart starter: verify and reuse locally, otherwise permissioned P2P only

The smart deployment panel now follows the same asset policy as the official
external engine: a verified already-installed starter model is immediately
reused. If the pinned model is missing, the operator supplies authorized
model P2P tickets (not executable/archive tickets) in the transient starter
source control and confirms the action. The fixed starter catalog provides
the independently expected GGUF SHA-256 and exact length; the tickets do
not choose the model identity. A wrong local alias is refused, never replaced.
No automatic registry/HTTPS fallback, source discovery, automatic public
relay, secret persistence in the browser, or arbitrary model download.

The explicit owner-configured node transport still controls connectivity.
A direct or owner-configured trusted relay is permitted; a disabled transport,
public development relay, missing/malformed ticket or mismatched exact
starter pin stops before payload. On Windows ordinary P2P remains off unless
the owner explicitly selects a permitted receive-only mode, for example
in a new native session with BURNCLOUD_P2P=receive-direct; no WSL or public
listener/share enabled by this UI. An actual reachable approved source is
still required. Do not share real ticket contents with support.

The same local P2P fetch endpoint verifies each piece and whole model, and
the UI requires the exact independent completion and zero origin plus verified
peer/reuse accounting before local weight verification and the real text or
384-dimensional embedding smoke. A successful cache hit requires the usual
full local verified alias. Cancellation preserves verified cache; no automatic
retry, origin fallback, owner configuration change or unapproved sharing.
The final status distinguishes verified local reuse (no download) from newly verified P2P bytes, cache reuse, zero origin and an observed average when available. It includes elapsed time for this deployment/smoke only, not the installer download-to-first-answer or a production timing promise. The UI never displays private source tickets or endpoint identities. Smoke results do not prove physical GPU or WAN performance.

For a first domestic source, an explicit independently pinned owner mirror
import is a separate operation; see [native one-shot source](native-one-shot-seed.md).
It is origin acquisition and must not be claimed as peer-only starter delivery.
Ordinary explicit model registry/API workflows are unchanged; they are not
the new smart starter acquisition path.
