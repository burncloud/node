# Node receive authorization boundary (D06/D12)

This is a Node-side integration contract, not a deployed endpoint or a
replacement for the resource authority owned by the first-edition service.
The resource service remains the authority for identity, approved distribution
sources and lifecycle; the Node remains the authority for the independently
pinned bytes and local owner consent. The provider transport/wire format and
issuer verification must be agreed before automatic acquisition is enabled.

## Inputs and lifecycle

- Local owner intent binds the authenticated account, device, one acquisition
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

D06/D12 remains open until the real service contract is connected and a
frozen clean client automatically obtains all three independently pinned
resources under an authenticated account, proves expiry/refresh with verified
cache reuse, proves revocation and restart refusal, and produces redacted
receipts. D06 additionally requires the actual signed, dual-upstream-blocked
clean-device first answer. Do not replace any of these field requirements
with the component fixture.
