# Owner opt-in verified cache seeding (stage 1)

This opt-in is for already authorized, public/redistributable resources only.
An independent exact SHA-256 pin in an explicit peer fetch is required.
The fetch must finish verifying the entire content and publishing its model
manifest. Only then does Node recheck the exact local model and piece table
through the existing share path; incomplete, unpinned, or corrupt downloads
cannot automatically become a seed.

On a currently supported Linux sender in an authorized local network:

```sh
BURNCLOUD_P2P=direct \
BURNCLOUD_P2P_UPLOAD_BPS=2097152 \
BURNCLOUD_P2P_AUTO_SEED_DIGESTS=sha256:<independent-64-hex-digest> \
burncloud serve
```

Replace the illustrative digest with the exact artifact digest the owner has
approved for distribution. Up to 32 distinct canonical digests, comma
separated, no wildcard; no upload without an independently supplied matching
pin. The explicit upload cap is mandatory. For relay mode an explicit custom
owner relay allowlist and protected local authorization mapping are required;
public/default relays are refused. Receive-only modes and native Windows
sender mode remain refused at this stage. The engine-only isolated process
ignores this model auto-seed setting; official engine archive auto-seeding,
native Windows safe short-lived sender, and verified public-mirror import
are separate follow-up work.

The verified fetch success adds `auto_seed` status: ready, failed,
not-authorized, revoked, or not-independently-pinned. A seeding failure does
not invalidate a previously independently verified downloaded file. The
local P2P status marks a grant automatic. No automatic capability appears in
the fetch response, public network discovery, or persistent peer state.
An owner-local explicit share command can retrieve the existing ticket;
it does not turn an automatic grant into a persistent grant. Redistribute
the ticket only to authorized recipients. Automatic grants are deliberately
process-local; a later manual state edit filters all automatic grants from disk.
Explicit unshare suppresses that digest for the remainder of the process.
Stop the owner process or turn off the opt-in before starting a new process
to pause. No automatic restore from disk is claimed yet.

Acceptance: after actual isolated peer fetch A→B, B must be able to serve the
same verified GGUF to authorized C with zero origin and full independent
SHA; malformed pins, lack of owner opt-in, interrupted/corrupt transfers,
and revoked automatic grants must not advertise usable shares. Measured
ability to serve is separate from true local or cross-border Internet speed.
No new public relay or real external credential is necessary for synthetic CI.
