# Exact native combined CMS handoff proof

This dedicated synthetic Windows fixture exercises the exact previously
verified native portable candidate with SHA-256
`701c0ac2da8c8e0e54511932ee315ec59cca1447a92d31147b8cc6768e2eab3a`.
It does not use a user's recipient, ticket, private key or source.

Two locally generated inert scoped inputs use distinct RFC test public keys,
zero capabilities and loopback addresses only. Both are independently
encrypted for an ephemeral local certificate, combined with DecryptMany,
checked using the existing pilot framing, and copied through the fixed
no-preamble process stdin to the actual Windows EXE. Three cases are run:

- First pin correct, second pin wrong: all-line independent pin check rejects
  before initializing a peer connection.
- Both model pins correct, second piece-table digest different: same-content
  constraint rejects before initializing a peer connection.
- Identical content pins and two distinct inactive loopback sources:
  runtime reaches exactly two distinct dial attempts, cannot obtain a
  verified table, and commits no model or peer/origin bytes.

The synthetic same-pin attempt uses local receiver-only direct mode with no
public relay or origin. Zero-capability inert endpoints cannot provide data.
This is an exact handoff and strict-parser proof, not two-source successful
data delivery, WAN, or physical diversity. Existing native source-sharing
guard and user-facing acceptance thresholds remain unchanged.
