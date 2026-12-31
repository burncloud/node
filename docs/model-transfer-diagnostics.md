# Local resource failure receipts (D22 component)

The authenticated resource service, external production grant and
physical network acceptance remain pending. The existing local
independently pinned model receiver can now retain the most recent
observed failure associated with its local resource task identifier.
The local, same-origin, explicit support report uses schema 4
and contains optional `model_transfer_failure` alongside the existing
official engine installation and startup failure fields. It never copies source identity,
address, credential, ticket, model filename, real filesystem path,
private prompt or arbitrary error strings.

Actual phase labels cover preflight, peer discovery, cache opening,
piece acquisition, whole-file verification, model registration and
terminal receipt. Fixed diagnosis/next-action codes distinguish
unreachable source, declined source (do not claim a specific expiry or
revocation without an authenticated authority), integrity refusal,
insufficient storage, request interruption, registration/receipt
failure, and other acquisition failure. A dropped subscriber is not
proof that nothing was committed: refresh local status before retrying.
No data is deleted by the report. A confirmed successful terminal for
the same resource task clears its stale failure; unrelated successful
downloads do not clear another failure. Resource identifiers are local
non-secret correlation hashes, not account or deployment grants.

The browser accepts only those exact keys and fixed mappings and
refuses unexpected/raw data before allowing copy. Default CLI diagnosis
still never imports arbitrary server job JSON; the explicit local
browser report is the export route for model/engine job failures.
Controlled native peer tests check an actual declined piece table
against an unavailable peer, corrupted and shortened pieces, and
cancelled stall followed by a successful authorized same-task resume.
The actual Linux kernel ENOSPC fixture and typed storage classification
remain separate controls. These do not represent a physical WAN or
physical GPU test, production authority, real target full storage or
formal release evidence.
