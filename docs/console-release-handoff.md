# Node → Console signed Windows Setup handoff (D02)

This file describes the first-edition release boundary. No official Setup is
currently signed or approved for distribution. The Console release record must
remain `null` until the actual approved final signed bytes are available and
independently checked. Do not substitute an unsigned portable ZIP, a pilot Setup,
a rebuilt binary, a GitHub PR artifact, a mock receipt or a model/engine archive.

## Verified downstream format

The independently inspected `burncloud/console` commit
[`ed2532f5d16a43a583bde56c5e6e543fdacd27d2`](https://github.com/burncloud/console/tree/ed2532f5d16a43a583bde56c5e6e543fdacd27d2)
contains [`web/node_release.rs`](https://github.com/burncloud/console/blob/ed2532f5d16a43a583bde56c5e6e543fdacd27d2/web/node_release.rs),
Git blob `745d8c1ca2b111ba998a2cef69176a8c0bf103ad`. The website and origin
compile the same four-field approval record; the path is derived, not supplied:
`/downloads/node/BurnCloud-Node-Setup-{version}.exe`. The record rejects unknown
fields, non-three-part versions, non-positive lengths, non-lowercase SHA-256s
and empty, untrimmed or control-containing publisher names. Each numeric
version part is 1–10 ASCII digits. Publisher length is 1–256 UTF-8 bytes.
The actual source still calls `parse("null")` at the inspected revision.

## Node-owned evidence bundle to prepare, not publish

Freeze the exact reviewed main source/tree, native CI run and original
artifact metadata, unsigned runtime pin, approved publisher and independent
signing-service result. Signing the runtime changes its bytes; sign the
uninstaller during the NSIS build and the final Setup after packaging, as
specified in [release.md](release.md). Record independently acquired final
role SHA-256, byte length and signer certificate DER SHA-256 for each of:

- `BurnCloud-Node-Setup-{version}.exe` (final signed outer Setup);
- `burncloud.exe` (the actual installed signed runtime);
- `Uninstall.exe` (the actual installed signed uninstaller).

Also retain the signing result, timestamp verification and trusted SDK
SignTool pin. Run `verify-windows-release-set.ps1 -Mode SetupOnly` before
installation and `-Mode AllThree -RequireInstalledSlot` after installation and before executing
runtime/uninstaller. Independently compare the original receipts, expected
role pins, actual file lengths/SHA-256, source and run. The `AllThree` result
must be `three-exact-signatures-pass`; a parsed receipt or its self-reported
fields alone cannot prove Authenticode, chronology, or approval. Keep the
three-role evidence and original Setup immutable; do not expose keys, local
paths or private data. Actual clean standard-user 4B GPU first answer and
other release gates are separate; preparation can precede field testing, but
a prepared handoff is not authorization to activate the download.

The native verifier now offers an optional, local **handoff envelope**. Supply
`-ConsolePublisher $approvedPublicPublisher` together with the existing
`-Mode AllThree -RequireInstalledSlot` arguments only. It performs all three native signature checks
in that same invocation, checks the exact current-user version directory and its
64-bit HKCU uninstall registration before and after signature verification,
and emits `console-release-handoff-prepared-not-approved`
with an exact four-field `record`, derived relative path, and complete native
verification receipt. Loose copies from separate version directories or an unregistered staging
directory cannot produce a handoff. The local slot check does not prove the
installer ran, prevent concurrent hostile same-account edits, or authorize rollback.
The expected Setup filename must match the frozen
version. It cannot import a previously serialized receipt as signature
attestation, create a site record, or publish. `SetupOnly` with this option
is refused. Without the option the original receipt schema is unchanged.
The public publisher is supplied from the independent approval record;
it is not inferred from an installer or certificate display string.

Only after the release reviewer matches the real Setup to the independent
approved signing record, mechanically project these four public fields (the
values below are descriptions/placeholders, deliberately not a valid record):

```json
{
  "version": "<reviewed frozen version>",
  "bytes": "<exact final signed Setup byte length as JSON integer>",
  "sha256": "<final signed Setup SHA-256 lowercase hex>",
  "publisher": "<approved public publisher display name bound to signing record>"
}
```

Take `version` from the frozen version, `bytes` and `sha256` from the final
Setup role only (never the inner runtime or unsigned file), and `publisher`
from the independently authorized public publisher record, not a registry or
installer display string. Provide the exact signed Setup and evidence-bundle
identity through the approved internal release handoff. The separate Console
workflow independently rechecks the original bytes/signatures and review,
then, only in its own authorized release procedure, updates its four-field
record, rebuilds both website and server from aligned source and checks the
actual public HTTPS bytes. No changes to Console or production are performed
by this repository or this document.
