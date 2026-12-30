# Local recipient assembly for an independently authorized multi-source pilot

A source's encrypted ticket is not an authorization to connect to arbitrary
sources or relays. Use only explicit owner-approved sources and an owner
relay configuration whose SHA-256 is independently confirmed. The native
receiver remains receive-only, the existing independently pinned model
digest and size remain mandatory, and the 300-second acceptance criteria
are unchanged.

When two or more approved sources have independently generated encrypted
CMS files for the **same existing recipient public certificate**, Windows
PowerShell 5.1 and 7 can combine them locally:

```powershell
& .\prepare-native-p2p-recipient.ps1 -Mode DecryptMany `
  -RecipientDirectory $recipientDir `
  -CipherFiles @($sourceOneCms,$sourceTwoCms) `
  -CipherSha256s @($sourceOneCipherSha,$sourceTwoCipherSha)
```

Use only the reported **Local private ticket file** with the existing native
pinned-model pilot's `-TicketFile` argument. Do not upload or print the
plaintext, private key, or endpoint details. The helper validates each
ciphertext's SHA against a locked private copy, decrypts inside the
existing owner-private directory, checks opaque ASCII line framing, rejects
duplicate cipher paths/pins and duplicate exact ticket lines, and writes
a new combined ASCII-LF file. The prior single-cipher `Decrypt` behavior
is unchanged. Any temporary ciphertext or plaintext produced by this
operation is removed on success or failure. It does not inspect source
identity, automatically start a transfer, choose relays, or promise
independent physical paths.

Multiple distinct opaque lines are not proof of separate relay endpoints.
Measure actual per-source contributions, anonymous selected relay endpoint
groups, verified recent/overall speed, first verified piece, gap and
origin bytes in the existing pilot, not just the number of tickets.
No real ticket or private key is used by CI; controls generate inert
synthetic fixtures locally. Real seed availability and permission are
separate operational constraints.
