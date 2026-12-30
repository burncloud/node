# Optional local owner relay authentication

An owner-controlled HTTPS relay for future physical testing must not become
an unauthenticated public relay. Iroh 1.6.0 already supports relay-specific
native WebSocket Authorization bearer headers via RelayConfig, and the
pinned Iroh relay 1.7.0 supports server-side shared-token admission. See
the upstream [relay documentation](https://docs.iroh.computer/add-a-relay)
and [relay access configuration](https://github.com/n0-computer/iroh/blob/v1.7.0/iroh-relay/README.md).
This change uses the existing dependency. It does not deploy any relay,
create credentials, or connect to outside resources.

In addition to the existing explicitly owner-selected
`BURNCLOUD_P2P_RELAY_URLS`, the owner may opt in by setting
`BURNCLOUD_P2P_RELAY_AUTH_FILE` to an absolute owner-private local file.
The environment contains a path, not a bearer value. File format is a
JSON array of entries, exactly one per configured relay URL, using
independent owner-generated 32–256 character base64url/alphanumeric
tokens; no unknown fields or duplicate/outside/missing URLs:

```json
[
  {"url":"https://owner-a.example/","token":"<owner-generated-token-a>"},
  {"url":"https://owner-b.example/","token":"<owner-generated-token-b>"}
]
```

This is an illustrative schema, not an actual file or usable credentials.
The owner creates and authorizes each relay and stores its token privately
on the endpoints. Do not send the token, its hash, the private file or
ticket in chat, source control, logs, CLI arguments, or reports. Configure
TLS and restricted relay access separately; never use a default open or
public-development relay for a production pilot.

Full-feature native builds read the protected file handle (Unix owner-only
regular file, no leaf symlink or hard links; Windows verified owner-private
directory and credential file). Unsupported builds fail if explicitly
configured. The credential is bound to its exact prevalidated URL in
memory; it is not inserted in a ticket or persisted model state. A missing
or invalid configured file is a refusal, not a fallback. Existing
unauthenticated relay configurations remain unchanged if no auth file is
specified; specifying a credential with public/default or direct mode is
rejected. Only the boolean relay_auth_configured is reported, which means
configuration was supplied, not successful relay admission.

## Optional sealed owner authorization delivery to Windows

Use only after the owner approves the specific existing private relay and
recipient. The relay owner creates the complete local JSON mapping in a
protected regular file and chooses the recipient's verified public PEM.
On the authorized relay host, an opaque local file can be sealed without
displaying its contents (the output must be a new file):

```sh
umask 077
test ! -e "$NEW_AUTH_CMS" &&
openssl cms -encrypt -binary -aes-256-gcm -outform DER \
  -recip "$VERIFIED_RECIPIENT_PUBLIC_PEM" \
  -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
  -keyopt rsa_mgf1_md:sha256 -in "$OWNER_PRIVATE_AUTH_JSON" \
  -out "$NEW_AUTH_CMS"
sha256sum "$NEW_AUTH_CMS"
```

Only the ciphertext and its SHA-256 may be delivered to the intended
recipient over the approved channel; the private JSON and token or token
hash never leave their authorized local locations. Verify ownership and
public certificate pin separately. Never embed the authorization in a
ticket or publish it. This is explicit owner authorization, not permission
to create an open or paid relay.

On native Windows, using a previously prepared local recipient directory:

```powershell
.\scripts\prepare-native-owner-relay-auth.ps1 -RecipientDirectory $recipientDir -CipherFile $authCms -CipherSha256 $authCmsSha
```

The helper verifies the sealed input digest, creates a new exact
sole-owner protected NTFS directory and file before decrypting through
the existing bounded native OpenSSL invocation, checks the same ACL after
writing, removes the ciphertext scratch copy, and prints only the local
file path. It never displays, reads into the wrapper, or hashes the
decrypted bytes. Failed operations clean only newly created scratch.
The Rust Node remains responsible for validating the actual protected
file handle, complete URL mapping and token format. The returned path
is used locally with the explicit owner authentication option; keep it
on that Windows machine only. The existing recipient private key and
other files are not modified. Do not run this against actual credentials
until the owner-approved route is ready.
