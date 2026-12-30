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
