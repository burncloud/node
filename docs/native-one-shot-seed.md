# Explicit leased native one-shot GGUF source

The existing ordinary Windows server modes remain receive-only/off.
This separate standalone native CLI never opens the owner's model store,
saved node identity, port file, model manifest or persistent grant state.
It is not an ordinary Windows persistent sharing mode. The operator explicitly
chooses a local ordinary GGUF, independent exact SHA-256 and bytes, new
absolute owner-controlled work directory, bounded duration and upload cap.

Example owned LAN source (replace every illustrative variable with
the approved local file/pin/bind and new path):

```powershell
$env:BURNCLOUD_P2P_UPLOAD_BPS='2097152'
.\burncloud.exe seed-once --file $verifiedGguf --sha256 $pin --bytes $size --work-dir $newAbsoluteWorkDir --bind-ip $myPrivateIPv4 --seconds 900 --min-ready-seconds 420
```

Direct mode binds only the explicit RFC1918/loopback IPv4 interface, ephemeral
port, no relay and no automatic port mapping. It does not change firewall
rules; owner controls whether the approved private recipient can reach it.
For cross-network controlled authenticated owner relay mode replace
`--bind-ip` with `--relay`, using explicit approved
BURNCLOUD_P2P_RELAY_URLS and local protected BURNCLOUD_P2P_RELAY_AUTH_FILE;
no direct IP socket is bound and the owned relay must be online before
a ticket is issued. The auth file remains local and opaque to the wrapper.

The source file is read-only; the process copies into new owner-private
scratch, verifies full size/SHA and valid GGUF, indexes again through the
existing verified piece path and generates a random memory-only identity
and one grant. No identity.key, identity.port, or state.json is persisted.
The ticket is a fresh owner-only ticket.private inside the explicitly fresh
work directory and the terminal prints only readiness, local private path
and pin metadata. Tickets are capability secrets; deliver only to an approved
recipient, never as public discovery or logs. No API or ordinary server is
started. Lease or operator shutdown invalidates the process-owned grant and
removes its scratch only; expired private ticket remains in the new private
directory for owner cleanup. No existing owner directories are changed.
Duration is total lifetime including verification, 60–3600 seconds,
default 900. Readiness reports `remaining_lease_ms` from the hard total
lease and refuses to publish a capability if less than `--min-ready-seconds`
(default 15) remains. For a 300-second physical probe use at least a 420-second
minimum ready window with a sufficiently long total lease (for example 900
seconds), then independently subtract elapsed handoff time. Do not start a
probe with insufficient actual remaining time. Windows is native only (no WSL). No live WAN/physical 3060
claim before a separately authorized actual test.

Native CI exercises wrong independent pin and nonprivate bind refusal,
actual 8 MiB synthetic GGUF over explicit loopback, full SHA and origin=0,
no saved identity or peer state, private output, hard lease and scratch
cleanup, and refusal of the expired ticket. Relay source and actual LAN/WAN
performance need separate authorized evidence. This is the scoped
foundation for native Windows becoming a trusted local source; it is not
background perpetual auto-seeding or public distribution.


## Explicit automatic follow-on model source

A native receiver (including Windows) can opt in to becoming a separate
foreground, temporary source after a peer acquisition completes. Start the
ordinary receiver in the existing local receive-only mode. The CLI must be
pointed to that local loopback Node and an explicit local model root matching
the configured `BURNCLOUD_MODELS`. The work directory is fresh and outside
the model store. Independently pin both SHA-256 and the exact file size.

```sh
BURNCLOUD_P2P_UPLOAD_BPS=2097152 burncloud p2p fetch local-model \
  --sha256 "$INDEPENDENT_SHA" --bytes "$INDEPENDENT_BYTES" \
  --seed-once-work-dir "$NEW_PRIVATE_WORK" --seed-model-root "$LOCAL_MODEL_ROOT" \
  --seed-bind-ip "$APPROVED_PRIVATE_IPV4" --seed-seconds 900 \
  --seed-min-ready-seconds 420 - < "$PRIVATE_SOURCE_TICKET"
```

For a separately authorized original mirror, the same opt-in options can be
used with `burncloud pull local-model --url "$APPROVED_HTTPS_MIRROR_URL"
--sha256 "$INDEPENDENT_SHA" --bytes "$INDEPENDENT_BYTES"`. The HTTPS policy
is unchanged; the first mirror download is origin traffic, not a P2P result.
In either case, a complete acquisition is followed by the same isolated
one-shot source path. It independently rehashes the full GGUF and validates
its structure before any listener or grant. It checks the additional leased
workspace capacity and requires an explicit upload cap. The receiver daemon
remains receive-only; no automatic persistent grant or identity is created.
The private ticket is a new local file, never printed. Stop the foreground
process, or let the bounded lease expire, to end the new grant. Without the
explicit opt-in options, no new source is started.

If the acquisition succeeds but the source session fails, the separate error
receipt retains the local model path and independent pin and points to
`seed-once` with a fresh work directory. Do not download the model again
merely because the source failed; reverify the local original before sharing.
The native extended fixture uses separate receiver-only B and downstream C,
stops the original A before C, verifies B's source remains usable after B's
receiver daemon has stopped, and verifies full independent SHA and zero
downstream origin bytes plus lease expiry and invalid opt-in refusal. It is
controlled loopback evidence, not physical WAN or GPU acceptance.

The same extended regression also pulls a synthetic GGUF through the actual
HTTPS CLI, using a temporary test CA and an IP SAN certificate supplied only
to that isolated child via `SSL_CERT_FILE`. It does not install a certificate
or weaken server verification. After that mirror and its receiver daemon
both stop, a fresh receive-only peer downloads the complete pinned model
from the temporary source, with zero downstream origin traffic.

## Native Windows PowerShell 5.1: pinned Qwen3-4B source

The native pinned-model pilot remains receive-only by default. After a full
verified Qwen3-4B acquisition (not a 300-second probe), an owner may run the
separate helper; this does not require WSL, Bash input redirection, or a repeat
model download. Example in PowerShell:

    & .\start-native-pinned-model-seed.ps1 -Binary $exe -BinarySha256 $exeSha -SourceSha $sourceSha -ModelReport $completedReport -WorkDirectory $freshOwnerWork -BindIp $approvedPrivateIPv4 -UploadBps 2097152 -Seconds 900 -MinReadySeconds 420

The work directory must be new, an absolute local path outside the receiver
cache. For a separately authorized authenticated owner relay use
-Relay -OwnedRelayConfig $relayMap -OwnedRelaySha256 $relayMapSha
-OwnedRelayAuthFile $protectedAuth instead of -BindIp. Use only the approved
owner relay; do not display authorization contents. The helper checks the
acquisition report's exact model, size, pin, build SHA and full verification;
the native source independently rehashes and validates the GGUF. It checks
remaining lease and space, writes separate sanitized ready/end receipts and
keeps the ticket in the private work directory. Do not upload the plaintext
ticket or raw logs; use the approved recipient-encrypted handoff.

Alternatively, append -SeedOnceAfterVerified -SeedWorkDirectory
$freshOwnerWork -SeedBindIp $approvedPrivateIPv4 to the normal full
test-native-pinned-model-p2p.ps1 invocation. The optional bounded parameters
are -SeedUploadBps, -SeedSeconds and -SeedMinReadySeconds. The receiver is
stopped and its acquisition report saved before the helper starts.
Do not combine sharing with -ProbeOnly or timed GPU endurance acceptance:
perform the 900-second GPU test without serving traffic, then separately
start the authorized source for the reverse-direction test.

The 2,497,280,256-byte model takes roughly 79 minutes at 0.5 MiB/s before
overhead. A single 3600-second lease cannot cover that rate; use a sufficiently
fast authorized source (target 2 MiB/s), or separately authorized source
rotation with the same pinned hash and retained verified cache. Never
implicitly extend an expired grant or erase the cache.
