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

