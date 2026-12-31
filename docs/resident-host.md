# Resident model and official archive sources on one Linux host

This is an operator design and isolated acceptance procedure, not a live host
installation or approval. Do not modify unrelated containers, databases,
firewall, keys, ports, or historical data.

## Independent service lifetimes

- `deploy/burncloud-resident-seed.service` owns a single immutable GGUF.
- `deploy/burncloud-resident-archives.service` owns the pinned official CUDA
  and llama.cpp archive pair. Its backend/target are selected from the compiled
  catalog, not arbitrary filenames. Each archive has an independent grant.
- The services use different dedicated non-root accounts, files, state roots,
  sockets, network ports and upload limits. They may run indefinitely, but the
  client grants remain individually time-bounded (60–7200 seconds), revocable,
  and are invalidated on process restart. The operator issues a fresh grant
  when authorized. Do not store or disclose its plaintext.
- On a new isolated host, the operator checks absence of the planned users,
  roots, ports and units before creating them, verifies the exact prebuilt ELF
  and immutable model/official ZIP pins, installs root-owned unit and 0600 env
  files, and starts only the explicitly approved service. No automatic boot
  enablement is performed by the examples. A separate operator decision is
  required for boot enablement and any second network listener.
- A stop of one unit must not stop the other. Use the named service and its
  owner-scoped `seed-control status/observe` for inspection. Stop before editing
  a configured identity, file pin, or cap; the persistent configuration marker
  refuses silent changes. Preserve the original data, state and grants' privacy.

## Sender congestion control

The fixed units explicitly default to CUBIC, not an inherited manager variable.
A trusted root-owned EnvironmentFile may explicitly select
`BURNCLOUD_P2P_SENDER_CC=bbr3` for direct-only evaluation after operator
approval. The selected policy participates in the persistent configuration
marker and the actual startup/observe receipt; switching policy under an
existing root fails closed. Historical markers without this field mean CUBIC
and remain readable without modification. Use a fresh isolated state root for
a different policy; do not delete or edit an existing root or revive grants.
The current BBR3 candidate is not a new default or a WAN performance claim.

## Allocate the configured payload budget first

Each process enforces its own payload cap, **not a shared host cap**. Two
2 MiB/s processes could configure 4 MiB/s aggregate before protocol overhead.
This offline planner cannot shape OS traffic, measure actual external-link
capacity, authorize a listener, or constrain other processes. Its purpose is
to reject an overcommitted configuration before either service is started.

For example, if the owner authorizes only 2 MiB/s of aggregate application
payload and the urgent model needs the full 2 MiB/s, leave archives stopped:

```sh
python3 scripts/plan-resident-host.py \
  --host-payload-bps 2097152 --model-upload-bps 2097152 --archive-upload-bps 0 \
  --model-port 45831 --archive-port 45832
```

A zero allocation means the service stays stopped; never pass zero as an
unlimited rate to a source. For simultaneous sharing of the same approved
2 MiB/s payload budget, an example allocation is 1.5 MiB/s model plus
0.5 MiB/s archives. If the model's acceptance requires 2 MiB/s, do not use
that split during the measurement. For separate sequential authority,
stop the currently active unit first and obtain the approved cap for the
next one. Never assume the example port 45832 is open or owner-authorized.

Monitor actual source PID, uptime, prepared/submitted/ACK and receiver
verified bytes independently. Account for protocol overhead and other
traffic if a hard physical interface limit is required. The planner and
unit limits do not enforce such a wire limit. Keep the CUDA and llama.cpp
packages out of the small Node client; use the official prebuilt archives
and verify every SHA before installation or further seeding.

## Disposable automated evidence

The hosted-Linux fixture creates unique test-only users, directories and
services, and a private shared loopback network namespace. It checks
individual control-socket isolation, independent actual pinned payload
transfers, simultaneous progress, full peer-only byte accounting and
stopping archives while retaining the model process and its grant. The
test uses synthetic 2 + 8 MiB/s allocations, not the owner-approved
bandwidth for any live host. The model is a synthetic GGUF container;
the official archive pair is independently pinned. It does not exercise
GPU inference, Windows installation, production deployment or actual WAN.
