# Native first-edition engine deployment preflight

The local UI reports a point-in-time, read-only estimate of caller-available
storage, the pinned original archive cache budget, and the uncompressed
official bundle budget. It neither creates directories nor discloses their
paths. For an empty cache the calculation includes two coexisting copies
of every official archive, per-resource table/metadata allowance, all
catalogued extracted member sizes, and an extraction allowance. If locations
share a filesystem (Unix device ID or Windows directory-handle volume serial),
both demand estimates count together; available capacity is checked at
each caller location. These are conservative snapshots, not reservations or
physical-storage independence evidence. Windows resolves ordinary local
paths, opens a metadata-only directory handle and groups by volume serial,
not by the DOS drive letter. Unavailable serial observations fail closed;
equal serials group conservatively, including any collisions.

Existing verified archives/checkpoints are never discarded or presumed
allocated merely from sparse file length. A warm cache is marked deferred:
its actual writes and export remain separately checked, and the destination
expansion budget is rechecked immediately before extraction and atomic
publication. An existing installation is *unverified until explicitly
verified*, and does not trigger a fresh download. Insufficient/unobservable
fresh storage blocks the graphical install; P2P install/serve also performs
the storage check before accepting new archive payload.

For a first-edition fresh local CUDA 13.5 deployment the observed supported
single NVIDIA GPU, visibility, available memory and conservative R620 driver
branch must exist before the graphical install or fresh network-backed
`engine serve --backend cuda13` accepts payload. An unavailable observation is
not proof that every possible configuration is incompatible. Explicit
offline package preparation remains distinct from actual engine execution,
and reuse/launch requires the existing official device probe and actual GPU
offload checks. No driver installation, WSL, firewall change, relay-policy
change, or CPU fallback is performed. Vulkan remains an explicit alternate
whose real device probe is required after package verification; this is not
a claim of pre-install Vulkan compatibility.

An actual CPU-only runner without an observed CUDA candidate checks the
fresh-start refusal before source access or destination/cache creation.
Controlled tests cover aggregate cold storage, warm-cache semantics,
ordinary paths and driver observations; the UI rejects a synthetic low-space
proposal. Physical clean Windows GPU installation and all real failure
cases remain separate D03/D22 acceptance gates.
