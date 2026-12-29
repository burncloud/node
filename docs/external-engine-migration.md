# BurnCloud Node external inference engine transition

Decision (2026-12-29): BurnCloud Node owns model download, integrity, P2P,
local management, scheduling, admission, API/GUI and owner-controlled compute.
**Do not embed or rebuild llama.cpp or CUDA in the Rust product.** Run a
separately installed official llama.cpp release executable as an external
process. Preserve historical node-cuda repository, branches and artifacts.

## Initial official engine evidence

Pinned compatibility trial: [ggml-org/llama.cpp b13799](https://github.com/ggml-org/llama.cpp/releases/tag/b13799),
which is an upstream pre-release, not a final BurnCloud release choice.
`engines/llama-b13799.json` records upstream release asset IDs, byte lengths
and SHA-256 digests from the official GitHub release API. The Linux x64 CPU bundle has been downloaded, checked and actually executed.
The exact official server was started on 127.0.0.1 with an OS-assigned port,
non-public API key, no UI, explicit CPU layers and verified MiniLM GGUF.
Two actual finite 384-dimensional embeddings and an unauthenticated HTTP
401 were observed. Integrated Node real chat and embedding API results, two
owned processes and explicit GPU-request rejection on CPU have been observed.
Windows native CPU and CUDA 13.5 plus runtime archives and all members have
matched official hash pins; Linux x64 CUDA 13.5 and matching runtime have also been downloaded and verified and installed by the Rust installer. Native Windows CPU inference has passed real hosted tests; physical GPU inference remains unverified. Other platforms are metadata only.

The Rust CLI supports `engine catalog`, `engine install --backend cpu|cuda13`, and `engine verify`; local official archives are supported via `--archive-dir`. The default versioned installation is discovered without Python, and an already verified install is reused without downloading or overwriting. GPU selection is explicit, not silent fallback.

## Migration gate

1. The Rust control plane must not link llama.cpp libraries. A selected,
   verified official archive is unpacked in an owned engine directory;
   verify archive hash and all executable/dependency files before launch.
   No automatic update to a floating release or unverified PATH executable.
2. Spawn one owned loopback llama-server per active model/backend as needed;
   use private credentials, a process-reported ephemeral port, readiness
   and model identity, bounded HTTP responses and lifecycle cleanup.
   Never expose the engine management port or silently use remote engines.
3. Preserve current API contract, exact model digest, admission/owner consent,
   metering, no silent truncation or implicit CPU fallback; translate to the
   official server's completion/chat, embedding and tokenization endpoints.
   Safely handle engine exit, timeout, unload, model change and restart.
4. Replace all in-process feature/dependency references and old CUDA/native
   CMake build gates with official binary verification and external integration
   tests. Keep historical artifacts and release checks separate. Native Windows
   must use the corresponding official Windows package and matching tested
   CUDA runtime/driver, without WSL or self-compiling. Windows process-owned
   resource telemetry and actual GPU offload remain separate acceptance.
5. Formal release requires actual new-route CPU/GPU, GUI/CLI, upgrade/rollback,
   long stability and WAN tests. This document does not establish the
   project's license or permission to redistribute every third-party runtime.

No new paid resources or external email outreach; first-party license remains
undecided by the owner.
