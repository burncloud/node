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

The Rust CLI supports `engine catalog`, `engine install --backend cpu|cuda13`, `engine verify`, and `engine serve --backend cpu|cuda13` for explicit single-process install/reuse and local launch; fresh installations require an authorized P2P source or explicit already-obtained official archives via `--archive-dir`. Only an explicit seed operator may fetch pinned upstream originals; clients never fall back to HTTP. The default versioned installation is discovered without Python, and an already verified install is reused without downloading or overwriting. GPU selection is explicit, not silent fallback.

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

## Native Windows physical RTX 3060 pilot

Use the **existing authorized offline Windows machine**. Transfer the original
official Windows CUDA 13.5 engine and matching runtime ZIPs through the owner's
approved file-transfer path; do not change firewall/security settings or attempt
an alternate network path. Use the exact verified Node executable and original
GGUF weights from the approved test artifacts. This is a small 135M chat +
MiniLM 384-dimensional embedding smoke, not a 4B performance benchmark.

On the physical host, using Windows PowerShell 5.1 or PowerShell 7, run
`scripts/test-native-official-cuda-pilot.ps1` with an existing test parent
directory, separate engine directory and verified original artifact identities:

```powershell
.\scripts\test-native-official-cuda-pilot.ps1 `
  -Binary 'C:\approved-test\burncloud.exe' `
  -BinarySha256 '<exact SHA-256 from verified native candidate>' `
  -SourceSha '<exact source SHA from corresponding candidate>' `
  -Chat 'C:\approved-test\chat-f535f83e.gguf' `
  -Embed 'C:\approved-test\embed-797b70c4.gguf' `
  -ArchiveDirectory 'C:\approved-test\official-archives' `
  -EngineDirectory 'C:\approved-test\official-cuda-b13799' `
  -WorkParent 'C:\approved-test'
```

The archive directory is only required for a fresh installation. The script
never downloads an archive; it uses the Rust install/verify CLI with the pinned
official catalog and fails on any invalid or incomplete bundle. It uses a new
test store, an OS-assigned loopback port, registry/P2P off, no shared Worker,
no WSL, no driver or firewall changes. It refuses an unexpected device,
multi-device ambiguity, a wrong model or executable digest, missing full
positive offload, an unverified child process, or absent independent
PID-specific GPU memory. For WDDM, NVIDIA process-memory N/A is not accepted as
success: it may use positive dedicated GPU memory from the corresponding
native Windows GPU process performance counter. Device-wide memory is recorded
separately and is not attributed to the process.

The result is `gpu-pilot-report.json` in the new test directory. Pass requires
actual text/tokens/s, two finite normalized 384-dimensional vectors, the exact
official engine process for each resident, independent GPU memory, and verified
unload of those owned processes. This is not public WAN, a production SLA,
a multi-hour soak or signed release. The supplied source SHA must be bound to
the original authorized candidate by the operator/reviewer; a syntactically
valid source string alone proves nothing. Missing data yields a failed pilot,
never a CPU fallback or fabricated GPU pass. The parser/synthetic controls in
CI explicitly do not use GPU hardware and do not count as physical evidence.

Windows x64 has an explicit, separately verified b13799 Vulkan package, not an automatic substitute for CUDA. It uses the original upstream ZIP (31,226,193 bytes), must enumerate a single non-software Vulkan0, and still must prove actual requested model-layer offload before GPU inference is reported. Physical GPU runtime acceptance remains outstanding. Linux Vulkan is not pinned by this change. The existing physical pilot script accepts explicit `-Backend vulkan` while defaulting to the legacy `cuda13` test; it verifies the exact NVIDIA GPU identity again with the upstream Vulkan enumeration and measures each actual child process’s dedicated GPU memory, full layer offload, text throughput, 384-dimensional embeddings and unload. Its receipt must say `backend: vulkan`, never CUDA.
