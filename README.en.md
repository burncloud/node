# BurnCloud Node — try the local AI runtime

[简体中文](README.md) · [P2P details (Chinese)](docs/p2p.md) · [Candidate acceptance (Chinese)](docs/release.md)

BurnCloud Node is an independent, publicly developed Rust runtime for local GGUF
models, with an embedded browser interface, verified model imports,
owner-controlled inference admission and permissioned multi-source model
transfer. It does not require an Ollama service. The inference engine uses
an independently installed, verified official llama.cpp server process; the portable runtime does not
require Python, Node.js, Docker or WSL.

**Current status: 0.3.2 candidate, not an approved production release.**
Historical external-engine candidates have run real Linux and native Windows CPU
models, and an owner-operated physical RTX 3060 passed Qwen3-4B and embedding
inference continuously for 900 seconds. A distinct product-answer retest passed
strict non-thinking output. See [historical acceptance evidence and remaining gates](docs/acceptance-status.md).
These are not final signed-release evidence. Sustained real cross-network
throughput, reverse/neighbor distribution, 24-hour durability, other platforms,
actual installer delivery and commercial shared-compute settlement stay separate. The project is looking for design partners who
can test a real local AI workflow and report what prevents them from using it.

## A short first-run test for Linux and native Windows

Use a verified, exact CPU candidate from a trusted maintainer. There is no
approved public release download yet; GitHub Actions artifacts are
short-lived test outputs and may require access. Check the independent
archive digest and extracted file checksums before running a candidate. An
unsigned test package is not publisher authentication. Do not disable OS
security or change the firewall to install or use it. If you cannot verify
the package's provenance, stop.

Use a new model directory so that no existing BurnCloud or legacy model
store is modified. Run as a regular user. Do not enter production API keys
or upload private documents for this pilot.

### Linux x86_64 (CPU)

After extracting the verified runtime tarball, open a terminal in the
extracted folder. Acquire and hash-verify the official b13799 CPU package separately; configure its absolute extracted directory. The Rust control-plane check is not a proof of the external engine CPU requirements.

```sh
sha256sum -c SHA256SUMS || exit 1
./burncloud --version || exit 1
./burncloud check-cpu || exit 1
./burncloud hardware --json
./burncloud engine install --backend cpu --peer-ticket-file /absolute/private/tickets
./burncloud engine verify --backend cpu
export BURNCLOUD_LLAMA_BACKEND=cpu
export BURNCLOUD_MODELS="$(mktemp -d "$HOME/burncloud-pilot.XXXXXXXX")"
export BURNCLOUD_HOST=127.0.0.1:11434
export BURNCLOUD_REGISTRY=off BURNCLOUD_P2P=off
./burncloud serve
```

For an explicit desktop start, run `burncloud serve --open-ui`. It opens the actual bound local UI only after startup, and keeps the Node service running if the OS cannot open a browser. Plain `burncloud serve` never opens a browser. Keep the Node window open; use Ctrl+C to stop it.

If the default port is already occupied, choose a different unused loopback
port and use the same value in both terminals and the browser. Do not stop
someone else's service.

### Windows x64 (native CPU, no WSL)

After extracting the verified portable ZIP, open PowerShell in the folder.
Compare its independent expected SHA-256 before extraction, and check
`SHA256SUMS` in the extracted directory. Compare the executable hash with the
independent expected binary SHA-256 from the trusted candidate receipt. The test does not require
administrator rights, a driver install or any firewall change.

```powershell
(Get-FileHash -LiteralPath .\burncloud.exe -Algorithm SHA256).Hash.ToLowerInvariant()
# Compare with the trusted expected EXE digest before running further commands.
.\burncloud.exe --version
if ($LASTEXITCODE -ne 0) { throw "Version check failed" }
.\burncloud.exe check-cpu
if ($LASTEXITCODE -ne 0) { throw "CPU preflight failed" }
.\burncloud.exe hardware --json
.\burncloud.exe engine install --backend cpu --peer-ticket-file C:\absolute\private\tickets
.\burncloud.exe engine verify --backend cpu
$env:BURNCLOUD_LLAMA_BACKEND = "cpu"
$env:BURNCLOUD_MODELS = Join-Path $HOME ("burncloud-pilot-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $env:BURNCLOUD_MODELS | Out-Null
$env:BURNCLOUD_HOST = "127.0.0.1:11434"
$env:BURNCLOUD_REGISTRY = "off"
$env:BURNCLOUD_P2P = "off"
.\burncloud.exe serve
```

`burncloud engine plan` is a read-only hardware and platform package plan: exact pinned archive names, digests and total bytes. A single observed unfiltered, conservatively supported NVIDIA device with a driver branch R620 or newer yields a CUDA 13.5 candidate (a conservative planning threshold based on [NVIDIA release notes](https://docs.nvidia.com/cuda/cuda-toolkit-release-notes/index.html#cuda-driver), not a claim that older drivers cannot run it); other observations yield a CPU plan, respecting explicit owner choice or disablement. No download, engine launch or proof of driver compatibility/GPU inference; CUDA must pass actual device enumeration. Unpinned platforms report unsupported.

The local Smart deploy UI shows a read-only official engine package plan, archive sizes and SHA-256, current verified backend and explicitly selectable launch commands; it never downloads, launches, or switches engines. Owner configuration takes precedence and GPU execution still requires actual validation.

One command to install or reuse the verified engine and open the local service: `burncloud engine serve --backend cpu`. Explicitly choose `cuda13` for CUDA (requires real CUDA0 enumeration; no silent CPU fallback), or explicitly select the Windows x64 `vulkan` package (31,226,193 bytes, requires unambiguous Vulkan0 enumeration; physical GPU acceptance pending). Add `--archive-dir <original-official-archives>` for entirely offline installation. The command respects any explicitly configured engine directory/backend and refuses conflicts or the owner’s `off` setting.

The CPU pilot should not be used as a CUDA or physical GPU test. For an authorized offline installation, use `burncloud engine install --backend cuda13 --archive-dir <directory-of-original-official-archives>` (Windows/Linux x64), then explicitly select `BURNCLOUD_LLAMA_BACKEND=cuda13`. Do not use a different mirror or silently fall back.

### Run a model

Open [http://127.0.0.1:11434/ui](http://127.0.0.1:11434/ui) (or the
chosen loopback port). Choose the English interface. Import a trusted GGUF,
verify its digest, and preload it; try a synthetic prompt. Start with the
fixed English embedding model, all-MiniLM-L6-v2 (45,949,216 bytes).
This is a starter model, not a claim of multilingual retrieval quality.

Alternatively obtain the exact public fixture in a **second** terminal
from its Registry V2 endpoint. The registry supplies model weights; no
Ollama runtime is needed. This explicit download is the only network step
in this offline inference example.

Linux, in the extracted executable directory:

```sh
export BURNCLOUD_HOST=127.0.0.1:11434
curl -fL --retry 1 \
  https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662 \
  -o all-minilm.gguf || exit 1
printf '%s  all-minilm.gguf\n' 797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662 | sha256sum -c || exit 1
./burncloud quick-deploy embedding-small --file ./all-minilm.gguf --compute cpu --json
curl -fsS -H 'Content-Type: application/json' \
  -d '{"model":"burncloud-minilm:latest","input":"BurnCloud local inference test"}' \
  http://127.0.0.1:11434/v1/embeddings
```

Windows, in the extracted executable folder:

```powershell
$env:BURNCLOUD_HOST = "127.0.0.1:11434"
curl.exe -fL --retry 1 "https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662" -o all-minilm.gguf
if ($LASTEXITCODE -ne 0 -or (Get-FileHash all-minilm.gguf -Algorithm SHA256).Hash.ToLowerInvariant() -ne "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662") { throw "Model download or checksum failed" }
.\burncloud.exe quick-deploy embedding-small --file .\all-minilm.gguf --compute cpu --json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:11434/v1/embeddings" -ContentType "application/json" -Body '{"model":"burncloud-minilm:latest","input":"BurnCloud local inference test"}'
```

The two official starter hashes have separate [third-party model notices](docs/model-notices/README.md).
The [Smart deploy starter](docs/smart-starter-p2p.md) reuses verified local weights or requires authorized, independently pinned P2P tickets with zero origin bytes; it never silently falls back to a model registry or public development relay.
New verified imports, direct downloads, and peer-only fetches preserve the
observed registry license when missing. Inspect installed text with
`burncloud show burncloud-minilm:latest --license`. The upstream conversion
and any additional notices still require review before redistribution.

A successful response contains a 384-dimensional vector. Check the actual
result, not merely the executable's start or hardware detection. The
candidate must reject incorrect model bytes. A five-minute first-run
experience is a product goal, not a guaranteed download or runtime SLA.

Stop the server with Ctrl+C when finished. Model data stays in the
explicitly selected directory; removing the portable executable does not
erase that data. Keep any weights you intend to reuse.

## What we would like to learn from early testers

- Could you start an isolated local candidate without changing your existing
  software or security settings?
- How long did download, first verified model load and first real inference
  take? Which OS, CPU/GPU model and RAM/VRAM do you use?
- Does the interface let you identify the model digest, resource status and
  actual inference result? What is missing for your real workflow?
- For an embedding workflow, can you retrieve the expected documents without
  silent truncation? For shared compute, what explicit owner controls and
  metering evidence would you need?

In the browser, open **Manage models → Local diagnostics → Generate report**.
Review the result, then explicitly copy it if you want to share it. Opening
the model manager does not generate a report; closing it clears the preview.

To collect the corresponding limited machine support report in a terminal, run `burncloud diagnose`
(or `.\burncloud.exe diagnose` on Windows). It is read-only and offline by
default. With an explicitly running local Node, add `--local-service` to
include the runtime and aggregate admission status from loopback GET requests.
It prints JSON locally; nothing is uploaded. It excludes prompts, model
names, paths, addresses, account credentials, raw errors and peer tickets.
Review it before sharing; hardware observations are not physical GPU proof.

Submit sanitized feedback as an [issue](https://github.com/burncloud/node/issues).
Include the exact version, package digest, platform, the steps that failed
and synthetic input where useful. Never post access tokens, peer tickets,
customer data, private prompts, private machine addresses or credentials.
Do not publish your local service port or share your GPU unless you
explicitly choose to do so. The current shared Worker is an authenticated
same-host candidate, not a production public compute market.

With an explicitly configured local authenticated Worker, open **Manage models → Node intake control** and read the shared job observation. Review the configured model and full weight digest (embedding also shows its serving profile, dimensions and input cap), choose a bounded duration (30 minutes by default, at most 24 hours, including verification and warm-up, no automatic renewal), then explicitly confirm enabling shared intake. Expiry closes new shared intake without canceling admitted work or ordinary local intake. Canceling sends no enable request; stale or previous-process snapshots cannot reopen intake. If the outcome is uncertain, close shared intake and read again. Resuming ordinary local intake never reauthorizes shared work. These counters describe completed jobs in this process only, not customer delivery, billing or earnings; an unconfigured Worker cannot be enabled. For a pin-aware chat Router, set `BURNCLOUD_WORKER_REQUIRE_MODEL_PIN=true` before starting Node. Every authenticated shared chat then requires the exact `X-BurnCloud-Model-SHA256` header; missing pins are refused before admission. Embedding pins are always mandatory. Legacy optional-pin chat remains explicit and is not verified routing; the actual Router must compare the ready digest and send the header itself.

**Explicit authorized P2P official archive installation:** an existing Linux seed with original pinned archives runs `burncloud engine peer-seed --target-os windows --backend vulkan --archive-dir <original-archive-dir>`; give its private capability tickets to the authorized receiver using an absolute owner-only file (0600 on Unix; protected current-owner ACL on Windows). On Windows run `burncloud engine peer-install --backend vulkan --ticket-file <ticket-file> --cache-dir <private-absolute-cache>`. For CUDA 13.5 choose `cuda13` and provide both original archive tickets. Direct-only is the default; explicitly opt into an authorized relay policy with `--relay`. No network or firewall bypass is guaranteed. Existing P2P piece resume, exact official whole-archive digest and existing per-member installer verification are required. No embedded engine, automatic execution or silent fallback.

Register the approved small ticket set once for this host/backend with `burncloud engine peer-source-register --backend cuda13 < approved.tickets` (PowerShell: `Get-Content -LiteralPath $ticket | .\burncloud.exe engine peer-source-register --backend cuda13`). Normal first install/serve discovers the last committed generation automatically, no environment variable required. Rotation appends an immutable generation only after all pins, protected readback and completion marker validate; a damaged committed generation fails closed, never falls back to older grants. `engine peer-source-status --backend cuda13` returns only generation/count, not secrets or reachability; an approved reachable seed is still required, not an Internet-wide discovery directory. Alternatively import approved tickets over the protected delivery channel into a new owner-private file with `burncloud engine peer-source-import --backend vulkan --output <absolute-private-file>` (stdin only; never put a bearer ticket on the command line). Configure the absolute private `BURNCLOUD_ENGINE_PEER_SOURCE_FILE` once; normal `engine serve` / `engine install` first installation uses the owner-approved P2P source, optionally `BURNCLOUD_ENGINE_PEER_CACHE_DIR` and `BURNCLOUD_ENGINE_PEER_POLICY=direct|relay`. Explicit `--peer-ticket-file`, `--peer-cache-dir`, and `--peer-relay` also work; an explicit `--archive-dir` remains entirely offline. For a fresh install without a configured or reachable P2P source, fail closed without switching to HTTP. Explicit offline archives remain supported. Only an opted-in Linux seed operator may use `engine peer-seed --target-os windows --backend cuda13 --official-origin` to fetch pinned upstream archives into temporary seed storage. Clients receive large packages only over P2P; acquisition receipts distinguish new transfer and reuse. Windows portable ZIP is capped at 12 MiB and the executable at 32 MiB. Long-lived source discovery remains a separate deployment gate. Seeder `--work-dir` permits a large existing local disk for its ephemeral cache.
