# Independent D19 product-answer corpus (draft, no execution authorization)

This optional test is independent of the existing ProductAnswerOnly, 900-second
and 24-hour pilots. It must never replace, extend or run alongside a current
physical GPU durability test. It sends five bounded synthetic nonstream requests
to a single fresh private Windows Node, with P2P, registry and shared Worker
disabled. No model, runtime, engine or GPU drivers are downloaded by this script.

The fixed cases are one English `/api/generate` (7×8 must produce exactly one
numeric `answer=56` JSON object), two turns each in English and Chinese through
`/api/chat`, interleaved as English A, Chinese B, English A, Chinese B. Each
history contains the prior *actual validated assistant response* from that
conversation only. The expected answers (17 and 23) are fixed before execution;
this is not a production multi-tenant, Router, streaming, context-limit,
billing or general-quality test. All requests pass explicit `think=false`,
`stream=false`, the exact model digest, full GPU placement request, deterministic
seed and temperature, output limit 128, context 1024 and explicit `truncate=false`
so the Node rejects context overflow instead of silently shortening the input. Response checks reject
the wrong model, missing terminal stop, truncation, malformed or extra JSON,
wrong numeric value, hidden reasoning, incorrect counters and timing.

The physical script loads only allowlisted top-level functions from the exact
unmodified official CUDA pilot from the reviewed #287 source. It independently
hashes the bytes before parsing, parses those same bytes in memory, and refuses
any helper SHA mismatch. It does not execute the helper's entry point. The
pinned helper SHA-256 is
`21b8cc3821017971e68731494e8682409186165e904cdb5eecb2b9f9e9a7d25a`.
The existing owned Job and independent thermal guard constrain the future
physical workload; explicit owner approval, a separate idle time window and
an existing short local test parent are required. Per-request observation
must prove the same actual official child, all 37 GPU layers, positive
independent PID-specific VRAM, unchanged GPU identity and safe temperature.
The Node and its model must unload and release owned resources.

## Synthetic local controls (no physical workload)

```powershell
powershell.exe -NoProfile -File .\scripts\test-native-d19-product-corpus.ps1 -SelfTest
```

This mode uses mock responses and synthetic placement observations only,
calls no device or inference process, and is not evidence of actual GPU.
The same mode can be run on a reviewed portable PowerShell 7. A PS7 pass is
not a Windows PowerShell 5.1 or physical result. A Windows Git checkout may
convert the exact pinned helper to CRLF. Only SelfTest also accepts the
independently pinned, exact CRLF bytes (SHA-256
`1e45d8c1e9bba9e18cec64374a8cac930f22401d2156c77adb3685dde2f9a4bd`).
The synthetic receipt records the observed raw hash; mixed/edited bytes
are refused, and physical mode still requires only the original raw hash.

## Future separately approved physical run

Prepare the independently verified frozen binary/source pins, exact existing
Qwen3-4B Q4_K_M file, already installed official b13799 CUDA13 engine and
existing short empty-local-parent directory; verify the new D19 script and
unchanged helper against independent package/source digests. Ensure no other
Node/llama-server process, no other scheduled GPU test and safe owner-selected
temperature limit. If currently running D20, do not run this command.

```powershell
powershell.exe -NoProfile -File .\scripts\test-native-d19-product-corpus.ps1 `
    -ConfirmOwnerReady -Binary $ExactExe -BinarySha256 $ExpectedBinarySha `
    -SourceSha $ExpectedSource -Chat $ExactQwen `
    -EngineDirectory $VerifiedInstalledEngine -WorkParent $ExistingShortParent `
    -ExpectedGpuName 'NVIDIA GeForce RTX 3080' -ThermalLimitC 75
```

Use the owner's actual independently expected GPU model and approved limit.
The script only accepts the currently scoped RTX 3060 or RTX 3080 path.
The owner may stop the isolated workload by creating the file
`stop-d19.request` in its newly created `d19-<guid>` directory, not any other
directory. Do not alter existing files, drivers, network or authorization.
Return the original `d19-product-corpus-report.json` and independently
computed SHA-256, not raw stdout/stderr, credentials, tickets, prompts or
reasoning. A failed report retains the stage and already validated cases;
it cannot be converted to a pass by retrying or editing it.

This is a semantic/residency/unload component pilot. Even after a real
physical pass, D19 is not closed until the reviewer connects the report to
the same final signed installer, independently pinned installed EXE,
clean first-run resource acquisition and actual owner/browser evidence.
A historical unsigned candidate or a short successful report is neither
D20 nor D02/D03 nor evidence of a public release.
