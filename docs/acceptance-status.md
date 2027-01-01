# Historical proof and current acceptance boundary (2026-12-31)

BurnCloud Node's current 0.3.2 source and test candidates are public; they are
not an approved production release. The architecture uses independently
pinned official precompiled llama.cpp engine assets (including CUDA runtime
archives), not an embedded or self-compiled CUDA engine. The Rust client is
kept small and supports permissioned P2P acquisition of engine and model
assets. The following is a concise **scope-limited** summary; owner-operated
physical receipts are separately archived and were independently checked.
No private raw reports, network addresses, identities, tickets or keys are
included here.

| Area | Demonstrated on historical candidates | Not established by that evidence |
|---|---|---|
| Native Windows and Linux CPU | Actual GGUF text/embedding and native Windows interface in CI, standard-user installer pilot with uninstall preserving data. | Final signed package, final release URL, new-user SmartScreen and onboarding, true version-aware upgrade/rollback of final bytes. |
| Official external NVIDIA engine | Physical native Windows RTX 3060, 12 GiB, official b13799 CUDA 13 path; the engine and CUDA archives were independently P2P received and verified. | Other GPU models, drivers, OSes, Vulkan/Metal GPU support or a general performance guarantee. |
| Qwen3-4B Q4_K_M | Complete pinned 2,497,280,256-byte model verified after resumable direct P2P acquisition; origin bytes zero. Separate actual 900.248-second GPU test completed 894 text and 894 embedding requests with 37/37 and 7/7 layers on GPU, respectively; observed decode 97.536 output tokens/s, 708.005 ms text P95, 12.576 ms embedding P95 and verified unload. | Stable cross-border delivery rate or production concurrent throughput; these isolated small fixed requests are not a benchmark for all workloads, clients, or a later binary. |
| Product answer | Separate exact #208 historical physical retest of the Qwen3-4B non-thinking response passed valid expected raw/final JSON with no visible/separate thought, 37/37 GPU layers, verified unload; observed 106.186 output tokens/s. | General model quality, all prompt templates, or 24-hour durability. |
| Large file direct P2P | An actual 300-second direct cross-network probe reached ~2 MiB/s; the later multi-lease full 4B download did eventually hash-verify and resume with zero origin. | Sustained WAN: the later long phases dropped to tens of KB/s and the strict 0.5 MiB/s rolling throughput/60s stop gate was not satisfied. No stable cross-border performance claim. |
| Weak network engineering | Local controlled disconnect recovery, source authorization/revocation, verified cache reuse, multiple identities, and conditional experimental 1 MiB model-only geometry were exercised in CI. In [#218](https://github.com/burncloud/node/pull/218), distinct controlled UDP queues with alternating 42s path loss and one 305s 6% loss phase passed a 999s observation (overall 1.59 MiB/s, min rolling 0.70 MiB/s, max gap 35.92s). A 42s transition still averaged only ~100 KB/s, so instant failover throughput is not guaranteed. | Same-host virtual paths are not independent real ISPs/NATs. Keep the 4 MiB default unless stronger evidence warrants change. |
| Domestic neighbor | Native Windows/Linux separately authorized, bounded, isolated one-shot source and opt-in follow-on from verified cache/import; controlled downstream full SHA and zero origin evidence. | Actual domestic neighbor and reverse-direction transfer and always-on seed operations are separate field tests, not automatically public distribution. |
| Durability and signing | Native 24-hour GPU observation/rejection controls and clean signed browser-download preflight exist. | Actual frozen-candidate uninterrupted 24-hour run; approved publisher and exact signed Setup, runtime, uninstaller; genuine public delivery URL and first successful answer under unchanged OS protections. |

Historical 4B endurance source `683e9cd97099dac858efed4362c9fc3849e60b2e`,
Node EXE SHA-256 `aa97bdffc3e3853d9b2a023be2f93b89296b10b75a84ea6477ec1841fe35c282`.
The product-answer retest was a distinct #208 candidate, source
`27dfcefbf0fbc98359b9a7c2e56bf9fe64b3b7e8`, Node EXE SHA-256
`a952ec0dbf03ce43799151f5a902cdd6a48259befe5ebc7407ed0f571bff24b8`.
For footprint, [#214](https://github.com/burncloud/node/pull/214) verified an
8,735,768-byte native Windows portable runtime ZIP and a 23,465,984-byte EXE;
that is unsigned portable test packaging, not final signed Setup or a setup-to-answer time.

The measured GPU/transport figures are historical observations, not universal
speed, rental economics, uptime, production SLA or commercial/computational
settlement claims. A code merge or simulated CI gate does not close an
unperformed physical release gate. The intended user benefit is smaller
installer, verifiable assets and local inference despite unreliable delivery,
but a clean first install and prolonged real-network performance still need
to prove that benefit. See [release gates](release.md), [explicit bounded
source](native-one-shot-seed.md) and [native GPU continuous observation](native-gpu-durability.md).

For the Chinese and English tester guides these statements reflect the
historical evidence rather than promising results for the next candidate.


## First-edition target alignment — 2027-01-01, Beijing time

Product acceptance target: [BurnCloud Node acceptance v1.5](https://github.com/burncloud/bot/blob/main/skills/product/projects/burncloud-node-acceptance.md), reviewed document blob `31b967e054837b8c11a4113631fc3f7643a09899`. The first edition covers website delivery and self-built Token inference. This repository owns only the Node-side requirements. Website, Console, Router and accounting are coordinated elsewhere. Rental A01–A11, D23 and LD01–LD07 are deferred to edition two, not passed.

The following is a working release-evidence map, **not a signed acceptance result**. Historical or controlled evidence remains partial until the exact intended release, actual target environment and all applicable subcases are independently verified.

| ID | Node-side evidence available | Remaining first-edition gate |
|---|---|---|
| D02 | Unsigned portable/native installer and signature preflight tools. | Actual approved publisher, official accessible HTTPS download, three independently pinned signed Setup/runtime/uninstaller, timestamp and altered-package rejection. **Blocked on signed delivery and operator evidence.** |
| D03 | Native Windows CPU install/GUI; actual historical 3060 external GPU. | Exact clean standard-user GPU install (Chinese/spaced paths), all hardware/disk/driver preflight and failure cases without WSL or silent CPU fallback. |
| D04 | Local exact model and source confirmation, cancel, explicit sharing control. | Node-side approved deployment manifest, full disk/size/license/device expectation and cancel proof; product catalog and commercial decisions belong to Console/resource service. |
| D05 | Local bounded and guarded owner consent. | Authenticated deployment-intent contract, target identity, expiration/replay/idempotency across restart; browser/website integration elsewhere. |
| D06 | Historical engine double-archive and separate Qwen 4B actual P2P plus GPU; prior blocked-network tests. | **Not passed:** one clean signed setup-to-real-4B-response run with GitHub/HF/CDNs unreachable, no manual ticket/transfer or origin fallback. Automated resource discovery and grants (D12) plus supply and official download availability are prerequisites. |
| D07 | Historical physical exact official b13799 CUDA13.5 double ZIPs, install/verify, actual GPU; controlled wrong archive safeguards. | Exact first-edition candidate, missing companion/architecture/tamper/member failure and old-version preservation. |
| D08 | [#236](https://github.com/burncloud/node/pull/236) exact Linux and native Windows controlled P2P: 52,367 direct verified bytes, zero origin, exact cache reuse, newline-converted/hash/LFS/HTML refusal and data-only isolation. | Require independent real target-network delivery while GitHub is unreachable. Only the reviewed single file is supported; arbitrary snapshots/submodules remain unavailable, not passed. Do not substitute the GGUF or engine ZIP. |
| D09 | Historical Qwen3-4B Q4_K_M full 2,497,280,256-byte SHA and actual GPU; read-only independently pinned GGUF bundle index verification and malformed pinned model refusal before raw P2P publication. | Frozen candidate and real model load; no multi-shard model activation or sharing supported by the verifier; field delivery remains separate. |
| D10 | Controlled trusted mirror import and verified downstream P2P; actual 3060 mirror preflight failed/timeout. | Real domestic prepared source; resource-service approval/dedup and independently verified downstream availability. Node must not mark an unavailable resource immediately deployable. |
| D11 | Source capability limits, opt-in verification and redacted refusal controls. | Node receiving approved exact resource, denied/expired/revoked/untrusted cases and no cross-device/private cache publication; central approval/audit belongs to resource service. |
| D12 | Bounded leases/CMS and revocation tests; historic manual handoff. Node-side resource group, lease and real partial-cache component proof (see [receive authorization](receive-authorization.md)). | **Not passed:** automatic source selection and authorized refresh without exposing tickets, preserving verified cache; explicit revoke must not be renewed, restart/expiry fail closed. Coordinate exact resource service interface without inventing credentials or using real secrets in tests. |
| D13 | Controlled multi-source switching, real 305s isolated 42s blackout recovery (#233), local continuity and bounded automatic verified alternate handoff; local controlled 348s paced source with strict rolling speed. | Real separate failure domains, actual WAN 60s alternate progress or explicit actionable all-source failure. Same-host controls are not independent networks. |
| D14 | Historical multiple real 4B resumes with >=64MiB reused and full verified hash; isolated verified piece corruption/resume and actual Linux kernel ENOSPC fixture preserving prior usable bytes; unsafe linked cache entries fail closed before P2P payload without mutating unrelated files. | Frozen candidate physical reboot, corrupt one piece, caller-volume full and recovery without loss of original model; independent exact before/after counts. |
| D15 | Controlled impairment matrices; one actual 300s direct probe passed, subsequent long WAN failed. v1.5 10-second receipt schedule and independent cadence/speed verifier; legacy 15-second reports stay historical. | All v1.5 weak-network profiles individually, including authorized non-UDP fallback or explicit failed/no route. Strict ≥524288 B/s overall/recent, ≤60s first/stall; v1.5 10s cadence after 300s. Never declare public-network performance from simulations. |
| D16 | #234 actual same-host isolated 16MiB resume and short performance, no long-window claim; forward/reverse independent full-transfer performance and 10-second cadence checks. | **Not passed:** actual overseas→domestic full speed and SHA, independent domestic→overseas, actual domestic neighbor, separate opt-in/revoke and byte accounting; no loopback substitution. |
| D17 | Actual local GUI/CPU cold script and verified cache restart controls. | Clean signed 4B first response within stated 30-minute/5-minute scoped network conditions and independent day/peak samples; exact duplicate install and zero origin. |
| D18 | Controlled atomic engine/model/cache and unsigned installer rollback/uninstall safeguards. | Two actual signed versions, interrupted install, old-version recovery, revocation and preservation with exact package identities. |
| D19 | Historical separate #208 physical exact no-thinking JSON and 37/37 GPU offload. | First real setup-to-answer, pinned same signed candidate, Chinese/English multi-turn and GPU proof. |
| D20 | Historical 900.248s RTX3060 successful; 24h observation tooling/control. | **Not passed:** frozen-candidate 900s and independent 24h physical durability, heat/crash recovery; only separately authorized actual run, no repeat of unrelated CPU/GPU tests. |
| D21 | Actual CPU Worker default closed, owner guard, bounded consent; receipt-only no upload; native cache entry handle checks and refusal of linked/special sidecars, not tenant isolation. | Physical shared Worker receipt (one authorized run pending), complete cross-device/tenant refusal and actual external integration. |
| D22 | Redacted local diagnostics, verified progress, typed model transfer and official-engine start failure receipts; actual isolated official CPU loader refusal and new-start recovery, no failed residency; cancellation/reuse component proof. | Each specified fault independently reproduced on exact candidate; physical driver and Node control-plane startup fault, actual WAN/authority and native browser evidence separate. |
| D24 | Same-host actual CPU JSON/SSE, strict pin, bounded owner consent/revoke, local Token counters. | Independent physical shared GPU and authorized authenticated Router integration with exact request linkage. Billing/overseas formal API handled by responsible systems. |
| T01 | Historical current-generation physical engine/model inference and local strict weight-pin CPU Worker. | Frozen supported GPU/model/tokenizer/template/context pin and real prewarm before registration; explicit GPU/no-fallback and corruption/version negative tests. |
| T02 (Node channel) | Authenticated local-only Worker, revocation and exact pin controls; optional canonical attempt correlation, bounded process-local replay rejection and process-capacity withdrawal with actual low-bound JSON/SSE completion/refusal; tests do not establish cross-restart idempotency. | Authorized Node-side authenticated Router contract and identity/epoch binding, no public native Worker; external routing and geography independently accepted. |
| T04 | Historical physical product-answer pass, isolated API and bounded request controls. | Locked bilingual/multi-turn/format/output-length corpus, independent alternating client context and actual retained GPU evidence. |
| T09 (Node recovery) | Same-host CPU queue/refusal/drain, process recovery and bounded correlated-attempt capacity withdrawal controls. | Exact overloaded, crashed, unavailable GPU Worker health and rewarm-before-rejoin; no stale result acceptance. Remote routing/charging are separate. |

Priority: D06/D12 automated, independently pinned resource retrieval without manual tickets; D08 exact approved repository-file delivery; D15/D16 long-network evidence and recovery; T01/T04/T09 physical/controlled Worker proof. D02/D03/D17/D18/D19 depend on actual signed release delivery; D20 physical 24h and D24 shared GPU require separately approved/frozen evidence. The existing one-run authorizations are not expanded by this document. Keep the unsigned portable ZIP ≤12 MiB and EXE ≤32 MiB; no bundled CUDA/model, no new fee, data deletion or unauthorized source/network change.
