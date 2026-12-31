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
