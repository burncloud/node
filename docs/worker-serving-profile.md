# First-edition Worker serving identity and fail-closed controls

The authenticated loopback Worker remains closed by default. Its ordinary
CPU-only engineering mode is not a production GPU deployment claim. No
external Router, pricing or accounting service is created or configured here.

For a separately authorized fixed-model GPU Worker, the local owner can set
`BURNCLOUD_WORKER_REQUIRE_MODEL_PIN=true` together with
`BURNCLOUD_WORKER_REQUIRE_FULL_GPU=true` and an independently authorized
`BURNCLOUD_WORKER_SERVING_PROFILE_SHA256`. The GPU-only policy fails closed if the
verified official external backend does not enumerate GPU capability; the
model must use full automatic offload (`num_gpu=-1`), recognized quantization,
and the embedded GGUF tokenizer/default template with no owner preset
messages, template or system prompt. The loader must actually confirm all
nonzero layers offloaded for the warmed verified epoch before accepting
shared work, and the same mapping must remain alive. This is loader evidence,
not independently measured physical device memory or a production attestation.

The authenticated Worker readiness and local owner consent status expose the
verified serving profile digest; the owner-local receipt includes weight
identity and byte length, quantization, GGUF tokenizer and default-template
binding, hashed (not raw) owner configuration, actual resident context,
threads, batch, requested/observed layers, and official engine tag/backend/
verified executable SHA. The `profile_sha256` is SHA-256 of its canonical
ordered JSON technical record. No private prompt, file path, credential or
capability is published in this receipt. The owner can independently lock a
technical record and pass its expected canonical digest as
`BURNCLOUD_WORKER_SERVING_PROFILE_SHA256`; an expected profile requires a
strict weight pin and is checked after real prewarm and at each readiness
check. A wrong digest is refused, not silently replaced with current values.
Actual pricing versions, authenticated external routing and physical GPU
attestation are independent acceptance items owned by their respective
services; do not infer them from this local record.

Shared chat always disables thinking and context truncation. It accepts plain
text or an exact JSON-object response format, refuses unsupported formats,
rejects too-long input before generation, and never exceeds the authorized
output cap. The controlled pinned 4B CPU fixture checks the raw JSON answer,
alternating synthetic Chinese/English independent histories, invalid input
and output truncation; it does not prove real multi-tenant Router separation.
Resident eviction, exit and same-weight local alias rebinding revoke the
old verified consent epoch before another shared job can be accepted; a
local preload cannot reopen shared work. Explicit fresh owner activation and
verified prewarm are required. Actual GPU and remote first-edition T01/T04/T09
acceptance remains pending until independently witnessed on the frozen release.
