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

## Fixed Qwen3-4B first-edition shared boundary

For the independently verified Qwen3-4B Q4_K_M weight
`sha256:7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`,
activation additionally requires the unmodified embedded template, no owner
preset messages or system override, Q4_K_M and a 4096-token context. The
actual GGUF header is checked after complete weight verification:
embedded template SHA-256
`57f1fd00f0013a2be96aa79b857391f27e23df5b5f847072b524c897e24d0361`.
A mutable manifest cannot substitute a different template identity.

Only this fixed model's technical profile record advances to schema 2 to
include the actual embedded template digest and the independently pinned
reference tokenizer JSON identity
`aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4`
([Qwen tokenizer, fixed revision](https://huggingface.co/Qwen/Qwen3-4B/blob/1cfa9a7208912126459214e8b04321603b3df60c/tokenizer.json)).
The Node uses the official engine's embedded GGUF tokenizer, not that
JSON file. Its actual raw tokenizer material remains bound to the complete
GGUF SHA. The reference identity is explicitly labeled and is not a claim
of independent tokenizer parity. Owners with a previous expected profile
hash must independently review and authorize the changed record; no
automatic expansion of consent.

The fixed shared request requires optional system first, alternation
user/assistant, final user, and <=16,384 bytes of plain text. All 26 added
tokens from the pinned reference are refused as user text. The actual
engine-tokenized input plus requested output must fit the lesser of the
actual context and 4096; it is not silently shortened. A generated reserved
marker, including one split between stream chunks, fails the request rather
than stripping it and reporting a success; a possible incomplete marker
suffix is held until it can be emitted safely. Other shared profiles retain
their prior controls. Actual engine token counters are
never rewritten to force agreement with the Router's separately defined
visible-text billing convention.

The existing real CPU Qwen fixture also records the actual engine count for
one independent locked synthetic input from Router #184, compared to the
reference count of 26. The actual raw output is compared to the reference
visible count of 6 only if the bytes are exactly `{"answer":56}`; different
formatting cannot be treated as the same token sequence. This observation
does not validate billing, actual shared GPU, or independent Router
settlement. A difference remains an explicit cross-service acceptance gap.

Engineering cross-check: the pinned public revision returned an exact
16 MiB HTTP 206 metadata range with advertised full length 2,497,280,256;
the GGUF metadata ended at 5,932,859 bytes in this range. Its template
was 4,100 bytes and matched the independent template SHA above; file type
was 15 (Q4_K_M). The separate public tokenizer reference matched the
11,422,654-byte independent SHA and its 26 added-token strings. This is a
bounded engineering metadata inspection, not a new full model download,
a customer-side origin transfer, or full rescan of that remote weight.
