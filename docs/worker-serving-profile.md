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

A chat caller may reuse the exact authenticated readiness observation as
request preconditions: `x-burncloud-serving-profile-sha256` and the pair
`x-burncloud-worker-instance` / `x-burncloud-worker-consent-epoch`.
The instance and epoch must be supplied together if either is supplied.
A malformed or duplicate value is rejected (400); a well-formed binding
to a different profile, process or epoch is rejected (409), before trace
reservation, queue admission or inference. These checks supplement the
existing artifact pin and owner admission lock; they are never credentials.
Callers omitting these optional preconditions retain the previous contract.
With an existing `x-client-request-id`, successful JSON/SSE response heads
continue to carry the actual verified binding. A Router must independently
use and reconcile this contract; a same-host test does not prove the
external Router has done so.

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

The pinned Qwen shared path reports canonical visible-text usage separately
from the actual sampled engine counter. Its technical profile now explicitly
binds this accounting contract. The real CPU fixture checks the exact raw
synthetic text against independently pinned tokenizer vectors; the owner
counter remains sampled engine work. See [fixed Qwen visible-output
metering](fixed-qwen-visible-metering.md). This does not validate real
billing, shared physical GPU or independent Router settlement.

Engineering cross-check: the pinned public revision returned an exact
16 MiB HTTP 206 metadata range with advertised full length 2,497,280,256;
the GGUF metadata ended at 5,932,859 bytes in this range. Its template
was 4,100 bytes and matched the independent template SHA above; file type
was 15 (Q4_K_M). The separate public tokenizer reference matched the
11,422,654-byte independent SHA and its 26 added-token strings. This is a
bounded engineering metadata inspection, not a new full model download,
a customer-side origin transfer, or full rescan of that remote weight.


### CUDA shared-intake temperature boundary (D20/T09)

A full-GPU-required Worker using the verified CUDA13 backend must observe
exactly one native NVIDIA device at index 0. The built-in new-shared-intake
ceiling is 80°C; the operator may set a lower canonical integer
`BURNCLOUD_WORKER_CUDA_THERMAL_LIMIT_C` (50–80). This is a configured maximum,
not the owner's actual approval of the hardware temperature boundary. A
CUDA full-GPU-required Worker now requires a fresh owner activation guard
and explicit integral `cuda_thermal_limit_c` (50 through configured ceiling)
in the same consent request. The owner dialog shows the ceiling and lets
the owner choose the new authorization's effective limit. Confirmation
includes that exact value; the response must echo that limit and ceiling
before the UI labels the intake ready. A value is not editable while
shared or activation is pending; closing consent takes no limit. There is
no implicit default authorization, no higher-than-ceiling request, and
no silent renewal or reset on cooling. Local read-only status schema 2
contains the configured ceiling, selected limit, fixed state and latest
temperature. A separate stale sample/revision cannot change a new choice.
This does not adjust a driver setting, voltage, fan, clock or power limit.
CPU and other backend policies must omit the field and are unchanged;
they do not claim this CUDA telemetry protection. Malformed or unknown
owner consent fields are refused before admission with a fixed JSON 400
message, not a raw deserializer error that could reflect user text.

A fresh bounded read-only `nvidia-smi` temperature observation is required
before the shared warm-up and again before readiness. Unsigned decimal
readings are accepted; any nonzero fractional part rounds up to the next
whole degree before the same limit check and integer status observation.
For example, 36.00°C reports 36°C and 79.01°C reports 80°C. During an open shared
epoch a process-local monitor checks every five seconds, with a maximum
three-second probe and a fifteen-second freshness bound checked before
accepting any new shared request. A missing, malformed, stale or at/above
limit observation revokes that epoch even without incoming Router traffic;
the same admission lock refuses subsequent old-epoch reservations. Cooling
does not reopen intake. A new explicit owner activation with verified
warm-up and fresh safe readings is required. Late samples cannot clear a
latched fault or revoke a newer epoch. The owner-local consent screen shows
only the fixed telemetry state, threshold and last temperature, not a
GPU identifier, path, credential or raw command output.

**Scope:** this closes new shared admission. Already admitted work may
finish and ordinary local work is not stopped; this is not an emergency
device shutdown, driver protection, a guarantee against overheating, or
proof of 24-hour physical GPU durability. Physical thermal guard acceptance
requires the separately authorized exact-candidate test and safe owner
threshold; never deliberately overheat the GPU. Synthetic tests use the
actual admission gate with injected temperature observations, not modified
driver settings or a physical GPU.


### Future exact-version physical abnormal-temperature evidence

An owner-approved, separately frozen physical candidate must verify the
supported single-device CUDA observation and profile pin, explicitly
choose its effective limit through the owner control, observe pre/post
warmup and an actual accepted GPU request, and preserve the owner consent
epoch and sampled/visible usage distinction. For a physical temperature
refusal test, the equipment owner can select a safe lower threshold
within the allowed range only if ordinary operation naturally reaches
it. Record the actual read-only telemetry and alarm, refusal of new
shared admission (503 or no ready model), any previously admitted drain,
no automatic reopening after cooling, and a newly authorized safe
warmup before accepting again. Do not deliberately overheat the device,
obstruct cooling, change voltage/fans/drivers/power limits, force a stress
load to cross a threshold, or override the owner's approved machine
limit. If safe ordinary temperature cannot reach the supported minimum
50°C, record the abnormal physical case as blocked, retaining only
synthetic abnormal-control and real normal-operation evidence. This
is not authorization to perform such a test or replace an already
authorized earlier pilot; it does not establish 24-hour durability.

### In-flight engine failure classification (T09)

A shared request admitted to a verified worker can fail after the engine
starts work. Such an infrastructure failure withdraws the old owner epoch
and the current non-streaming request (or streaming request before its
first event) returns HTTP 503 with `worker_execution_unavailable` and an
explicitly unknown prior result. After the stream starts, the same failure
is an explicit server error frame, not a successful completion or usage
frame. A channel that disappears before completion also fails closed.
The unknown result is **not** evidence of nonadmission, permission to retry,
or a durable billing or delivery receipt. For a chat request carrying the existing trace, the process-local attempt
remains consumed even after a new owner activation; the trusted Router must
reconcile its own ledger. Proven input/context refusal remains 400; admission overload
remains 429. Local-only inference retains its diagnostic behavior. Actual
controlled CPU fault injection validates this boundary, not production GPU,
remote Router failover or billing.

### Shared embedding request parity

The embedding endpoint continues to require its independently configured
embedding serving-profile pin and exact weight pin. These are distinct
from the verified technical profile in the readiness observation. An
embedding POST may also bind the same authenticated readiness instance and
consent epoch using the paired canonical headers documented for chat. If
supplied, stale, malformed or duplicate values are refused before trace
reservation, recovery reservation or inference. Ambiguous JSON object
members are refused for both modalities before admission.

A canonical optional `x-client-request-id` now uses the same bounded,
process-local, never-evicting attempt set for either modality. It is distinct
from the explicit embedding recovery attempt ID. The configured bound may
only be lowered; at exhaustion readiness is withdrawn and even uncorrelated
new requests are refused. Responses to successful original traced embedding
POSTs echo the configured model/profile and actual instance/epoch. A fetched
retained response is still fetch-only, with its original bytes unchanged;
it does not claim a new/current admission binding or add usage. The attempt
set is lost on restart and a rejection never proves an earlier outcome was
not executed. This is not durable exactly-once, external Router integration
or billing evidence. Existing requests without these optional headers
remain compatible before the explicit process bound is exhausted.
