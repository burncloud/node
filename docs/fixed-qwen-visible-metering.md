# Fixed shared Qwen3-4B visible-output metering (T06 Node boundary)

This change applies **only** to the authenticated shared fixed Qwen3-4B
Q4_K_M pin. Local and other-model responses preserve their legacy engine
counter semantics. The shared fixed serving profile digest includes
`shared_output_token_accounting: fixed-qwen-visible-text-v1`; registration
must verify the new exact profile. This is an explicit Node-side contract
for first-edition integration, not evidence of deployment, real billing
or Router acceptance.

## Why two counts

The exact historical Node #243 fixed CPU original (`18369799087`, source
`7b2231c182f578a01f52e87f4219479111d85051`) reported sampled output counts
that were one higher than the output of an independently pinned Hugging
Face tokenizer on the exact visible bytes in all six stopped cases; all
six input counts matched. Its one length-limited output re-encoded to the
same single token. In the arithmetic sample `{"answer": 56}` (including
the space) is seven visible tokens, not six, while the old sampled count is
eight. Reproducible reference receipt and vectors are in
`scripts/fixtures/qwen3-node-243-*`. The independently verified tokenizer is
a test reference only and does not enter the Node runtime. See the draft
[Router #184](https://github.com/burncloud/router/pull/184) output contract.
The actual independent Router helper has not been run on these local
fixtures by Node.

The official external llama.cpp b13799 server increments its generation
counter before classifying the sampled end-of-generation token and returns
that counter/IDs. The Node checks equality against the actual sampled-ID
length, which remains `eval_count` and the process-local owner engine job
observation. A sampled terminal token or a different segmentation can
differ from the canonical visible count. No heuristic subtraction, JSON
normalization, re-tokenizing separate stream fragments or fabricated
usage is allowed.

## Contract

After a successful engine terminal, concatenate exactly the text emitted
through the fixed shared visibility guard (bounded to 16,384 UTF-8 bytes,
no reserved markers). Re-encode once using the same independently pinned
external engine's official tokenizer with no added special tokens and
no special-marker parsing. A missing/empty/out-of-budget result, invalid
ordinary ID, failed tokenization, or missing fixed terminal observation
fails closed; no successful normal usage terminal. Preserve sampled
engine count unchanged. The standard shared fixed JSON/SSE usage exposes
the independently comparable *visible* completion count. The separate
top-level `burncloud_token_observation` exposes sampled and visible counts
and the official terminal subtype (eos, word, or limit), not raw token IDs,
prompts, or text. Keep the strict existing OpenAI usage object schema.
Generic shared and local usage semantics are unchanged. The owner-local
SharedUsage engine observation is still actual sampled work, not a
statement of visible billable tokens or earnings.

The Router still independently re-encodes the visible text and refuses
any disagreement. No customer payment or actual ledger is exercised by
these tests. A real authorized GPU+Router run with pinned identity,
metering and settlement must still satisfy the applicable T06/D24
acceptance gates.

## Exact Router text-adapter assertions (first-edition contract)

The read-only public Router main after [#181](https://github.com/burncloud/router/pull/181),
commit [1ff648db18bea1bc2d36734067de57698bf1fecb](https://github.com/burncloud/router/tree/1ff648db18bea1bc2d36734067de57698bf1fecb),
sets the upstream default service tier and forces internal streaming usage
even when the customer's stream omits usage, then hides the usage frame on
the outgoing local stream as requested. Its public chat validator currently
does not accept explicit `think` or `response_format` fields. That is a
separate Router-side product decision; it does not authorize relaxing
Node's hard non-thinking default. A targeted actual local fixed-Qwen CPU
test using the currently accepted wire shape (no explicit think or format)
returned exact `{"answer": 56}` for both JSON and internal SSE, 26 input,
7 visible output and 8 sampled, matching the frozen independent reference.
This was not an actual Router invocation or bill.

The separate Router [#184](https://github.com/burncloud/router/pull/184)
draft at commit 7286154eb590a56b849ed378fbc9677678e44015 independently
counts the fixed Qwen template and explicitly inserts
`chat_template_kwargs: {"enable_thinking": false}` into the upstream body.
The existing authenticated Worker allowlist would otherwise refuse that
request before admission. Accept exactly this closed assertion and exactly
`modalities: ["text"]` when present; consume both before engine request
construction, leaving the same input/messages, existing internal hard
`think:false`, no truncation and ordinary actual token rules. Neither
setting permits template changes, custom kwargs, hidden thinking, audio,
multiple modalities or privileged tiers. Null, extra fields, malformed or
contradictory requests fail before admission or usage. Shared chat now
deserializes recursively unique JSON object members before validation;
duplicated nested template/role/content values and nonfinite numbers are
refused rather than relying on last-value-wins parsing. This does not
expand any template or modality capability. The fixed Qwen
draft's independent counter accepts string turns, not arbitrary content
parts or developer roles; Node does not invent a normalization for them.

The existing fixed reference JSON and SSE cases now exercise precisely
these upstream assertions with default service tier, no response format
or explicit think field, while retaining the same locked raw independent
tokenizer reference. The remaining fixed synthetic cases and token
controls are unchanged. A real Router must still retain authenticated
attempt/profile/instance/epoch headers, independently validate actual
visible counts and receipt, and handle its public response contract;
these Node component tests do not establish formal Router or billing
acceptance, physical GPU, production deployment, or commercial permission.


## Independently recount each actual CPU response

The #250 actual CI first synthetic math case reached a successful semantic
JSON response, but the historical raw-string fixture comparison failed before
the new Router-compatible case. The old historical input/output vectors remain
immutable, and their exact token IDs are verified against the independently
pinned official tokenizer and pinned Python wheel before any live vector
acceptance. A valid answer's whitespace or segmentation may vary across
separate real CPU executions. Re-encode each actual raw response and the exact
live conversation history using the closed non-thinking reference prompt,
without normalization or dropping bytes. Compare these exact counts to
the actual Node usage, keep sampled work separate, and retain the actual
synthetic JSON and assembled SSE answers and whether their raw text/counts
match. Both must satisfy the same locked semantic answer, zero thinking,
output bounds and independent exact tokenizer counts; differing raw strings
are never represented as equal. Historical reference IDs remain a prerequisite.
These are test-only independently hashed reference assets; the Rust runtime
has no new dependency, and the test runs inside the existing isolated
network namespace after fixture preparation. No actual Router, billing or
GPU inference is claimed from CPU results.
