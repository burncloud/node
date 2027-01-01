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
