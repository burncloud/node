# Starter model notices (third-party weights only)

These records apply only to the exact GGUF weights pinned by
BurnCloud Node's starter catalog, not to BurnCloud's own source code,
arbitrary models, modified/quantized weights, or NVIDIA libraries.

For the two original small starters, on 2026-12-29 the public registry tag manifests below were fetched as raw
bytes. Each declared the exact model layer and a separate license layer.
The license layers were fetched by their full digest; SHA-256 and length
matched the manifest. Both contain Apache License 2.0 text. Copies are
preserved byte-for-byte in this directory. The upstream model cards at the
listed revisions also declare Apache-2.0; this verifies the currently
published cards, **not** an independent reproduction of the GGUF conversion.

| | SmolLM2-135M | all-MiniLM-L6-v2 |
|---|---|---|
| Registry tag observed | [smollm2:135m-instruct-fp16](https://ollama.com/library/smollm2:135m-instruct-fp16) | [all-minilm:22m](https://ollama.com/library/all-minilm:22m) |
| Registry manifest SHA-256 | `9077fe9d2ae1a4a41a868836b56b8163731a8fe16621397028c2c76f838c6907` | `1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef` |
| Model layer SHA-256 | `f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57` | `797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662` |
| Model bytes | 270885952 | 45949216 |
| License layer SHA-256 | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` |
| License bytes | 11357 | 11357 |
| Exact registry license | [SmolLM2 license](smollm2-135m-instruct-fp16.LICENSE.txt) | [MiniLM license](all-minilm-22m.LICENSE.txt) |
| Upstream card observed | [HuggingFaceTB/SmolLM2-135M-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/tree/12fd25f77366fa6b3b4b768ec3050bf629380bac) | [sentence-transformers/all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/tree/1110a243fdf4706b3f48f1d95db1a4f5529b4d41) |

No separate NOTICE layer was present in either observed tag manifest. The
upstream API's current file listings showed README but no separate LICENSE or
NOTICE file. This does not establish that all upstream training/base-model
attributions, conversion steps or redistribution obligations are complete.
The original converter's exact source checkpoint and applicable upstream
notices have not been independently established. Before redistributing
weights, review the applicable terms and notices, including
[Apache-2.0 section 4](https://www.apache.org/licenses/LICENSE-2.0#redistribution).

The runtime does not infer a license from a model's name or filename.
An exact verified weight digest and size can recover the observed registry
license when no explicit license is stored. A nonempty upstream or
operator-supplied license is retained unchanged. The resulting metadata does
not grant permission to redistribute or imply that all legal notices have
been established; model sharing is still explicit and opt-in.

## Fixed first-edition Qwen3-4B Q4_K_M sample

The exact weight is the official Qwen/Qwen3-4B-GGUF revision
[`bc640142c66e1fdd12af0bd68f40445458f3869b` model card](https://huggingface.co/Qwen/Qwen3-4B-GGUF/blob/bc640142c66e1fdd12af0bd68f40445458f3869b/README.md),
which declares Apache-2.0, file `Qwen3-4B-Q4_K_M.gguf`,
2,497,280,256 bytes, SHA-256
`7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`.
The public [LICENSE at that same fixed revision](https://huggingface.co/Qwen/Qwen3-4B-GGUF/blob/bc640142c66e1fdd12af0bd68f40445458f3869b/LICENSE)
was observed and retrieved byte-for-byte on 2027-01-01 Beijing time:
[local original notice](qwen3-4b-q4km.LICENSE.txt), 11,544 bytes,
SHA-256 `5de36594c10839788a8c589443a8ef9d8b8d17c65a1b5807206ae037fc36c6bd`.
The observed notice is attached only to that verified weight and never
overwrites an explicit nonempty notice. The pre-download catalog can
serve this notice locally before network acquisition; it does not declare
a local weight verified, authorize redistributing it, choose a BurnCloud
source-code license, or replace separate commercial and operator approval.
