# First-edition fixed Qwen3-4B local deployment

The native local recommendations/GUI and `quick-deploy qwen3-4b` refer to
`burncloud-qwen3:4b-q4km`, Qwen/Qwen3-4B-GGUF revision
`bc640142c66e1fdd12af0bd68f40445458f3869b`, file
`Qwen3-4B-Q4_K_M.gguf`, 2,497,280,256 bytes,
SHA-256 `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5`.
There is no origin download URL for this profile. An existing independently
verified local model is reusable; a cold GUI engineering run may only use
explicitly authorized pinned P2P acquisition. The CLI refuses a missing
model rather than downloading from a registry. A separately authorized
resource service for automatic first acquisition is still needed for D06;
manual ticket transport must not be presented as automatic customer delivery.

The fixed sample targets an active verified official CUDA 13.5 backend.
Conservative estimates require observed host and GPU headroom; insufficient
or unknown capability blocks the sample, rather than substituting CPU.
A positive full-layer request is explicitly verified by the loader, and a
real pinned non-thinking first response must already parse as the single
numeric JSON object {"answer":56}; extra thought text/fields/duplicates and
incorrect values fail. The exact weight binding and full positive observed
GPU layer count must persist after inference. An engine-reported layer count
is not independent physical GPU/VRAM attestation, a 900s/24h endurance run,
or formal D19/D06 commercial acceptance.

The existing small CPU starter profiles remain explicit legacy fixtures;
none of their registry URL behavior is used by this fixed profile.
