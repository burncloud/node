# Trusted first-node mirror import (stage 2)

A public mirror may provide the original resource but never becomes the
authority on artifact identity. An owner obtains the independently trusted
official exact revision, complete SHA-256 and byte length before starting any
download. The existing direct URL path validates HTTPS and does not inherit
registry credentials. With the new optional independent `--bytes` pin, the
probed mirror size must agree before any payload is committed, and publication
still waits for the full SHA-256 plus valid model manifest. Mismatch or corrupt
content cannot become a seed.

For existing owner-opted Linux direct seed mode, e.g. an independently
authorized model:

```sh
BURNCLOUD_P2P=direct BURNCLOUD_P2P_UPLOAD_BPS=2097152 \
  BURNCLOUD_P2P_AUTO_SEED_DIGESTS=sha256:7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 \
  burncloud serve
# In another local shell, choose one confirmed source when authorized.
burncloud pull qwen3-4b-pilot:q4_k_m --url "$APPROVED_OFFICIAL_MIRROR_URL" \
  --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 \
  --bytes 2497280256
```

Public upstream metadata checked 2026-12-31 Beijing:
- Official Qwen Hugging Face revision `bc640142c66e1fdd12af0bd68f40445458f3869b`,
  [file metadata](https://huggingface.co/Qwen/Qwen3-4B-GGUF/blob/bc640142c66e1fdd12af0bd68f40445458f3869b/Qwen3-4B-Q4_K_M.gguf),
  [exact tree API](https://huggingface.co/api/models/Qwen/Qwen3-4B-GGUF/tree/bc640142c66e1fdd12af0bd68f40445458f3869b).
- Official Qwen [ModelScope repository](https://modelscope.cn/models/Qwen/Qwen3-4B-GGUF),
  [repo file metadata API](https://www.modelscope.cn/api/v1/models/Qwen/Qwen3-4B-GGUF/repo/files?Revision=master&Recursive=true)
  reported file revision `8cca206c792af04f8d452368bd30b43ec18007f1`.
- Independently queried metadata for both returned the exact same
  2,497,280,256-byte artifact and SHA-256 above. This is metadata proof,
  not a measurement of the site's download speed or full transfer.

The direct success receipt explicitly reports source direct-http, zero peer
bytes, the accepted verified origin payload and verified prefix/cache reused
bytes. It excludes HTTP probes/discarded retries/framing; never count the
first mirror download as P2P goodput. Auto seed requires both independent
pins and the explicit owner digest/rate policy documented in
`verified-cache-auto-seed.md`; ordinary SHA-only URL imports retain previous
verification and do not opt into automatic seeding. Owner-local explicit
share retrieves the existing process-only auto grant, which can be delivered
to authorized LAN nodes. Downstream peer-only fetch uses the same independent
digest and length and must report zero origin. ModelScope CDN path and
availability require real owner-approved host validation before actual use.

This is model-only first-node support. Official llama.cpp/CUDA archive
mirror acquisition/auto-seeding needs a separate catalog-bound path, never
an arbitrary executable URL. Client stays small, no CUDA rebuild, no real
network resource or paid service created by the tests.


HEAD-only candidate validation, without downloading model payload:
- ModelScope pinned repo API returned HTTP 200 and Content-Length 2497280256:
  https://www.modelscope.cn/api/v1/models/Qwen/Qwen3-4B-GGUF/repo?Revision=8cca206c792af04f8d452368bd30b43ec18007f1&FilePath=Qwen3-4B-Q4_K_M.gguf
- Hugging Face pinned resolve returned HTTP 302 with linked length 2497280256
  and linked SHA-256 matching metadata:
  https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/bc640142c66e1fdd12af0bd68f40445458f3869b/Qwen3-4B-Q4_K_M.gguf
These are observed publicly accessible metadata/HEAD endpoints, not measured
download throughput; no signed redirect query or actual payload was retained.

### Native HEAD-only model mirror qualification

Owners can qualify up to eight explicitly approved public HTTPS mirrors
without starting a Node daemon or creating a model cache. Supply independent
SHA-256 and length first (obtained from the official pinned original).
For example, substitute the exact two approved public URLs identified above:

```sh
burncloud model-mirror-probe --url "$APPROVED_MIRROR_A" --url "$APPROVED_MIRROR_B" --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 --bytes 2497280256
```

All inputs are validated before any networking. Only HTTPS is accepted by
the native CLI. Requests are bounded, at most four concurrent, HEAD-only
(no GET fallback). Results are ordered by one-based input index, without
printing URLs or redirect queries; an exact advertised length, HTTP 200,
identity encoding and no range are required. Incorrect or missing metadata
is refused; `failed_checks` contains only fixed diagnostic labels (never header
values). `metadata_eligible:true` only means length metadata is eligible.
`verified:false`, `payload_bytes:0` and `origin_bytes:0` are explicit in the
report. Head latency is not throughput; the independent full digest cannot
be proven by HEAD. A candidate must still undergo the pinned `pull` and
full SHA-256 verification before any explicit owner source lease or P2P
sharing. Use approved public URLs, never private credentials in command-line
arguments. No model payload or protected cache is altered by the probe.


## Model receiver storage capacity

Before downloading a cold model payload, the native receiver checks the
caller-available capacity on the cache filesystem. A cold peer acquisition
checks before discovering peers and checks again before creating the
verified-piece map/table and partial; a cold HTTP import checks before body
transfer. The planning floor is one full model copy plus the exact P2P table
and map (where applicable) and a bounded 16 MiB allowance. Existing
uncommitted HTTP prefixes are preserved, not subtracted as free space. A
previously verified cache hit still follows normal hash and capability
checks. For a nonempty existing partial, `resume-allocation-deferred` means the file's
logical length is not used as proof of allocation: the actual write still
enforces available capacity. No cache or partial is deleted by preflight.
An existing zero-length partial uses the cold check without being removed.
Space can change after any snapshot (there is no reservation or physical
volume identity claim). Use a different owner-selected cache directory if
additional space is insufficient; do not remove the other cache merely to
retry.

## Optional bounded origin sample

HEAD eligibility does not measure a mirror's transfer speed. An owner may
explicitly request a short HTTP Range sample on one to three approved public
HTTPS mirror URLs. This is **not** a P2P fallback, and is never automatically
called by a fetch or HEAD metadata probe. Example (one 256 KiB sample):

    burncloud model-mirror-range-probe --url "$APPROVED_MIRROR_A" --sha256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5 --bytes 2497280256 --sample-bytes 262144

Sample size must be explicit, between 64 KiB and 4 MiB, strictly less than the
independent full model size. All inputs are validated before networking.
Candidates run sequentially, each with a 30-second whole-request/body
deadline. The response must be HTTP 206 with the exact requested range and
full independent length, a single exact Content-Length and identity encoding.
An HTTP 200 ignoring Range or mismatching headers is rejected before any
application body read. No fallback GET of the entire file.

Only application body bytes actually read are reported as origin/payload
bytes (including partial progress, not necessarily all wire bytes). No bytes
are saved to the model cache, no model or source grant is created. Safe
positional results include first payload time, end-to-end observed goodput
and fixed reason labels, not URLs, headers or credentials. `verified:false`
and `peer_bytes:0` are always explicit. A short origin sample does not prove
the full SHA, sustained throughput, a cross-region P2P result, or GPU
readiness. Select a candidate only for an explicitly authorized independent
mirror acquisition; then require full size/SHA and owner authorization before
seeding. Never use sample bytes or rates to satisfy a zero-origin peer test.
