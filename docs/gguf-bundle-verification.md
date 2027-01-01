# Independently pinned local GGUF shard verification (D09 component)

The first-edition fixed Qwen3-4B Q4_K_M sample remains a single-file
model. The ordinary model store, direct inference, P2P sharing and
deployment still reject split/indexed models. This command deliberately
does **not** enable multi-shard inference, upload, download, activation,
installation, registration, or sharing.

A caller can independently verify a controlled approved shard index
and the original local bytes without a running Node or a network:

```text
burncloud model-bundle-verify --directory <absolute-local-directory> \
  --index-sha256 <independently-approved-lowercase-sha256> \
  --index-bytes <independently-approved-byte-count>
```

The isolated directory must be a local ordinary path containing exactly
the approved members and index, with no unlisted/linked/reparse-point
members. Its fixed `index.json` is independently hashed **before** it is
interpreted. Node's bounded reviewed index format (not arbitrary HF or
upstream index format) is a strict JSON object with schema 1,
format `gguf-split`, `total_tensors`, and an ordered `shards` array of
objects with `filename`, `bytes`, `sha256`, and `tensors`. The approved
index size is capped at 128 KiB, 2–32 members, 1 TiB total bytes, at
most 1,000,000 tensors without duplicate shard or tensor identity.
Names follow a single ordinary safe basename and exact ordered
`-00001-of-00002.gguf` suffixes. No URLs, ambiguous members, paths,
duplicate fields, unverified missing members or implicit source.
Only nonempty shards are currently supported. An index can be fully
hashed but still structurally refused.

The verified-file handle is opened without following the named member,
the exact size and full SHA are checked, and the existing bounded GGUF
parser checks header counts, dimensions, offsets and data bounds using
the same open handle. The **official b13799 splitter** uses
[u16 split.no, u16 split.count, i32 split.tensors.count and metadata
only on the first shard](https://github.com/ggml-org/llama.cpp/blob/b13799/tools/gguf-split/gguf-split.cpp#L231-L245).
Each shard must match its independently approved order, total count,
tensor count and bundle total. Duplicate tensor identities across
shards, conflicting architecture metadata and changed file metadata are
refused. This is a bounded structural/content verification, not actual
inference, a signed resource-service grant, proof against a concurrent
adversarial filesystem writer, or a guarantee of all possible GGUF
quantization formats.

Only complete verification emits a JSON success receipt with exact index
and member hashes/lengths, total bytes/tensors and `installed:false`,
`activation_supported:false`, `shared:false`. All negative cases exit
nonzero without a success receipt. The standalone actual CLI fixture
covers valid two shards with first-only architecture, missing/wrong file,
bad order, bad index SHA/length/total/unknown or duplicate fields, wrong
split ordinal/count, duplicate tensor names, HTML disguised as a shard,
path escape, unlisted adjacent members, and Unix symlink refusal. The decoy local API receives no
request and the model store is never created. A real complete
multi-shard model load, provider grant, and actual field acceptance are
not claimed. The existing single-file split refusal remains in place.


An ordinary P2P model transfer now checks the bounded single-file GGUF
structure after full content SHA and **before** promoting the partial
to the final blob namespace. Controlled HTML with a perfectly matching
synthetic pin must remain an interrupted partial, never a final blob,
manifest or sharing source. This check does not apply to isolated engine
archives or approved data-only files, which have their own verification.
