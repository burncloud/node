# Official CUDA archive pair: isolated relay checkpoint proof

BurnCloud Node stays a Rust client. CUDA and llama.cpp remain independent official
prebuilt packages, never compiled or linked into the client. This is an opt-in
test-only regression check of the same two archives that the user's RTX 3060
physically downloaded earlier; that historical physical receipt does not
establish present cross-border bandwidth.

The public upstream b13799 seed assets are pinned independently:

| File | Bytes | SHA-256 |
|---|---:|---|
| llama-b13799-bin-win-cuda-13.5-x64.zip | 230873930 | 571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08 |
| cudart-llama-bin-win-cuda-13.5-x64.zip | 426314199 | c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba |

Only the source-side preparation downloads these originals from upstream.
Independent source processes and receiver run inside a disposable Linux
network namespace with loopback only, distinct owner-local relay endpoints,
explicit owner-provided allowlist, and forced receive-only mode. All process
grants and private temporary contents are ephemeral; no ticket is uploaded
or printed. The receiver uses the actual engine peer-fetch CLI, not a
parallel mock protocol. Source acquisition does not count as receiver origin.

The first archive must be completely exported and independently pinned. The
second is interrupted after at least two committed 4 MiB pieces, without
exposing an incomplete archive; the restarted client must reuse both the
first exported archive and the second archive's verified checkpoint. The
second archive's final receipt must contain verified contributions from two
sources, exclusively relay, zero origin, and correct byte conservation.
Both exported archives are independently rehashed. The sources and relays
then stop; repeated offline acquisition must return full reuse, zero network
bytes, and no saved model manifest or capability state. Receiver UDP socket
absence is sampled during the interrupted run in the isolated namespace.
First-archive per-source counts are not captured because no terminal
receipt is emitted before interruption.

This is a complete file integrity/resume test, not the 300-second impaired
WAN performance gate, not a Windows execution test, and not a GPU install
or inference test. Existing native Windows pilot evidence remains separate.
Only one redacted JSON receipt is uploaded; no upstream archive is published
or attached to the client. Public CI uses the existing exact independently
verified candidate rather than rebuilding CUDA or llama.cpp.
