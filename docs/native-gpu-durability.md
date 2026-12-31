# Native Windows 24-hour physical GPU durability (owner-authorized only)

This is a **separate** physical acceptance gate, not a repeat of the already
passed 900-second GPU or the pending P2P-only 900-second cross-border probe.
Do not start without explicit owner approval for one 24-hour run on the
existing 3060 and an available isolated work area. No new rent, origin
downloads, model changes, driver changes, power/fan/clock settings, firewall
changes, remote service changes or production exposure. Existing GGUF and
official verified b13799 cuda13 engine are reused. The exact candidate
binary and source pins are supplied by the separately verified release
candidate when ready, never by a ticket or arbitrary file.

In native PowerShell 5.1, use the established independently verified pilot
paths and hashes, with these explicit additional arguments:

```powershell
& .\test-native-official-cuda-pilot.ps1 `
    -Binary $ExactCandidateExe -BinarySha256 $ExactCandidateSha -SourceSha $ExactCandidateCommit `
    -Chat $ExistingPinnedQwen3_4B -Embed $ExistingPinnedEmbedding `
    -EngineDirectory $ExistingVerifiedOfficialCuda13 -WorkParent $NewIsolatedParent `
    -ExpectedGpuName 'NVIDIA GeForce RTX 3060' -Backend cuda13 -ChatProfile qwen3-4b-q4km `
    -EnduranceSeconds 86400 -DurabilityEvidence -ThermalLimitC 83
```

The 83°C default is a conservative **test guard**, not a manufacturer's
safety rating or a guarantee. The owner can explicitly lower it (60–85°C).
The old 900-second test path is unchanged. The full-day mode refuses
missing/unparseable temperature. It polls actual local NVIDIA temperature
and optional board power; a temperature at/above the guard, a missed
thermal observation, engine/process/identity drift, clock/sleep divergence
or other failed acceptance check stops the owned workload. Do not leave an
unattended physical GPU running without the owner's normal thermal
protection and monitoring; the script is not a hardware interlock. A hung
system or dead process may produce no final receipt and must be counted as
incomplete, not stitched together from earlier observations. If checkpoints
stop arriving, the owner should inspect their isolated pilot and stop it
safely, never kill an unrelated process or change system controls.

Every roughly 60 seconds the owned isolated pilot writes a separate
numbered incomplete observation file under `durability-checkpoints`. It
contains the pinned source/binary/engine/weights, wall/monotonic time,
completed work, independent memory samples and thermal readings. Each
record commits the previous SHA-256; files are exclusive create, not
overwritten. The final report must prove the entire 86,400s, full GPU
placement, correct product response, unload, bounded sample gaps and the
last checkpoint chain hash. Partial checkpoints do not count as a pass.

After the owner has completed the run, return only the final original
`gpu-pilot-report.json` and numbered original checkpoint files (e.g., in one
ZIP); do not provide logs, credentials, ticket/keys, prompts, or unrelated
files. The SHA chain detects changes and omissions relative to the final
receipt but is not a cryptographic device attestation or signature. Verify
offline with the independently verified candidate/engine pins and the owner-provided original report hash (not the report’s self-declared identity):

```sh
python3 scripts/verify-native-gpu-durability.py \
    --report gpu-pilot-report.json --checkpoints durability-checkpoints \
    --source-sha "$EXACT_CANDIDATE_SOURCE_SHA" --binary-sha256 "$EXACT_CANDIDATE_EXE_SHA256" \
    --engine-sha256 "$VERIFIED_OFFICIAL_ENGINE_EXE_SHA256" --report-sha256 "$OWNER_REPORTED_ORIGINAL_SHA256"
```

Even a passing 24-hour isolated hardware test is not the cross-border
transfer, reverse transfer, signed installation or production SLA gate.
