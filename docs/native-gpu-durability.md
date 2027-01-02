# Native Windows 24-hour physical GPU durability (owner-authorized only)

This is a **separate** physical acceptance gate, not a repeat of the already
passed 900-second GPU or the pending P2P-only 900-second cross-border probe.
Do not start without explicit owner approval for one 24-hour run on the
existing 3060 and an available isolated work area. No new rent, origin
downloads, model changes, driver changes, power/fan/clock settings, firewall
changes, remote service changes or production exposure. Existing GGUF and
official verified b13799 cuda13 engine are reused. Before the full-day run, the official bundle is verified and the two fixed backend-specific CUDA DLL identities are independently rehashed; a server EXE digest alone is not backend evidence. The exact candidate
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
    -EnduranceSeconds 86400 -DurabilityEvidence -ThermalLimitC $OwnerApprovedThermalLimitC
```

The device owner must explicitly select the **test guard** within 60–80°C; there is no implicit default. This is not a manufacturer's safety rating or a guarantee.
The old 900-second test path is unchanged. The full-day mode refuses
missing/unparseable temperature. The isolated local generation, embedding and
residency HTTP operations have a per-call deadline of at most 10 seconds,
additionally bounded by the current thermal-observation age (reserve 5 seconds
of the 30-second ceiling). The generic 180-second HTTP default is not used
during the full-day workload; cancellation fails the run and enters the
existing owned cleanup. This limits HTTP waits. During the full-day test only, a private anonymous
Windows Job Object is created with kill-on-close. The exact Node root starts
suspended with only its three redirected stdio handles inherited, is assigned
to the job, and is resumed only after membership succeeds. Verified engine
children must also be proven members. Failure to create/assign the job refuses
the workload; no PID-based kill or unrelated process control occurs. Closing the
private handle and termination affect only this owned test job. Normal cleanup
must independently observe zero active job processes.

A separate managed monitor samples the same preselected local NVIDIA
temperature tool without waiting for HTTP or inference, with a five-second
sensor-process deadline, nominal ten-second sample cadence, and an independent
staleness timer (30 seconds). It cancels the linked local API and terminates the
private job on unsafe temperature, telemetry failure, stale observation or an
explicit owner stop marker named `stop-durability.request` within the new test
work directory. The marker is not removed by the test. The device owner can
create it at any time; no signal or process name is used as authority. The
monitor must establish a safe reading before model work and remain active
until unload. The final report retains fixed reason labels and numeric coverage
and requires healthy full-day monitoring plus empty job; raw sensor strings,
paths and process identities are not exported in this monitor section. This
does not guarantee recovery from an OS, hardware-driver or device hang and is
not a hardware thermal interlock. Native Windows synthetic containment and
monitor controls must pass before any physical run.

The request loop also polls actual local NVIDIA temperature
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
numbered incomplete observation file under `durability-checkpoints`. The
schema-2 checkpoint records **every completed text/embedding request pair**
in sequence, with numeric terminal token counts, decode duration, latencies
and monotonic times. A row is written only after both requests succeed,
the exact pinned model identities and layer placement still hold and both
original owned engine processes are observed. The row records the actual
observed 37/7 GPU layers and two matching owned process count. Each full-day text request explicitly disables thinking and fails on visible/separate thinking; chat input counts are also reconciled. Sampled
GPU identity is compared to the original device throughout; successful
unload must also restore memory to within 128 MiB of the original baseline. Each actual independently
sampled VRAM/temperature/power observation is linked to its cycle. No raw
prompt, response, process ID, private path, address or key is included.
The per-checkpoint batch is limited to 1,000 pairs and 512 KiB (actual
storage depends on throughput); an incomplete or unwriteable batch fails
the run rather than silently dropping observations. The old 900-second
path is unchanged.

Each record also contains the pinned source/binary/engine/weights,
wall/monotonic time, running totals and previous SHA-256; files are
exclusive create, not overwritten. The independent verifier recomputes
request totals, latency P95, decode throughput, temperature and power
peaks, minimum dedicated memory, device-memory peak and GPU sample
cadence from the ordered numeric records. Decode duration must fit within
that same independently measured HTTP request wall time, with a bounded
2 ms clock/rounding tolerance; this is checked during the run and in the
independent audit. Merely editing an aggregate
and recalculating the chain tip cannot satisfy the semantic checks.
Schema-1 aggregates alone are not accepted for this frozen D20 audit.
The final report must prove the entire 86,400s, full GPU placement,
correct product response, unload, bounded gaps and the last chain hash.
Partial checkpoints do not count as a pass. The checkpoint hashes are
not device attestation; a synthetic chain is not physical evidence.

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

## D20 same-candidate independent-duration evidence gate

The 900-second and 24-hour runs must be separate owner-authorized pilots of
the actual candidate bytes, in that order. Signatures change the executable
SHA-256. In particular, do not pair a historical unsigned 900-second result
with a different signed runtime, or use the 24-hour report twice. A 900-second
pass is aggregate evidence emitted by the native pilot, not a substitute for
the full-day checkpoint chain. On the fixed CUDA13/Qwen3-4B 900-second profile,
the pilot now records the same independent backend-specific CUDA member pins as
the full-day mode. The pair verifier requires these in both original reports;
older reports without the additional pins cannot satisfy paired mode. Authorization and physical provenance still
must be verified independently.

After both authorized runs, the reviewer may invoke the existing offline
verification entry point in paired mode. Supply each original report hash and
the SHA-256 references of the two distinct, non-secret owner approval records
obtained separately by the reviewer. Do not derive the intended pins or
approval record hashes from the reports. The approval reference hashes link
the review record; the verifier does not read, authenticate or issue these
approvals. Do not pass credentials, raw tickets or private approval contents.

```sh
python3 scripts/verify-native-gpu-durability.py \
    --report full-day/gpu-pilot-report.json --checkpoints full-day/durability-checkpoints \
    --source-sha "$EXACT_CANDIDATE_COMMIT" --binary-sha256 "$EXACT_CANDIDATE_EXE_SHA" \
    --engine-sha256 "$VERIFIED_OFFICIAL_ENGINE_EXE_SHA" --report-sha256 "$ORIGINAL_FULL_DAY_REPORT_SHA" \
    --baseline-report baseline-900/gpu-pilot-report.json --baseline-report-sha256 "$ORIGINAL_BASELINE_REPORT_SHA" \
    --baseline-approval-sha256 "$BASELINE_OWNER_APPROVAL_RECORD_SHA" \
    --durability-approval-sha256 "$FULL_DAY_OWNER_APPROVAL_RECORD_SHA"
```

Paired mode independently checks both original report hashes, exact common
source, executable, engine and model pins, version, matching reported device
attributes, separate nonoverlapping UTC run intervals, 900-second success,
GPU placement, completed work and unload, then invokes the unchanged existing
full-day per-request and watchdog verifier. Matching GPU attributes are not
unique hardware attestation. A passing paired consistency receipt remains
distinct from the actual two physical runs, abnormal-case recovery,
signature verification and release authorization. The original one-report
verification arguments and 24-hour audit remain unchanged.


## Explicit owner-selected RTX 3080 configuration (separate D20 candidate)

The existing RTX 3060 profile and default verifier arguments are unchanged.
For an independently authorized RTX 3080 test using exactly the 10 GiB device,
SM 8.6 and driver 621.47, select the explicit profile
`rtx3080-10gb-62147` on both the launcher and the offline verifier. It is an
exact acceptance configuration, not a general claim about RTX 3080 models or
future drivers. The full-day owner-approved thermal guard is fixed at 75°C.
Use the already installed, verified official CUDA13 b13799 engine and the
already pinned local models; this profile does not use archive acquisition.

First obtain separate approval for the 900-second baseline of the exact new
candidate. The explicit RTX 3080 baseline preflights at 75°C, then measures the real
sensor at endurance start and every existing approximately 15-second GPU
sample. It bounds local API waits by thermal-observation age and refuses
missing telemetry, temperatures at or above 75°C, or gaps beyond 30 seconds.
The report contains each numeric time/temperature, peak and maximum gap for
independent offline recomputation. It does **not** run the full-day independent
watchdog. The owner must actively
monitor the 75°C guard throughout, stop the isolated test on temperature at or
above 75°C or missing telemetry, and treat any interruption as incomplete.
The owner must not extract a supposed baseline from any previous failed
full-day attempt. Under explicitly approved physical execution only:

```powershell
$common=@{
    Binary=$ExactCandidateExe;BinarySha256=$ExactCandidateSha;SourceSha=$ExactCandidateCommit
    Chat=$ExistingPinnedQwen3_4B;Embed=$ExistingPinnedEmbedding
    EngineDirectory=$ExistingVerifiedOfficialCuda13;Backend='cuda13';ChatProfile='qwen3-4b-q4km'
    ExpectedGpuName='NVIDIA GeForce RTX 3080';D20GpuProfile='rtx3080-10gb-62147'
}
& .\test-native-official-cuda-pilot.ps1 @common -WorkParent $NewBaselineParent -EnduranceSeconds 900
# Stop here. Verify the original baseline and obtain a new explicit full-day approval.
# Only after that separate authorization, use the exact same candidate and local files:
& .\test-native-official-cuda-pilot.ps1 @common -WorkParent $NewFullDayParent -EnduranceSeconds 86400 -DurabilityEvidence -ThermalLimitC 75
```

Both work parents must already exist and be distinct isolated locations. Do not
change or overwrite the failed prior attempt, its receipts, checkpoint chain,
model cache, hardware settings or the existing owner environment. The final
full-day run must complete uninterrupted, not be resumed or assembled from
previous observations. After the two completed runs, use the paired verifier
command in the preceding section with the additional explicit argument
`--gpu-profile rtx3080-10gb-62147`. The reviewer chooses this profile independently
of the two reports, using the owner-authorized configuration. Both original reports must contain the actual launcher's explicit
`d20_gpu_profile` marker; the marker is not an authority for choosing the
verifier profile. Never add it by editing an old report. The exact
reported device identity must match throughout both original receipts and
both full-day model placements. Every GPU sample and baseline memory bound
uses the configured 10,240 MiB capacity; all existing SHA chain, timing,
GPU offload, token accounting, unload, watchdog coverage and independent
approval checks remain in force. Do not reinterpret a synthetic fixture or
failed report as actual GPU acceptance.
