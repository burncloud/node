# Fresh signed Windows Setup delivery preflight (owner authorization only)

The public installer delivery is a separate network problem from P2P after
installation. The user's previous manual RustDesk transfer, an unsigned
private runtime ZIP, or a model download cannot pass this test. An approved
publisher, exact signed Setup and reachable intended public distribution URL
must first exist. Do not publish, select a provider, enroll for certificates,
change DNS, create a paid resource, or install a new trust anchor for this test.

On an ordinary native Windows account, with normal browser, Windows security
and SmartScreen protection unchanged, use the independently pinned final signed
Setup version/source/native run/size/SHA/publisher certificate and separately
verified SDK SignTool. The approved public URL must be HTTPS without query
parameters, credentials or fragments. No origin or signer appears in CI.
Prepare creates a new isolated empty directory; it does not fetch the URL.

~~~powershell
$pins = @{
    Version = $ApprovedVersion; SourceSha = $FrozenMainSha; CiRunId = $NativeRunId
    ApprovedUrl = $ApprovedPublicReleaseUrl; SetupName = $ExactSetupFilename
    SetupSha256 = $IndependentSignedSetupSha; SetupBytes = $IndependentSignedSetupSize
    SetupSignerSha256 = $IndependentPublisherCertificateDerSha
}
# Existing owner-controlled local fixed-volume directory, no junctions.
$prep = & ./scripts/verify-windows-clean-download.ps1 -Mode Prepare @pins -WorkParent $ExistingLocalTestRoot | ConvertFrom-Json
$prep
~~~

Immediately open the approved public URL yourself using the normal browser on
the actual intended network (e.g. the domestic 3060). Save exactly the named
Setup directly into the newly created empty download directory shown in $prep.download_directory.
Do not use an existing file, shared folder, alternate URL, developer cache,
remote file transfer, or an override of a browser/Windows threat warning.
If loading fails, record actual time/error separately; no successful receipt.
Keep the prepare hash returned by the script unchanged. Do not execute Setup
before this check. Do not use the owner switches unless all specified events
really occurred and were observed.

~~~powershell
& ./scripts/verify-windows-clean-download.ps1 -Mode Check @pins -AttemptDirectory $prep.attempt_directory -StateSha256 $prep.state_sha256 -SdkSignTool $TrustedSdkSignTool -SdkSignToolSha256 $TrustedSdkSha -OwnerConfirmedBrowserSave -OwnerConfirmedStandardAccount -OwnerConfirmedNormalProtection
~~~

The Check step measures UTC elapsed from preparation to the start of observation
(including the human delay, an upper bound rather than network throughput),
requires a single fresh file with exact independently pinned bytes, tests only
the presence and nonempty length of Mark-of-the-Web metadata without reading
its URL-bearing contents, and calls the existing native exact Authenticode
verifier. It does not execute Setup or modify installed files. A missing mark,
preparation or identity mismatch, elevated process, extra/incomplete download,
invalid signature or unobserved owner claim cannot pass. It never overwrites
an observation and produces no positive receipt on failure. Save the original
download-observation.json and owner-reported SHA-256; the receipt has no local
paths, URL query tokens, private keys, or browser history. Only public URL hash
is recorded. This is owner-observed delivery with local validation; it is not
cryptographic proof of the actual network route or browser identity, and
timestamps are not independently attested.

The download-only 300s field is **not** the five-minute-onboarding verdict.
After valid download evidence, the authorized owner separately runs the same
signed Setup under normal protections (record the actual SmartScreen/publisher
experience, never bypass a warning), verifies all three exact signatures with
verify-windows-release-set.ps1 and captures actual first launch, engine
provisioning, and real GGUF answer. Record elapsed from the original prepare
timestamp to first real answer, any failures and the independent original
receipts with the same candidate identity. Missing actual browser download,
SmartScreen, first launch, upgrade/rollback, uninstall, or hardware/WAN gates
remain separate blockers. No public release is authorized by this preflight.
