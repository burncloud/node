# Production packaging preparation only. Does not sign, compile, install,
# execute the candidate, connect a signing service, or publish any file.
# Use a trusted isolated native Windows packaging computer and independently
# approved signing record, not an untrusted JSON/EXE source.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SigningRecord,
    [Parameter(Mandatory)][string]$SigningRecordSha256,
    [Parameter(Mandatory)][string]$OriginalPortable,
    [Parameter(Mandatory)][string]$SignedRuntime,
    [Parameter(Mandatory)][string]$SdkSignTool,
    [Parameter(Mandatory)][string]$NsisNotice,
    [Parameter(Mandatory)][string]$ReleaseReadme,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$PythonSha256,
    [Parameter(Mandatory)][string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'verify-windows-release-signature.ps1')
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Native Windows verification host required' }
Assert-ReleaseHex $SigningRecordSha256
Assert-ReleaseHex $PythonSha256
$recordPath=Get-TrustedLocalLeaf $SigningRecord @('.json')
$runtimePath=Get-TrustedLocalLeaf $SignedRuntime @('.exe')
$archivePath=Get-TrustedLocalLeaf $OriginalPortable @('.zip')
$noticePath=Get-TrustedLocalLeaf $NsisNotice @('.txt')
$readmePath=Get-TrustedLocalLeaf $ReleaseReadme @('.txt')
$pythonPath=Get-TrustedLocalLeaf $Python @('.exe')
$toolPath=Get-TrustedLocalLeaf $SdkSignTool @('.exe')
if ([IO.Path]::GetFileName($runtimePath) -ine 'burncloud.exe' -or
    [IO.Path]::GetFileName($pythonPath) -notmatch '^python(?:3(?:\.12)?)?\.exe$' -or
    $OutputDirectory -cnotmatch '^[A-Za-z]:[\\/]' -or $OutputDirectory.Substring(2).Contains(':')) {
    throw 'Use the exact signed burncloud.exe, reviewed local Python 3.12 and a new local output path'
}
$OutputDirectory=[IO.Path]::GetFullPath($OutputDirectory)
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($OutputDirectory)).DriveType -ne [IO.DriveType]::Fixed -or
    (Test-Path -LiteralPath $OutputDirectory)) { throw 'New output on a fixed local volume required' }
# Hold the independently reviewed packaging interpreter and signing record
# read-only through validation, native verification and staging. No secrets
# are used or printed. Files are pinned again by the structural helper.
$py=[IO.File]::Open($pythonPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if ((Get-HeldStreamSha256 $py) -cne $PythonSha256) { throw 'Reviewed packaging interpreter SHA mismatch' }
    $record=[IO.File]::Open($recordPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ((Get-HeldStreamSha256 $record) -cne $SigningRecordSha256) { throw 'Independent signing record SHA mismatch' }
        $helper=Join-Path $PSScriptRoot 'prepare-windows-release-payload.py'
        $validated=& $pythonPath -I $helper --record $recordPath --record-sha256 $SigningRecordSha256 --validate-record
        if ($LASTEXITCODE -ne 0) { throw 'Independent signing record rejected' }
        $pins=($validated -join "`n") | ConvertFrom-Json
        # The receipt comes only from this real native verification call,
        # never from a manually supplied serialized "pass" result.
        $receipt=Invoke-ReleaseSignatureVerification $runtimePath $pins.signed_runtime_sha256 $pins.signer_certificate_sha256 $toolPath $pins.signtool_sha256
        $json=$receipt | ConvertTo-Json -Compress -Depth 6
        $result=$json | & $pythonPath -I $helper --record $recordPath --record-sha256 $SigningRecordSha256 --archive $archivePath --signed-runtime $runtimePath --nsis-notice $noticePath --release-readme $readmePath --output $OutputDirectory
        if ($LASTEXITCODE -ne 0) { throw 'Quarantine staging refused; do not compile or publish' }
        if ((Get-HeldStreamSha256 $py) -cne $PythonSha256 -or (Get-HeldStreamSha256 $record) -cne $SigningRecordSha256) { throw 'Packaging input changed; do not use staging output' }
        $result | Write-Output
    } finally { $record.Dispose() }
} finally { $py.Dispose() }
