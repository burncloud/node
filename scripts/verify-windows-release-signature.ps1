# Release-acceptance tooling only; does not sign, install, execute or publish a product.
[CmdletBinding()]
param(
    [string]$Artifact,
    [string]$ArtifactSha256,
    [string]$SignerCertificateSha256,
    [string]$SignTool,
    [string]$SignToolSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-ReleaseHex([string]$Value) {
    if ($Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Exact lower-case SHA-256 pin required' }
}

function Get-BytesSha256([byte[]]$Bytes) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hasher.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $hasher.Dispose() }
}

function Get-HeldStreamSha256([IO.Stream]$Stream) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = 0
        return ([BitConverter]::ToString($hasher.ComputeHash($Stream))).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose(); $Stream.Position = 0 }
}

function Assert-ReleaseSignatureObservation($Signature, [string]$ExpectedSignerSha256) {
    Assert-ReleaseHex $ExpectedSignerSha256
    if ($null -eq $Signature -or [string]$Signature.Status -cne 'Valid' -or
        [string]$Signature.SignatureType -cne 'Authenticode' -or
        $null -eq $Signature.SignerCertificate -or $null -eq $Signature.TimeStamperCertificate) {
        throw 'Valid embedded Authenticode signature and timestamp required'
    }
    $signer = $Signature.SignerCertificate.RawData
    $stamp = $Signature.TimeStamperCertificate.RawData
    if (($null -eq $signer) -or ($signer.Length -eq 0) -or ($null -eq $stamp) -or ($stamp.Length -eq 0)) {
        throw 'Missing public signer or timestamp certificate bytes'
    }
    $observed = Get-BytesSha256 $signer
    if ($observed -cne $ExpectedSignerSha256) { throw 'Unexpected publisher certificate SHA-256' }
    return [ordered]@{ signer_certificate_sha256 = $observed; timestamp_certificate_sha256 = (Get-BytesSha256 $stamp) }
}

function Assert-SignToolSuccess([int]$ExitCode) {
    # Microsoft SignTool: 0 success, 1 failure, 2 warning. Missing timestamp is a warning with /tw.
    if ($ExitCode -ne 0) { throw 'Authenticode policy verification failed or warned' }
}

function Get-TrustedLocalLeaf([string]$Path, [string[]]$Extensions) {
    if ($Path -cnotmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':')) {
        throw 'Use a fully qualified local path without streams or device paths'
    }
    $resolved = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $resolved -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -le 0 -or ($Extensions -notcontains $item.Extension.ToLowerInvariant())) {
        throw 'Unexpected candidate file type or reparse point'
    }
    # Trusted, isolated staging path only; never a shared or untrusted install root.
    $parent = $item.Directory
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestor is not allowed' }
        $parent = $parent.Parent
    }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($resolved)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'A fixed local volume is required'
    }
    return $item.FullName
}

function Invoke-ReleaseSignatureVerification([string]$Candidate, [string]$CandidateSha256,
        [string]$PublisherSha256, [string]$SdkSignTool, [string]$SdkSignToolSha256) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Native Windows verification host required' }
    Assert-ReleaseHex $CandidateSha256; Assert-ReleaseHex $PublisherSha256; Assert-ReleaseHex $SdkSignToolSha256
    $candidatePath = Get-TrustedLocalLeaf $Candidate @('.exe','.msi')
    $toolPath = Get-TrustedLocalLeaf $SdkSignTool @('.exe')
    if ([IO.Path]::GetFileName($toolPath) -ine 'signtool.exe' -or $candidatePath -ieq $toolPath) { throw 'Explicit trusted SDK SignTool required' }
    # Hold read-sharing handles through both native verifications and final digest.
    # No code signing keys or trust-store modifications are involved.
    $candidateHandle = [IO.File]::Open($candidatePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $toolHandle = [IO.File]::Open($toolPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ((Get-HeldStreamSha256 $candidateHandle) -cne $CandidateSha256) { throw 'Signed candidate SHA-256 mismatch' }
            if ((Get-HeldStreamSha256 $toolHandle) -cne $SdkSignToolSha256) { throw 'SDK SignTool SHA-256 mismatch' }
            $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $candidatePath
            $public = Assert-ReleaseSignatureObservation $signature $PublisherSha256
            # No /a or other catalog-search option. /all verifies each embedded signature,
            # /pa uses Authenticode trust policy, /tw refuses missing timestamp via warning.
            & $toolPath verify /pa /all /tw /q $candidatePath 2>&1 | Out-Null
            Assert-SignToolSuccess $LASTEXITCODE
            if ((Get-HeldStreamSha256 $candidateHandle) -cne $CandidateSha256 -or
                (Get-HeldStreamSha256 $toolHandle) -cne $SdkSignToolSha256 -or
                (Get-TrustedLocalLeaf $Candidate @('.exe','.msi')) -cne $candidatePath) {
                throw 'Verification input changed'
            }
            return [ordered]@{
                result = 'native-windows-authenticode-verification-pass'
                artifact_sha256 = $CandidateSha256
                artifact_type = [IO.Path]::GetExtension($candidatePath).ToLowerInvariant()
                signer_certificate_sha256 = $public.signer_certificate_sha256
                timestamp_certificate_sha256 = $public.timestamp_certificate_sha256
                signtool_sha256 = $SdkSignToolSha256
                checked_utc = [DateTimeOffset]::UtcNow.ToString('o')
                scope = 'exact signed bytes and Windows trust policy only; not installation, GPU, SLA or release approval'
            }
        } finally { $toolHandle.Dispose() }
    } finally { $candidateHandle.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-ReleaseSignatureVerification $Artifact $ArtifactSha256 $SignerCertificateSha256 $SignTool $SignToolSha256 | ConvertTo-Json -Compress
}
