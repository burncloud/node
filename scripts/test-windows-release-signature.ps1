# Test-only public synthetic signature controls and real native unsigned refusal.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'verify-windows-release-signature.ps1')
function Need($Value, [string]$Message) { if (-not $Value) { throw $Message } }
function Reject([scriptblock]$Action) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Expected fail-closed refusal' }
}
$bytes = [Text.Encoding]::UTF8.GetBytes('synthetic public signer')
$stamp = [Text.Encoding]::UTF8.GetBytes('synthetic public timestamp')
$pin = Get-BytesSha256 $bytes
$fake = [pscustomobject]@{ Status = 'Valid'; SignatureType = 'Authenticode';
    SignerCertificate = [pscustomobject]@{RawData=$bytes}; TimeStamperCertificate=[pscustomobject]@{RawData=$stamp} }
$good = Assert-ReleaseSignatureObservation $fake $pin
Need ($good.signer_certificate_sha256 -ceq $pin -and $good.timestamp_certificate_sha256 -ceq (Get-BytesSha256 $stamp)) 'Synthetic positive failed'
foreach ($status in @('NotSigned','NotTrusted','HashMismatch','UnknownError')) {
    $fake.Status=$status; Reject { Assert-ReleaseSignatureObservation $fake $pin }
}
$fake.Status='Valid'; $fake.SignatureType='Catalog'; Reject { Assert-ReleaseSignatureObservation $fake $pin }
$fake.SignatureType='Authenticode'; $fake.TimeStamperCertificate=$null; Reject { Assert-ReleaseSignatureObservation $fake $pin }
$fake.TimeStamperCertificate=[pscustomobject]@{RawData=$stamp}; $fake.SignerCertificate=$null; Reject { Assert-ReleaseSignatureObservation $fake $pin }
$fake.SignerCertificate=[pscustomobject]@{RawData=$bytes}; Reject { Assert-ReleaseSignatureObservation $fake ('0'*64) }
Reject { Assert-ReleaseSignatureObservation $fake ('F'*64) }
Assert-SignToolSuccess 0; Reject { Assert-SignToolSuccess 1 }; Reject { Assert-SignToolSuccess 2 }
$memory = [IO.MemoryStream]::new($bytes)
try { Need ((Get-HeldStreamSha256 $memory) -ceq $pin -and $memory.Position -eq 0) 'Held stream hash/reset differs' }
finally { $memory.Dispose() }
Write-Output 'PASS synthetic publisher, timestamp, catalog, hash and SignTool warning gates; no actual signed release.'
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $root = Join-Path ([IO.Path]::GetTempPath()) ('bc-signature-control-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $unsigned = Join-Path $root 'unsigned-synthetic.exe'
        [IO.File]::WriteAllBytes($unsigned,[Text.Encoding]::ASCII.GetBytes('MZ unsigned synthetic, never execute'))
        Reject { $real = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $unsigned; Assert-ReleaseSignatureObservation $real $pin }
        Need ((Get-TrustedLocalLeaf $unsigned @('.exe')) -ieq $unsigned) 'Native local path denied'
        Reject { Get-TrustedLocalLeaf ($unsigned+':fake') @('.exe') }
        $held = [IO.File]::Open($unsigned,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { Reject { $other=[IO.File]::Open($unsigned,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite); $other.Dispose() } }
        finally { $held.Dispose() }
        Write-Output 'PASS native Windows actual unsigned refusal and held-file write exclusion; no signer key or product execution.'
        # On the disposable hosted VM only, verify a known installed vendor-signed
        # file's exact copy, not BurnCloud. The test-only pins come from the trusted
        # installed sources, never from the candidate copy or an external download.
        if ($env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:GITHUB_REPOSITORY -eq 'burncloud/node') {
            $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
            $sdk = Get-ChildItem -LiteralPath $sdkRoot -Directory | Where-Object { $_.Name -match '^10\.0\.[0-9]+\.[0-9]+$' } |
                Sort-Object { [Version]$_.Name } -Descending | ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
            if (-not $sdk) { throw 'Installed hosted SDK SignTool fixture unavailable' }
            $sdkSha = (Get-FileHash -LiteralPath $sdk -Algorithm SHA256).Hash.ToLowerInvariant()
            $known = @(
                @{file=(Join-Path $env:ProgramFiles 'Google/Chrome/Application/chrome.exe');publisher='Google LLC'},
                @{file=(Join-Path ${env:ProgramFiles(x86)} 'Microsoft/Edge/Application/msedge.exe');publisher='Microsoft Corporation'},
                @{file=(Join-Path $env:ProgramFiles 'Microsoft/Edge/Application/msedge.exe');publisher='Microsoft Corporation'}
            )
            $fixture = $null
            foreach ($item in $known) {
                if (-not (Test-Path -LiteralPath $item.file -PathType Leaf)) { continue }
                $vendor = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $item.file
                if ($vendor.Status -eq 'Valid' -and $vendor.SignatureType -eq 'Authenticode' -and
                    $null -ne $vendor.TimeStamperCertificate -and $null -ne $vendor.SignerCertificate -and
                    $vendor.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -eq $item.publisher) {
                    $fixture = $item; $fixturePin = Get-BytesSha256 $vendor.SignerCertificate.RawData; break
                }
            }
            if ($null -eq $fixture) { throw 'Known vendor embedded timestamped signature fixture unavailable' }
            $fixtureSha = (Get-FileHash -LiteralPath $fixture.file -Algorithm SHA256).Hash.ToLowerInvariant()
            $clone = Join-Path $root 'vendor-copy.exe'
            Copy-Item -LiteralPath $fixture.file -Destination $clone
            $receipt = Invoke-ReleaseSignatureVerification $clone $fixtureSha $fixturePin $sdk $sdkSha
            Need ($receipt.result -ceq 'native-windows-authenticode-verification-pass' -and $receipt.artifact_sha256 -ceq $fixtureSha) 'Actual vendor fixture verification failed'
            # Actual wrapper entry point, setup-only, on the same trusted vendor
            # fixture copy. Other role pins are synthetic and must NOT be marked observed.
            $setJson = & (Join-Path $PSScriptRoot 'verify-windows-release-set.ps1') -Mode SetupOnly -Version '0.3.2' -SourceSha ('1'*40) -CiRunId '1' -Setup $clone -SetupSha256 $fixtureSha -SetupBytes (Get-Item -LiteralPath $clone).Length -SetupSignerSha256 $fixturePin -RuntimeSha256 ('a'*64) -RuntimeBytes 1 -RuntimeSignerSha256 ('b'*64) -UninstallerSha256 ('c'*64) -UninstallerBytes 1 -UninstallerSignerSha256 ('d'*64) -SdkSignTool $sdk -SdkSignToolSha256 $sdkSha
            $setReceipt = $setJson | ConvertFrom-Json
            Need ($setReceipt.result -ceq 'setup-signature-preflight-pass' -and $setReceipt.verified_roles.setup.sha256 -ceq $fixtureSha -and @($setReceipt.verified_roles.PSObject.Properties).Count -eq 1) 'Actual vendor setup-only release-set entry point failed'

            Reject { Invoke-ReleaseSignatureVerification $clone ('0'*64) $fixturePin $sdk $sdkSha }
            Reject { Invoke-ReleaseSignatureVerification $clone $fixtureSha ('0'*64) $sdk $sdkSha }
            Reject { Invoke-ReleaseSignatureVerification $clone $fixtureSha $fixturePin $sdk ('0'*64) }
            # Only an owned test copy is changed; release pin remains the original.
            $tamper = [IO.File]::Open($clone,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $tamper.Position = 0; $tamper.WriteByte(0); $tamper.Flush() } finally { $tamper.Dispose() }
            Reject { Invoke-ReleaseSignatureVerification $clone $fixtureSha $fixturePin $sdk $sdkSha }
            $badSha = (Get-FileHash -LiteralPath $clone -Algorithm SHA256).Hash.ToLowerInvariant()
            Reject { Invoke-ReleaseSignatureVerification $clone $badSha $fixturePin $sdk $sdkSha }
            Write-Output 'PASS real installed vendor signature fixture, wrong candidate/publisher/tool pins, and modified copy refusal; not a BurnCloud signature.'
        }
    } finally { Remove-Item -LiteralPath $root -Recurse -Force }
} else {
    Reject { Invoke-ReleaseSignatureVerification 'unused' $pin $pin 'unused' $pin }
    Write-Output 'PASS native-only verification gate on non-Windows host.'
}
