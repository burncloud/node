# Synthetic controls only. No browser, network, real signature or release.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'verify-windows-clean-download.ps1')
$script:checks=0
function Need([bool]$Ok,[string]$Message) {if (-not $Ok) {throw $Message};$script:checks++}
function Reject([scriptblock]$Action) {
    $refused=$false
    try { & $Action | Out-Null } catch {$refused=$true}
    Need $refused 'Expected fail-closed refusal'
}
$source='1'*40;$sha='a'*64;$signer='b'*64;$sdk='c'*64
$url='https://example.invalid/releases/Setup-0.3.2.exe'
$plan=New-DownloadPlan '0.3.2' $source '12345' $url 'Setup-0.3.2.exe' $sha 100 $signer
Need ($plan.approved_url_sha256 -ceq (Get-BytesSha256 ([Text.Encoding]::UTF8.GetBytes($url))) -and $plan.setup_bytes -eq 100) 'Exact URL and size pin'
foreach ($bad in @('http://example.invalid/setup.exe','https://example.invalid/setup.exe?x=1','https://user@example.invalid/setup.exe','https://example.invalid/setup.exe#x','https://127.0.0.1/setup.exe','https://localhost/setup.exe','https://example.invalid/','https://example.invalid/a b.exe')) {
    Reject {New-DownloadPlan '0.3.2' $source '12345' $bad 'Setup.exe' $sha 100 $signer}
}
foreach ($bad in @('../Setup.exe','C:\Setup.exe','NUL.exe','Setup.exe:stream','Setup..exe','Setup.zip')) {
    Reject {New-DownloadPlan '0.3.2' $source '12345' $url $bad $sha 100 $signer}
}
Reject {New-DownloadPlan '0.03.2' $source '12345' $url 'Setup.exe' $sha 100 $signer}
Reject {New-DownloadPlan '0.3.2' $source '0' $url 'Setup.exe' $sha 100 $signer}
Reject {New-DownloadPlan '0.3.2' $source '12345' $url 'Setup.exe' $sha (12MB+1) $signer}
Reject {New-DownloadPlan '0.3.2' $source '12345' $url 'Setup.exe' $sha 100 $sha}
$saved=$plan | ConvertTo-Json | ConvertFrom-Json
Assert-DownloadPlan $plan $saved
Need ($true) 'Exact plan observation accepted'
foreach ($k in @('setup_sha256','approved_url_sha256','setup_bytes','source_sha','version')) {
    $old=$saved.$k;$saved.$k='changed';Reject {Assert-DownloadPlan $plan $saved};$saved.$k=$old
}
$start=[DateTimeOffset]::UtcNow.AddMinutes(-1)
Need ((Get-DownloadElapsed $start $start.AddSeconds(20) $start.AddSeconds(2)) -eq 20) 'Elapsed observation'
Reject {Get-DownloadElapsed $start $start.AddSeconds(20) $start.AddSeconds(-20)}
Reject {Get-DownloadElapsed $start $start.AddSeconds(-1) $start}
Reject {Get-DownloadElapsed $start $start.AddHours(2) $start}
Reject {Get-DownloadElapsed $start $start.AddSeconds(20) $start.AddSeconds(30)}
$root=Join-Path ([IO.Path]::GetTempPath()) ('burncloud-clean-download-control-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null
try {
    $f=Join-Path $root 'prepare.json'
    $h=Write-NewDownloadRecord $f ([ordered]@{synthetic=$true})
    Need ($h -ceq (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()) 'Durable create-only hash'
    Reject {Write-NewDownloadRecord $f ([ordered]@{synthetic=$false})}
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        # Stub only the ordinary-account check: CI identity is not user proof.
        & {
            function Assert-OrdinaryNativeSession {}
            $p=Prepare-CleanDownload $plan $root
            Need ($p.result -ceq 'prepared-not-a-pass' -and @(Get-ChildItem -LiteralPath $p.download_directory -Force).Count -eq 0) 'Real isolated empty preparation'
            Reject {Check-CleanDownload $plan $p.attempt_directory $p.state_sha256 'unused' $sdk $false $true $true}
            Reject {Check-CleanDownload $plan $p.attempt_directory ('0'*64) 'unused' $sdk $true $true $true}
            Reject {Check-CleanDownload $plan $p.attempt_directory $p.state_sha256 'unused' $sdk $true $true $true}
            $fixture=Join-Path $p.download_directory $plan.setup_name
            [IO.File]::WriteAllBytes($fixture, (New-Object byte[] 100))
            Reject {Check-CleanDownload $plan $p.attempt_directory $p.state_sha256 'unused' $sdk $true $true $true}
            Need (-not (Test-Path -LiteralPath (Join-Path $p.attempt_directory 'download-observation.json'))) 'No false signed receipt'
            # Positive synthetic observation only: use inert bytes with real
            # local hash/length and synthetic zone marker, mock signer not real.
            $known=(Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
            $nativePlan=New-DownloadPlan '0.3.2' $source '12345' $url 'Setup-0.3.2.exe' $known 100 $signer
            $good=Prepare-CleanDownload $nativePlan $root
            $leaf=Join-Path $good.download_directory $nativePlan.setup_name
            [IO.File]::WriteAllBytes($leaf,(New-Object byte[] 100))
            Set-Content -LiteralPath $leaf -Stream Zone.Identifier -Value @('[ZoneTransfer]','ZoneId=3')
            function Invoke-ReleaseSignatureVerification($Candidate,$CandidateSha256,$PublisherSha256,$Tool,$ToolSha) {
                [ordered]@{result='native-windows-authenticode-verification-pass';artifact_sha256=$CandidateSha256;
                    artifact_type='.exe';signer_certificate_sha256=$PublisherSha256;signtool_sha256=$ToolSha;
                    timestamp_certificate_sha256=('d'*64);checked_utc=[DateTimeOffset]::UtcNow.ToString('o')}
            }
            $ok=Check-CleanDownload $nativePlan $good.attempt_directory $good.state_sha256 'inert SDK fixture' $sdk $true $true $true
            $reportPath=Join-Path $good.attempt_directory 'download-observation.json'
            $proof=Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            Need ($ok.report_sha256 -ceq (Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant() -and $proof.zone_stream_present -and $proof.empty_download_directory_prepared -and -not $proof.first_launch_proven -and -not $proof.smartscreen_proven) 'Synthetic signed download observation remains scoped'
            Need (-not ((Get-Content -LiteralPath $reportPath -Raw) -match [regex]::Escape($root))) 'No local path in observation'
            Reject {Check-CleanDownload $nativePlan $good.attempt_directory $good.state_sha256 'inert SDK fixture' $sdk $true $true $true}

        }
    } else {
        Reject {Prepare-CleanDownload $plan $root}
    }
} finally {Remove-Item -LiteralPath $root -Recurse -Force}
Write-Output "PASS $script:checks clean download controls (no actual network, signer, browser or launch)."
