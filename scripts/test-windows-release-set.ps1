# Synthetic independent role pins, no real BurnCloud signing or publication.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'verify-windows-release-set.ps1')
$script:checks=0
function Need([bool]$Value,[string]$Message) { if (-not $Value) { throw $Message }; $script:checks++ }
function Reject([scriptblock]$Action) {
    $refused=$false
    try { & $Action | Out-Null } catch { $refused=$true }
    Need $refused 'Expected fail-closed refusal'
}
$source='1'*40; $run='12345'; $s='a'*64; $r='b'*64; $u='c'*64; $sdk='d'*64; $ss='e'*64; $rs='f'*64; $us='0'*64
$plan=New-ReleaseSet '0.3.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk
Need ($plan.expected_roles.Count -eq 3 -and $plan.expected_roles.setup.sha256 -ceq $s -and $plan.expected_roles.runtime.signer_certificate_sha256 -ceq $rs -and $plan.expected_roles.uninstaller.signer_certificate_sha256 -ceq $us) 'Separate role pins and rotating certificates'
Reject { New-ReleaseSet '0.03.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '0.3.2' ('1'*39) $run $s 10 $ss $r 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '0.3.2' $source '0' $s 10 $ss $r 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '0.3.2' $source $run $s 0 $ss $r 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '0.3.2' $source $run $s 10 $ss $s 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '0.3.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $u }
Reject { New-ReleaseSet '0.3.2' $source $run $s 10 $ss $r 20 $rs $u 30 ('X'*64) $sdk }
$receipt=[ordered]@{result='native-windows-authenticode-verification-pass';artifact_type='.exe';artifact_sha256=$s;signer_certificate_sha256=$ss;signtool_sha256=$sdk;timestamp_certificate_sha256=('2'*64);checked_utc=[DateTimeOffset]::UtcNow.ToString('o')}
$proof=Confirm-RoleObservation $plan.expected_roles.setup $receipt $sdk 10
Need ($proof.role -ceq 'setup' -and $proof.sha256 -ceq $s -and $proof.bytes -eq 10) 'Exact observation binding'
Reject { Confirm-RoleObservation $plan.expected_roles.runtime $receipt $sdk 10 }
Reject { Confirm-RoleObservation $plan.expected_roles.setup $receipt $sdk 11 }
foreach ($key in @('result','artifact_type','artifact_sha256','signer_certificate_sha256','signtool_sha256','timestamp_certificate_sha256','checked_utc')) {
    $old=$receipt[$key]; $receipt[$key]='invalid'
    Reject { Confirm-RoleObservation $plan.expected_roles.setup $receipt $sdk 10 }
    $receipt[$key]=$old
}
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $root=Join-Path ([IO.Path]::GetTempPath()) ('bc-release-set-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $setupFile=Join-Path $root 'Setup.exe'; $runtimeFile=Join-Path $root 'burncloud.exe'; $uninstallFile=Join-Path $root 'Uninstall.exe'
        [IO.File]::WriteAllBytes($setupFile,[Text.Encoding]::ASCII.GetBytes('MZ test setup'))
        [IO.File]::WriteAllBytes($runtimeFile,[Text.Encoding]::ASCII.GetBytes('MZ test runtime'))
        [IO.File]::WriteAllBytes($uninstallFile,[Text.Encoding]::ASCII.GetBytes('MZ test uninstall'))
        $sdkFile=Join-Path $root 'signtool.exe'
        [IO.File]::WriteAllBytes($sdkFile,[Text.Encoding]::ASCII.GetBytes('MZ inert test file; never execute'))
        $sdkPin=(Get-FileHash -LiteralPath $sdkFile -Algorithm SHA256).Hash.ToLowerInvariant()
        $pins=@($setupFile,$runtimeFile,$uninstallFile | ForEach-Object {(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()})
        $sizes=@($setupFile,$runtimeFile,$uninstallFile | ForEach-Object {(Get-Item -LiteralPath $_).Length})
        $nativePlan=New-ReleaseSet '0.3.2' $source $run $pins[0] $sizes[0] $ss $pins[1] $sizes[1] $rs $pins[2] $sizes[2] $us $sdkPin
        Reject { Invoke-ReleaseSetVerification $nativePlan 'SetupOnly' $setupFile $runtimeFile '' $sdkFile }
        Reject { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile '' $sdkFile }
        Reject { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $setupFile $uninstallFile $sdkFile }
        Reject { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $uninstallFile $runtimeFile $sdkFile }
        Reject { Invoke-ReleaseSetVerification $nativePlan 'SetupOnly' $setupFile '' '' $sdkFile }
        # Unsigned true negative: signature check rejects before the inert SDK fixture can run.
        $actual=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $setupFile
        Need ($actual.Status -ne 'Valid') 'Unsigned fixture is not valid'
        Reject { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile $uninstallFile $sdkFile }
        # Synthetic signature observations only: exercise the real native role
        # paths, held-byte verification, and receipt assembly without signing.
        & {
            function Invoke-ReleaseSignatureVerification($File,$Hash,$Signer,$Tool,$ToolSha) {
                return [ordered]@{result='native-windows-authenticode-verification-pass';artifact_type='.exe';artifact_sha256=$Hash;signer_certificate_sha256=$Signer;signtool_sha256=$ToolSha;timestamp_certificate_sha256=('2'*64);checked_utc=[DateTimeOffset]::UtcNow.ToString('o')}
            }
            $pre=Invoke-ReleaseSetVerification $nativePlan 'SetupOnly' $setupFile '' '' $sdkFile
            Need ($pre.result -ceq 'setup-signature-preflight-pass' -and $pre.verified_roles.Count -eq 1 -and $pre.expected_roles.Count -eq 3) 'Setup-only result must never claim three role checks'
            $all=Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile $uninstallFile $sdkFile
            Need ($all.result -ceq 'three-exact-signatures-pass' -and $all.verified_roles.Count -eq 3 -and $all.verified_roles.runtime.signer_certificate_sha256 -ceq $rs -and $all.verified_roles.uninstaller.signer_certificate_sha256 -ceq $us) 'All three synthetic roles bound exactly'
            Need (-not (($all | ConvertTo-Json -Depth 10) -match [regex]::Escape($root))) 'Receipt must not include local file paths'
        }
    } finally { Remove-Item -LiteralPath $root -Recurse -Force }
} else {
    Reject { Invoke-ReleaseSetVerification $plan 'SetupOnly' 'unused' '' '' 'unused' }
}
Write-Output "PASS $script:checks signed release-set controls (synthetic receipts/native unsigned refusal; no BurnCloud signing or execution)."
