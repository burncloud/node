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
function Reject-Exact([scriptblock]$Action,[string]$Expected) {
    $actual=''
    try { & $Action | Out-Null } catch { $actual=$_.Exception.Message }
    Need ($actual -ceq $Expected) "Expected exact controlled refusal: $Expected"
}
$source='1'*40; $run='12345'; $s='a'*64; $r='b'*64; $u='c'*64; $sdk='d'*64; $ss='e'*64; $rs='f'*64; $us='0'*64
$plan=New-ReleaseSet '0.3.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk
Need ($plan.expected_roles.Count -eq 3 -and $plan.expected_roles.setup.sha256 -ceq $s -and $plan.expected_roles.runtime.signer_certificate_sha256 -ceq $rs -and $plan.expected_roles.uninstaller.signer_certificate_sha256 -ceq $us) 'Separate role pins and rotating certificates'
Reject { New-ReleaseSet '0.65536.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk }
Reject { New-ReleaseSet '99999999999999999999.3.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk }
Need ((New-ReleaseSet '65535.0.2' $source $run $s 10 $ss $r 20 $rs $u 30 $us $sdk).version -ceq '65535.0.2') 'Windows version bounds'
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
# A pure projection is intentionally covered by synthetic receipts in memory.
# No native signature or actual approved publication is asserted by this fixture.
$fakeRoles=[ordered]@{}
foreach($role in $plan.expected_roles.Keys) {
    $pin=$plan.expected_roles[$role]
    $observation=[ordered]@{result='native-windows-authenticode-verification-pass';artifact_type='.exe';artifact_sha256=$pin.sha256;signer_certificate_sha256=$pin.signer_certificate_sha256;signtool_sha256=$sdk;timestamp_certificate_sha256=('2'*64);checked_utc=[DateTimeOffset]::UtcNow.ToString('o')}
    $fakeRoles[$role]=Confirm-RoleObservation $pin $observation $sdk $pin.bytes
}
$allFake=[ordered]@{installed_slot_checked=$true;schema=1;result='three-exact-signatures-pass';stage='AllThree';asserted_version=$plan.version;asserted_source_sha=$source;asserted_ci_run_id=$run;signtool_sha256=$sdk;expected_roles=$plan.expected_roles;verified_roles=$fakeRoles;scope='synthetic no approval'}
# Pure synthetic path/registry assertions; no real registry key is created.
$slot='C:\Users\Fixture Owner\AppData\Local\BurnCloud-Node\versions\0.3.2'
$runtimeLeaf="$slot\burncloud.exe";$uninstallLeaf="$slot\Uninstall.exe"
$metadata=[ordered]@{InstallLocation=$slot;DisplayVersion='0.3.2';DisplayName='BurnCloud Node 0.3.2';Publisher='BurnCloud';UninstallString=('"'+$uninstallLeaf+'"');NoModify=1;NoRepair=1}
Assert-InstalledSlotMetadata '0.3.2' $slot $runtimeLeaf $uninstallLeaf $metadata
Need $true 'Exact ordinary per-user version slot and uninstall registration'
Reject { Assert-InstalledSlotMetadata '0.3.2' $slot ($runtimeLeaf.Replace('0.3.2','0.3.1')) $uninstallLeaf $metadata }
Reject { Assert-InstalledSlotMetadata '0.3.2' $slot $runtimeLeaf ($uninstallLeaf.Replace('0.3.2','0.3.1')) $metadata }
Reject { Assert-InstalledSlotMetadata '0.3.2' $slot $runtimeLeaf $uninstallLeaf $null }
foreach($field in @($metadata.Keys)) {
    $original=$metadata[$field];$metadata[$field]='incorrect'
    Reject { Assert-InstalledSlotMetadata '0.3.2' $slot $runtimeLeaf $uninstallLeaf $metadata }
    $metadata[$field]=$original
}
$allFake.installed_slot_checked=$false
Reject { New-ConsoleReleaseHandoff $plan $allFake 'BurnCloud-Node-Setup-0.3.2.exe' 'Fixture' }
$allFake.installed_slot_checked=$true
$name='BurnCloud-Node-Setup-0.3.2.exe'
$handoff=New-ConsoleReleaseHandoff $plan $allFake $name 'Fixture Publisher'
Need ($handoff.result -ceq 'console-release-handoff-prepared-not-approved' -and $handoff.record.Count -eq 4 -and $handoff.record.version -ceq '0.3.2' -and $handoff.record.bytes -eq 10 -and $handoff.record.sha256 -ceq $s -and $handoff.record.publisher -ceq 'Fixture Publisher' -and $handoff.relative_path -ceq "/downloads/node/$name") 'Exact public Console projection from synthetic Setup role only, not approval'
foreach($invalidPublisher in @('',' ',' Fixture','Fixture ',"Fixture`nName",(([string][char]0x5B57)*86),('a'*257))) { Reject { New-ConsoleReleaseHandoff $plan $allFake $name $invalidPublisher } }
foreach($badName in @('Setup.exe','BurnCloud-Node-Setup-0.3.1.exe','BurnCloud-Node-Setup-0.3.2.exe.zip','BurnCloud-Node-Setup-0.3.2.exe?bad')) { Reject { New-ConsoleReleaseHandoff $plan $allFake $badName 'Fixture' } }
foreach($key in @('result','stage','asserted_version','asserted_source_sha','asserted_ci_run_id','signtool_sha256')) {
    $old=$allFake[$key];$allFake[$key]='wrong';Reject { New-ConsoleReleaseHandoff $plan $allFake $name 'Fixture' };$allFake[$key]=$old
}
foreach($role in @('setup','runtime','uninstaller')) {
    foreach($field in @('role','result','sha256','bytes','signer_certificate_sha256','timestamp_certificate_sha256','checked_utc')) {
        $old=$fakeRoles[$role][$field];$fakeRoles[$role][$field]='wrong';Reject { New-ConsoleReleaseHandoff $plan $allFake $name 'Fixture' };$fakeRoles[$role][$field]=$old
    }
}
$old=$fakeRoles['uninstaller'];$fakeRoles.Remove('uninstaller');Reject { New-ConsoleReleaseHandoff $plan $allFake $name 'Fixture' };$fakeRoles['uninstaller']=$old
Need ((New-ConsoleReleaseHandoff $plan $allFake $name ('a'*256)).record.publisher.Length -eq 256) 'Publisher UTF-8 limit accepts exact 256 bytes'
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
        $different=Join-Path $root 'other-version'
        New-Item -ItemType Directory -Path $different | Out-Null
        $otherUninstall=Join-Path $different 'Uninstall.exe'
        [IO.File]::Copy($uninstallFile,$otherUninstall)
        Reject-Exact { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile $otherUninstall $sdkFile } 'Installed runtime and uninstaller must belong to the same version directory'
        Reject-Exact { Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile $uninstallFile $sdkFile $true } 'Files do not occupy the exact current-user version slot'
        Reject-Exact { Invoke-ReleaseSetVerification $nativePlan 'SetupOnly' $setupFile '' '' $sdkFile $true } 'Setup-only stage must not be confused with installed verification'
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
            Need ($pre.result -ceq 'setup-signature-preflight-pass' -and -not $pre.installed_slot_checked -and $pre.verified_roles.Count -eq 1 -and $pre.expected_roles.Count -eq 3) 'Setup-only result must never claim three role checks'
            $all=Invoke-ReleaseSetVerification $nativePlan 'AllThree' $setupFile $runtimeFile $uninstallFile $sdkFile
            Need ($all.result -ceq 'three-exact-signatures-pass' -and -not $all.installed_slot_checked -and $all.verified_roles.Count -eq 3 -and $all.verified_roles.runtime.signer_certificate_sha256 -ceq $rs -and $all.verified_roles.uninstaller.signer_certificate_sha256 -ceq $us) 'All three synthetic roles bound exactly'
            Need (-not (($all | ConvertTo-Json -Depth 10) -match [regex]::Escape($root))) 'Receipt must not include local file paths'
        }
    } finally { Remove-Item -LiteralPath $root -Recurse -Force }
} else {
    Reject { Invoke-ReleaseSetVerification $plan 'SetupOnly' 'unused' '' '' 'unused' }
}
Write-Output "PASS $script:checks signed release-set controls (synthetic receipts/native unsigned refusal; no BurnCloud signing or execution)."
