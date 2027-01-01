# Read-only acceptance of independently pinned signed NSIS release files.
# No installation, signing, publishing, or trust-store modification.
[CmdletBinding()]
param(
    [ValidateSet('SetupOnly','AllThree')][string]$Mode = 'SetupOnly',
    [string]$Version, [string]$SourceSha, [string]$CiRunId,
    [string]$Setup, [string]$SetupSha256, [long]$SetupBytes, [string]$SetupSignerSha256,
    [string]$Runtime, [string]$RuntimeSha256, [long]$RuntimeBytes, [string]$RuntimeSignerSha256,
    [string]$Uninstaller, [string]$UninstallerSha256, [long]$UninstallerBytes, [string]$UninstallerSignerSha256,
    [string]$SdkSignTool, [string]$SdkSignToolSha256,
    # Optional public display name from the independently approved signing
    # record, not an identity derived from the candidate or Registry metadata.
    [string]$ConsolePublisher,
    [switch]$RequireInstalledSlot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'verify-windows-release-signature.ps1')

function New-ReleaseRole([string]$Role,[string]$Sha,[long]$Bytes,[string]$Signer) {
    Assert-ReleaseHex $Sha
    Assert-ReleaseHex $Signer
    if ($Bytes -le 0) { throw 'Exact positive signed file size required' }
    return [ordered]@{ role=$Role; sha256=$Sha; bytes=$Bytes; signer_certificate_sha256=$Signer }
}

function New-ReleaseSet([string]$ReleaseVersion,[string]$Source,[string]$Run,
        [string]$SetupHash,[long]$SetupSize,[string]$SetupSigner,
        [string]$RuntimeHash,[long]$RuntimeSize,[string]$RuntimeSigner,
        [string]$UninstallHash,[long]$UninstallSize,[string]$UninstallSigner,
        [string]$SdkHash) {
    if ($ReleaseVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $Source -cnotmatch '^[0-9a-f]{40}$' -or $Run -cnotmatch '^[1-9][0-9]{0,19}$') {
        throw 'Exact frozen version, source and CI run expected'
    }
    foreach ($part in $ReleaseVersion.Split('.')) {
        if ($part.Length -gt 5 -or [int]$part -gt 65535) { throw 'Version exceeds Windows version resource bounds' }
    }
    Assert-ReleaseHex $SdkHash
    $roles = [ordered]@{
        setup=(New-ReleaseRole 'setup' $SetupHash $SetupSize $SetupSigner)
        runtime=(New-ReleaseRole 'runtime' $RuntimeHash $RuntimeSize $RuntimeSigner)
        uninstaller=(New-ReleaseRole 'uninstaller' $UninstallHash $UninstallSize $UninstallSigner)
    }
    if (@($SetupHash,$RuntimeHash,$UninstallHash,$SdkHash | Select-Object -Unique).Count -ne 4) {
        throw 'Distinct signed role and SDK executable identities required'
    }
    return [ordered]@{schema=1; version=$ReleaseVersion; source_sha=$Source; ci_run_id=$Run; signtool_sha256=$SdkHash; expected_roles=$roles}
}

function Confirm-RoleObservation($Expected,$Observation,[string]$SdkHash,[long]$ObservedBytes) {
    if ($null -eq $Observation -or $Observation.result -cne 'native-windows-authenticode-verification-pass' -or
        $Observation.artifact_type -cne '.exe' -or $Observation.artifact_sha256 -cne $Expected.sha256 -or
        $Observation.signer_certificate_sha256 -cne $Expected.signer_certificate_sha256 -or
        $Observation.signtool_sha256 -cne $SdkHash -or $ObservedBytes -ne $Expected.bytes) {
        throw 'Native signature receipt did not match independent role pins'
    }
    Assert-ReleaseHex $Observation.timestamp_certificate_sha256
    $checked = [DateTimeOffset]::ParseExact($Observation.checked_utc,'o',[Globalization.CultureInfo]::InvariantCulture)
    if ($checked.Offset -ne [TimeSpan]::Zero) { throw 'Expected UTC native signature observation' }
    return [ordered]@{
        role=$Expected.role; result=$Observation.result; sha256=$Expected.sha256; bytes=$ObservedBytes
        signer_certificate_sha256=$Expected.signer_certificate_sha256
        timestamp_certificate_sha256=$Observation.timestamp_certificate_sha256
        checked_utc=$Observation.checked_utc
    }
}

# Validate the ordinary user's concrete version slot, not merely a pair of
# otherwise valid signed files copied from different installations. The
# registry fields are assertions about the current local install, not an
# independent release authorization or proof of install chronology.
function Assert-InstalledSlotMetadata([string]$ReleaseVersion,[string]$ExpectedDirectory,
        [string]$RuntimePath,[string]$UninstallPath,$Metadata) {
    $expectedRuntime="$ExpectedDirectory\burncloud.exe"
    $expectedUninstall="$ExpectedDirectory\Uninstall.exe"
    if ($RuntimePath -ine $expectedRuntime -or $UninstallPath -ine $expectedUninstall -or
        $null -eq $Metadata -or
        $Metadata.InstallLocation -ine $ExpectedDirectory -or
        $Metadata.DisplayVersion -cne $ReleaseVersion -or
        $Metadata.DisplayName -cne "BurnCloud Node $ReleaseVersion" -or
        $Metadata.Publisher -cne 'BurnCloud' -or
        $Metadata.UninstallString -ine ('"'+$expectedUninstall+'"') -or
        $Metadata.NoModify -ne 1 -or $Metadata.NoRepair -ne 1) {
        throw 'Installed release slot or per-user uninstall registration mismatch'
    }
}

function Confirm-CurrentInstalledSlot($Plan,$Paths) {
    $local=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    if ([string]::IsNullOrEmpty($local)) { throw 'Ordinary user LocalApplicationData unavailable' }
    $directory=[IO.Path]::Combine($local,'BurnCloud-Node','versions',[string]$Plan.version)
    if ($Paths.runtime -ine [IO.Path]::Combine($directory,'burncloud.exe') -or
        $Paths.uninstaller -ine [IO.Path]::Combine($directory,'Uninstall.exe')) {
        throw 'Files do not occupy the exact current-user version slot'
    }
    # Read only this exact version's ordinary-user registration, never enumerate
    # unrelated registry keys, never expand arbitrary registry strings.
    $hive=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $entry=$hive.OpenSubKey("Software\Microsoft\Windows\CurrentVersion\Uninstall\BurnCloud-Node-$($Plan.version)",$false)
        if ($null -eq $entry) { throw 'Exact per-user release registration missing' }
        try {
            $metadata=[ordered]@{}
            foreach ($name in @('InstallLocation','DisplayVersion','DisplayName','Publisher','UninstallString','NoModify','NoRepair')) {
                $kind=$(if ($name -in @('NoModify','NoRepair')) { [Microsoft.Win32.RegistryValueKind]::DWord } else { [Microsoft.Win32.RegistryValueKind]::String })
                if ($entry.GetValueKind($name) -ne $kind) { throw 'Unexpected release registration value type' }
                $metadata[$name]=$entry.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
            Assert-InstalledSlotMetadata $Plan.version $directory $Paths.runtime $Paths.uninstaller $metadata
        } finally { $entry.Dispose() }
    } finally { $hive.Dispose() }
}

function Invoke-ReleaseSetVerification($Plan,[string]$Stage,[string]$SetupPath,
        [string]$RuntimePath,[string]$UninstallerPath,[string]$SdkPath,[bool]$CheckInstalledSlot=$false) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Native Windows verification host required' }
    if ($Stage -ceq 'SetupOnly') {
        if ($RuntimePath -or $UninstallerPath -or $CheckInstalledSlot) { throw 'Setup-only stage must not be confused with installed verification' }
        $paths = [ordered]@{setup=$SetupPath}
    } elseif ($Stage -ceq 'AllThree') {
        if (-not $RuntimePath -or -not $UninstallerPath) { throw 'All three role paths required' }
        $paths = [ordered]@{setup=$SetupPath;runtime=$RuntimePath;uninstaller=$UninstallerPath}
    } else { throw 'Unknown verification stage' }
    $held = [ordered]@{}
    $resolved = [ordered]@{}
    $observed = [ordered]@{}
    try {
        $sdk = Get-TrustedLocalLeaf $SdkPath @('.exe')
        if ([IO.Path]::GetFileName($sdk) -ine 'signtool.exe') { throw 'Explicit trusted SDK SignTool required' }
        $sdkHandle = [IO.File]::Open($sdk,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ((Get-HeldStreamSha256 $sdkHandle) -cne $Plan.signtool_sha256) { throw 'SDK SignTool SHA-256 mismatch' }
            foreach ($role in $paths.Keys) {
                $leaf = Get-TrustedLocalLeaf $paths[$role] @('.exe')
                if ($leaf -ieq $sdk -or @($resolved.Values) -icontains $leaf) { throw 'Distinct local role paths required' }
                if (($role -eq 'runtime' -and [IO.Path]::GetFileName($leaf) -ine 'burncloud.exe') -or
                    ($role -eq 'uninstaller' -and [IO.Path]::GetFileName($leaf) -ine 'Uninstall.exe')) {
                    throw 'Incorrect installed role filename'
                }
                $resolved[$role]=$leaf
                $held[$role]=[IO.File]::Open($leaf,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                $pin=$Plan.expected_roles[$role]
                if ($held[$role].Length -ne $pin.bytes -or (Get-HeldStreamSha256 $held[$role]) -cne $pin.sha256) {
                    throw 'Signed role bytes did not match independent pins'
                }
            }
            if ($Stage -ceq 'AllThree') {
                if ([IO.Path]::GetDirectoryName($resolved.runtime) -ine [IO.Path]::GetDirectoryName($resolved.uninstaller)) {
                    throw 'Installed runtime and uninstaller must belong to the same version directory'
                }
                if ($CheckInstalledSlot) { Confirm-CurrentInstalledSlot $Plan $resolved }
            }
            foreach ($role in $paths.Keys) {
                $pin=$Plan.expected_roles[$role]
                $receipt=Invoke-ReleaseSignatureVerification $resolved[$role] $pin.sha256 $pin.signer_certificate_sha256 $sdk $Plan.signtool_sha256
                $observed[$role]=Confirm-RoleObservation $pin $receipt $Plan.signtool_sha256 $held[$role].Length
            }
            # Ensure every originally pinned file is still identical at the end.
            foreach ($role in $paths.Keys) {
                if ((Get-TrustedLocalLeaf $paths[$role] @('.exe')) -ine $resolved[$role] -or
                    (Get-HeldStreamSha256 $held[$role]) -cne $Plan.expected_roles[$role].sha256) {
                    throw 'Release role changed during verification'
                }
            }
            if ((Get-HeldStreamSha256 $sdkHandle) -cne $Plan.signtool_sha256 -or
                (Get-TrustedLocalLeaf $SdkPath @('.exe')) -ine $sdk) { throw 'SDK changed during verification' }
            if ($CheckInstalledSlot) { Confirm-CurrentInstalledSlot $Plan $resolved }
        } finally { $sdkHandle.Dispose() }
    } finally { foreach ($handle in $held.Values) { $handle.Dispose() } }
    return [ordered]@{
        schema=1; result= $(if ($Stage -ceq 'SetupOnly') {'setup-signature-preflight-pass'} else {'three-exact-signatures-pass'})
        stage=$Stage; asserted_version=$Plan.version; asserted_source_sha=$Plan.source_sha; asserted_ci_run_id=$Plan.ci_run_id
        signtool_sha256=$Plan.signtool_sha256; expected_roles=$Plan.expected_roles; verified_roles=$observed
        installed_slot_checked=$CheckInstalledSlot
        scope='exact local signed bytes and Windows trust policy only; source/run identity asserted separately; no installation chronology, runtime, GPU, SLA or publication proof'
    }
}

# Pure projection of the verified three-role result. The public CLI never
# accepts an input receipt: native verification must run in this invocation.
# Synthetic direct calls only exercise projection rules; they are not proof
# of a signer, official release approval, or Console activation.
function New-ConsoleReleaseHandoff($Plan,$Receipt,[string]$SetupName,[string]$Publisher) {
    $version=[string]$Plan.version
    if ($version -cnotmatch '^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})$' -or
        $SetupName -cne "BurnCloud-Node-Setup-$version.exe" -or
        [string]::IsNullOrEmpty($Publisher) -or $Publisher.Trim() -cne $Publisher -or
        [Text.Encoding]::UTF8.GetByteCount($Publisher) -gt 256 -or
        $Publisher -match '[\p{Cc}]') { throw 'Exact Console release version, Setup filename and independently approved public publisher required' }
    if ($null -eq $Receipt -or $Receipt.schema -ne 1 -or $Receipt.result -cne 'three-exact-signatures-pass' -or
        $Receipt.stage -cne 'AllThree' -or $Receipt.installed_slot_checked -isnot [bool] -or $Receipt.installed_slot_checked -ne $true -or $Receipt.asserted_version -cne $version -or
        $Receipt.asserted_source_sha -cne $Plan.source_sha -or $Receipt.asserted_ci_run_id -cne $Plan.ci_run_id -or
        $Receipt.signtool_sha256 -cne $Plan.signtool_sha256 -or
        $Receipt.expected_roles.Count -ne 3 -or $Receipt.verified_roles.Count -ne 3) {
        throw 'Complete native three-role verification required before handoff projection'
    }
    foreach ($role in @('setup','runtime','uninstaller')) {
        $pin=$Plan.expected_roles[$role];$declared=$Receipt.expected_roles[$role];$actual=$Receipt.verified_roles[$role]
        if ($null -eq $pin -or $null -eq $declared -or $null -eq $actual -or
            $pin.role -cne $role -or $declared.role -cne $role -or $actual.role -cne $role -or
            $actual.result -cne 'native-windows-authenticode-verification-pass' -or
            $declared.sha256 -cne $pin.sha256 -or $actual.sha256 -cne $pin.sha256 -or
            $declared.bytes -ne $pin.bytes -or $actual.bytes -ne $pin.bytes -or
            $declared.signer_certificate_sha256 -cne $pin.signer_certificate_sha256 -or
            $actual.signer_certificate_sha256 -cne $pin.signer_certificate_sha256) {
            throw 'Three-role evidence differs from independent release pins'
        }
        Assert-ReleaseHex $actual.timestamp_certificate_sha256
        $checked=[DateTimeOffset]::ParseExact($actual.checked_utc,'o',[Globalization.CultureInfo]::InvariantCulture)
        if ($checked.Offset -ne [TimeSpan]::Zero) { throw 'Expected UTC native signature observation' }
    }
    $setup=$Plan.expected_roles.setup
    return [ordered]@{schema=1;result='console-release-handoff-prepared-not-approved';
        record=[ordered]@{version=$version;bytes=$setup.bytes;sha256=$setup.sha256;publisher=$Publisher};
        relative_path="/downloads/node/$SetupName";native_verification=$Receipt;
        scope='candidate projection only; publisher display name asserted by operator from independent approval record; no site activation, release approval, installation chronology, runtime or GPU proof'}
}

if ($MyInvocation.InvocationName -ne '.') {
    $plan=New-ReleaseSet $Version $SourceSha $CiRunId $SetupSha256 $SetupBytes $SetupSignerSha256 $RuntimeSha256 $RuntimeBytes $RuntimeSignerSha256 $UninstallerSha256 $UninstallerBytes $UninstallerSignerSha256 $SdkSignToolSha256
    if ($PSBoundParameters.ContainsKey('ConsolePublisher') -and ($Mode -cne 'AllThree' -or -not $RequireInstalledSlot -or [string]::IsNullOrEmpty($ConsolePublisher))) {
        throw 'Console handoff requires complete native three-role and installed-slot verification and independently approved public publisher'
    }
    $verified=Invoke-ReleaseSetVerification $plan $Mode $Setup $Runtime $Uninstaller $SdkSignTool ([bool]$RequireInstalledSlot)
    if ($PSBoundParameters.ContainsKey('ConsolePublisher')) {
        New-ConsoleReleaseHandoff $plan $verified ([IO.Path]::GetFileName($Setup)) $ConsolePublisher | ConvertTo-Json -Depth 12 -Compress
    } else {
        $verified | ConvertTo-Json -Depth 10 -Compress
    }
}
