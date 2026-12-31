# Native Windows clean-browser download preflight; no downloads, execution or trust changes.
[CmdletBinding()]
param(
    [ValidateSet('Prepare','Check')][string]$Mode='Prepare',
    [string]$Version,[string]$SourceSha,[string]$CiRunId,
    [string]$ApprovedUrl,[string]$SetupName,[string]$SetupSha256,[long]$SetupBytes,[string]$SetupSignerSha256,
    [string]$WorkParent,[string]$AttemptDirectory,[string]$StateSha256,
    [string]$SdkSignTool,[string]$SdkSignToolSha256,
    [switch]$OwnerConfirmedBrowserSave,[switch]$OwnerConfirmedStandardAccount,[switch]$OwnerConfirmedNormalProtection
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'verify-windows-release-signature.ps1')

function New-DownloadPlan([string]$ReleaseVersion,[string]$Source,[string]$Run,
    [string]$PublicUrl,[string]$FileName,[string]$FileHash,[long]$FileBytes,[string]$Publisher) {
    if ($ReleaseVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $Source -cnotmatch '^[0-9a-f]{40}$' -or $Run -cnotmatch '^[1-9][0-9]{0,19}$') {throw 'Exact frozen release version, source and CI run required'}
    Assert-ReleaseHex $FileHash; Assert-ReleaseHex $Publisher
    if ($FileHash -ceq $Publisher -or $FileBytes -le 0 -or $FileBytes -gt 12MB -or
        $FileName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.exe$' -or $FileName -match '\.\.' -or
        $FileName -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {throw 'Require pinned compact Setup and safe basename'}
    $url=$null
    if ($PublicUrl.Length -gt 2048 -or $PublicUrl -match '[\x00-\x20\\?#]' -or
        -not [Uri]::TryCreate($PublicUrl,[UriKind]::Absolute,[ref]$url) -or
        $url.Scheme -cne 'https' -or $url.UserInfo -or $url.IsLoopback -or
        $url.HostNameType -ne [UriHostNameType]::Dns -or $url.AbsolutePath -eq '/') {
        throw 'Separately approved public HTTPS release URL only; no query, credentials or fragment'
    }
    [ordered]@{schema=1;version=$ReleaseVersion;source_sha=$Source;ci_run_id=$Run;
        approved_url_sha256=(Get-BytesSha256 ([Text.Encoding]::UTF8.GetBytes($PublicUrl)));
        setup_name=$FileName;setup_sha256=$FileHash;setup_bytes=$FileBytes;signer_certificate_sha256=$Publisher}
}
function Assert-OrdinaryNativeSession {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {throw 'Native Windows required'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal=New-Object Security.Principal.WindowsPrincipal($identity)
        if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Unelevated native Windows session required'}
    } finally {$identity.Dispose()}
}
function Get-DownloadDirectory([string]$Path) {
    if ($Path -cnotmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':')) {throw 'Local fixed-volume directory required'}
    $d=Get-Item -LiteralPath ([IO.Path]::GetFullPath($Path)) -Force
    if (-not $d.PSIsContainer) {throw 'Directory required'}
    $parent=$d
    while ($null -ne $parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Reparse directory not permitted'}
        $parent=$parent.Parent
    }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($d.FullName)).DriveType -ne [IO.DriveType]::Fixed) {throw 'Fixed-volume directory required'}
    $d.FullName
}
function Write-NewDownloadRecord([string]$Path,$Record) {
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($Record | ConvertTo-Json -Depth 8 -Compress))
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    Get-BytesSha256 $bytes
}
function Assert-DownloadPlan($Plan,$Saved) {
    foreach ($key in $Plan.Keys) {
        if ($null -eq $Saved.PSObject.Properties[$key] -or $Saved.$key -cne $Plan[$key]) {throw 'Prepared and independent current pins differ'}
    }
}
function Get-DownloadElapsed([DateTimeOffset]$Start,[DateTimeOffset]$Observed,[DateTimeOffset]$Born) {
    if ($Start.Offset -ne [TimeSpan]::Zero -or $Observed.Offset -ne [TimeSpan]::Zero -or $Born.Offset -ne [TimeSpan]::Zero -or
        $Born -lt $Start.AddSeconds(-2) -or $Born -gt $Observed.AddSeconds(2)) {throw 'Stale file or inconsistent clock'}
    $seconds=($Observed-$Start).TotalSeconds
    if ($seconds -le 0 -or $seconds -gt 3600) {throw 'Stale or invalid observation'}
    [Math]::Round($seconds,3)
}
function Prepare-CleanDownload($Plan,[string]$Parent) {
    Assert-OrdinaryNativeSession
    $root=Get-DownloadDirectory $Parent
    $attempt=Join-Path $root ('bc-release-download-'+[Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $attempt) {throw 'Refuse existing attempt'}
    [IO.Directory]::CreateDirectory($attempt) | Out-Null
    $attempt=Get-DownloadDirectory $attempt
    $download=Join-Path $attempt 'download'
    [IO.Directory]::CreateDirectory($download) | Out-Null
    $download=Get-DownloadDirectory $download
    if (@(Get-ChildItem -LiteralPath $download -Force).Count -ne 0) {throw 'Fresh empty directory required'}
    $state=[ordered]@{schema=1;kind='clean-browser-download-prepared';attempt_id=[IO.Path]::GetFileName($attempt);
        started_unix_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();plan=$Plan}
    $hash=Write-NewDownloadRecord (Join-Path $attempt 'prepare.json') $state
    [ordered]@{result='prepared-not-a-pass';attempt_directory=$attempt;download_directory=$download;
        state_sha256=$hash;started_utc=[DateTimeOffset]::FromUnixTimeMilliseconds($state.started_unix_ms).ToString('o');scope='local preparation only; no network or installation'}
}
function Check-CleanDownload($Plan,[string]$Attempt,[string]$PrepHash,[string]$Tool,[string]$ToolHash,
    [bool]$Browser,[bool]$Standard,[bool]$Protection) {
    Assert-OrdinaryNativeSession
    if (-not ($Browser -and $Standard -and $Protection)) {throw 'Owner must observe normal browser save, standard account and unchanged protection'}
    Assert-ReleaseHex $PrepHash; Assert-ReleaseHex $ToolHash
    $observed=[DateTimeOffset]::UtcNow
    $root=Get-DownloadDirectory $Attempt
    $id=[IO.Path]::GetFileName($root)
    if ($id -cnotmatch '^bc-release-download-[0-9a-f]{32}$') {throw 'Prepared isolated attempt required'}
    $receiptPath=Join-Path $root 'download-observation.json'
    if (Test-Path -LiteralPath $receiptPath) {throw 'Refuse overwriting an observation'}
    $statePath=Get-TrustedLocalLeaf (Join-Path $root 'prepare.json') @('.json')
    $held=[IO.File]::Open($statePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($held.Length -gt 4096 -or (Get-HeldStreamSha256 $held) -cne $PrepHash) {throw 'Prepare record hash mismatch'}
        $reader=New-Object IO.StreamReader($held,[Text.Encoding]::UTF8,$true,1024,$true)
        try {$state=$reader.ReadToEnd() | ConvertFrom-Json} finally {$reader.Dispose()}
        if ($state.schema -ne 1 -or $state.kind -cne 'clean-browser-download-prepared' -or $state.attempt_id -cne $id) {throw 'Invalid prepare record'}
        Assert-DownloadPlan $Plan $state.plan
        $start=[DateTimeOffset]::FromUnixTimeMilliseconds([long]$state.started_unix_ms)
        $download=Get-DownloadDirectory (Join-Path $root 'download')
        $items=@(Get-ChildItem -LiteralPath $download -Force)
        if ($items.Count -ne 1 -or $items[0].Name -cne $Plan.setup_name) {throw 'Require exactly one complete browser-downloaded Setup'}
        $path=Get-TrustedLocalLeaf $items[0].FullName @('.exe')
        $duration=Get-DownloadElapsed $start $observed ([DateTimeOffset]::new($items[0].CreationTimeUtc))
        # Existence/length only. Never read URL-bearing alternate-stream data.
        $mark=Get-Item -LiteralPath $path -Stream Zone.Identifier -ErrorAction Stop
        if ($mark.Stream -ne 'Zone.Identifier' -or $mark.Length -le 0) {throw 'Browser mark-of-the-web not observed'}
        $file=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ($file.Length -ne $Plan.setup_bytes -or (Get-HeldStreamSha256 $file) -cne $Plan.setup_sha256) {throw 'Downloaded Setup bytes mismatch'}
            $sig=Invoke-ReleaseSignatureVerification $path $Plan.setup_sha256 $Plan.signer_certificate_sha256 $Tool $ToolHash
            if ($sig.result -cne 'native-windows-authenticode-verification-pass' -or $sig.artifact_sha256 -cne $Plan.setup_sha256 -or
                $sig.signer_certificate_sha256 -cne $Plan.signer_certificate_sha256 -or $sig.signtool_sha256 -cne $ToolHash -or
                (Get-HeldStreamSha256 $file) -cne $Plan.setup_sha256 -or (Get-HeldStreamSha256 $held) -cne $PrepHash) {throw 'Native signature or prepared bytes changed'}
            Assert-ReleaseHex $sig.timestamp_certificate_sha256
            $receipt=[ordered]@{schema=1;result='signed-browser-download-observed';
                scope='owner-observed browser save, exact signed bytes and native trust only; not independent network attestation, SmartScreen, first launch or release approval';
                version=$Plan.version;source_sha=$Plan.source_sha;ci_run_id=$Plan.ci_run_id;approved_url_sha256=$Plan.approved_url_sha256;
                setup_sha256=$Plan.setup_sha256;setup_bytes=$Plan.setup_bytes;prepare_sha256=$PrepHash;
                started_utc=$start.ToString('o');observed_utc=$observed.ToString('o');download_observation_seconds=$duration;
                download_within_5min=($duration -le 300);empty_download_directory_prepared=$true;
                owner_confirmed_browser_save=$Browser;owner_confirmed_standard_account=$Standard;owner_confirmed_normal_protection=$Protection;
                elevated_session=$false;zone_stream_present=$true;signature=$sig;first_launch_proven=$false;smartscreen_proven=$false}
            $hash=Write-NewDownloadRecord $receiptPath $receipt
            [ordered]@{result=$receipt.result;download_observation_seconds=$duration;download_within_5min=$receipt.download_within_5min;
                report_sha256=$hash;first_launch_proven=$false;smartscreen_proven=$false}
        } finally {$file.Dispose()}
    } finally {$held.Dispose()}
}
if ($MyInvocation.InvocationName -ne '.') {
    $plan=New-DownloadPlan $Version $SourceSha $CiRunId $ApprovedUrl $SetupName $SetupSha256 $SetupBytes $SetupSignerSha256
    if ($Mode -eq 'Prepare') {
        if ($AttemptDirectory -or $StateSha256 -or $OwnerConfirmedBrowserSave -or $OwnerConfirmedStandardAccount -or $OwnerConfirmedNormalProtection) {throw 'Prepare cannot claim completion'}
        Prepare-CleanDownload $plan $WorkParent | ConvertTo-Json -Depth 8 -Compress
    } else {
        if ($WorkParent) {throw 'Check must reuse the prepared attempt'}
        Check-CleanDownload $plan $AttemptDirectory $StateSha256 $SdkSignTool $SdkSignToolSha256 ([bool]$OwnerConfirmedBrowserSave) ([bool]$OwnerConfirmedStandardAccount) ([bool]$OwnerConfirmedNormalProtection) | ConvertTo-Json -Depth 8 -Compress
    }
}
