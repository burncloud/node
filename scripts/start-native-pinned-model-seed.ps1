# Owner-controlled source handoff AFTER successful P2P acquisition of pinned Qwen3-4B.
# Does not read any ticket, download payloads, change the firewall or start an engine.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$BinarySha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true)][string]$ModelReport,
    [Parameter(Mandatory=$true)][string]$WorkDirectory,
    [string]$BindIp,
    [switch]$Relay,
    [string]$OwnedRelayConfig,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$OwnedRelaySha256,
    [string]$OwnedRelayAuthFile,
    [ValidateRange(16384,1099511627776)][long]$UploadBps=2097152,
    [ValidateRange(60,3600)][int]$Seconds=900,
    [ValidateRange(1,3599)][int]$MinReadySeconds=420
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Require([bool]$Condition,[string]$Message) {if (-not $Condition) {throw $Message}}
function Local-Directory([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    Require ($item.PSIsContainer -and $item.FullName -match '^[A-Za-z]:\\') 'Expected a local absolute directory'
    for ($dir=$item; $null -ne $dir; $dir=$dir.Parent) {Require (-not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse directory refused'}
    return $item.FullName
}
function Local-File([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    Require (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected regular file'
    $null=Local-Directory $item.DirectoryName
    return $item
}
function Exact-Count([object]$Value) {
    Require ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) 'Expected integer receipt metric'
    Require ($Value -ge 0 -and $Value -le [long]::MaxValue) 'Invalid receipt metric'
    return [long]$Value
}
function Check-CompletedAcquisition([object]$Report,[string]$BinaryPin,[string]$SourcePin,[string]$Model,[string]$Pin,[long]$Bytes) {
    Require ($Report.result -ceq 'pass' -and $Report.verified -is [bool] -and $Report.verified) 'Require the completed verified acquisition report, not a probe'
    Require ($Report.binary_sha256 -ceq $BinaryPin -and $Report.source_sha -ceq $SourcePin) 'Acquisition candidate identity mismatch'
    Require ($Report.model -ceq $Model -and $Report.sha256 -ceq $Pin -and (Exact-Count $Report.bytes) -eq $Bytes) 'Acquisition independent model pin mismatch'
}
function Check-SeedRoute([string]$Ip,[bool]$ViaRelay,[bool]$HaveConfig,[bool]$HaveConfigPin,[bool]$HaveAuth,[int]$Lease,[int]$Min) {
    Require ($Min -gt 0 -and $Min -lt $Lease -and $Lease -ge 60 -and $Lease -le 3600) 'Invalid bounded source lease'
    Require ($ViaRelay -ne (-not [string]::IsNullOrWhiteSpace($Ip))) 'Choose exactly one private bind or authorized relay'
    Require ($ViaRelay -eq ($HaveConfig -and $HaveConfigPin -and $HaveAuth) -and ($ViaRelay -or (-not ($HaveConfig -or $HaveConfigPin -or $HaveAuth)))) 'Relay requires an explicit owned configuration, pin and protected authorization file'
    if (-not $ViaRelay) {
        Require ($Ip -cmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$') 'Private IPv4 bind required'
        $parsed=$null
        Require ([Net.IPAddress]::TryParse($Ip,[ref]$parsed) -and $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) 'Invalid IPv4 bind'
        $b=$parsed.GetAddressBytes();Require ($b[0] -eq 10 -or $b[0] -eq 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) 'Public bind refused'
    }
}
function Quote-LocalArg([string]$Path) {
    Require ($Path -cmatch '^[A-Za-z]:\\' -and $Path -notmatch '["\r\n]' -and $Path -notmatch '[\\/]$') 'Unsafe local child argument'
    return ('"'+$Path+'"')
}
function Decode-RelayMap([byte[]]$Raw,[string]$Pin) {
    Require ($Pin -cmatch '^[0-9a-f]{64}$' -and $Raw.Length -gt 0 -and $Raw.Length -le 4096) 'Invalid relay config envelope'
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$actual=([BitConverter]::ToString($hash.ComputeHash($Raw))).Replace('-','').ToLowerInvariant()} finally {$hash.Dispose()}
    Require ($actual -ceq $Pin) 'Relay config pin mismatch'
    foreach ($b in $Raw) {Require ($b -ge 32 -and $b -le 126) 'Relay config must be printable ASCII'}
    return [Text.Encoding]::ASCII.GetString($Raw)
}
function Check-SeedReady([object]$Ready,[string]$Pin,[long]$Bytes,[bool]$ViaRelay,[int]$Lease,[int]$Min) {
    Require ($Ready.seed_ready -is [bool] -and $Ready.seed_ready -and $Ready.sha256 -ceq ('sha256:'+$Pin) -and (Exact-Count $Ready.bytes) -eq $Bytes) 'Source readiness identity mismatch'
    Require ($Ready.relay_only -is [bool] -and $Ready.relay_only -eq $ViaRelay -and (Exact-Count $Ready.ticket_count) -eq 1) 'Source readiness route mismatch'
    $remaining=Exact-Count $Ready.remaining_lease_ms
    Require ((Exact-Count $Ready.process_limit_seconds) -eq $Lease -and (Exact-Count $Ready.minimum_ready_seconds) -eq $Min -and $remaining -ge $Min*1000L -and $remaining -le $Lease*1000L) 'Source ready window mismatch'
    Require ($Ready.workspace_space_is_snapshot -is [bool] -and $Ready.workspace_space_is_snapshot -and (Exact-Count $Ready.workspace_required_bytes) -ge $Bytes -and (Exact-Count $Ready.workspace_available_bytes_at_preflight) -ge (Exact-Count $Ready.workspace_required_bytes)) 'Source workspace proof mismatch'
    return [ordered]@{seed_ready=$true;remaining_lease_ms=$remaining;process_limit_seconds=[long]$Lease;minimum_ready_seconds=[long]$Min;relay_only=$ViaRelay;workspace_required_bytes=(Exact-Count $Ready.workspace_required_bytes);workspace_available_bytes_at_preflight=(Exact-Count $Ready.workspace_available_bytes_at_preflight);workspace_space_is_snapshot=$true}
}
function Write-NewJson([string]$Path,[object]$Record) {
    $file=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$raw=(New-Object Text.UTF8Encoding($false)).GetBytes(($Record|ConvertTo-Json -Compress -Depth 8));$file.Write($raw,0,$raw.Length);$file.Flush($true)} finally {$file.Dispose()}
}
$model='qwen3-4b-pilot:q4_k_m';$pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5';$bytes=[long]2497280256
Require ($env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Native Windows required'
Check-SeedRoute $BindIp ([bool]$Relay) ($PSBoundParameters.ContainsKey('OwnedRelayConfig')) ($PSBoundParameters.ContainsKey('OwnedRelaySha256')) ($PSBoundParameters.ContainsKey('OwnedRelayAuthFile')) $Seconds $MinReadySeconds
$exe=(Local-File $Binary).FullName
Require ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $BinarySha256) 'Binary SHA mismatch'
$acquisition=Local-File $ModelReport
Require ($acquisition.Name -ceq 'p2p-model-report.json' -and $acquisition.Length -gt 0 -and $acquisition.Length -le 2000000) 'Expected bounded acquisition report'
$r=Get-Content -LiteralPath $acquisition.FullName -Raw | ConvertFrom-Json
Check-CompletedAcquisition $r $BinarySha256 $SourceSha $model $pin $bytes
$attempt=Local-Directory $acquisition.DirectoryName
$cache=Local-Directory ([IO.Directory]::GetParent($attempt).FullName)
Require ([IO.Path]::GetFileName($attempt) -match '^attempt-[0-9a-f]{32}$' -and [IO.Path]::GetFileName($cache) -ceq 'qwen3-4b-p2p-pilot-cache') 'Unexpected exact dedicated cache path'
$blob=Local-File (Join-Path $cache ('models\blobs\sha256-'+$pin))
Require ($blob.Length -eq $bytes) 'Retained model length mismatch'
# No redundant PowerShell 2.5GB hash pass: the exact acquisition report is
# checked above, and seed-once independently verifies the full SHA and GGUF
# before bringing up any listener. Never infer readiness from this receipt.
Require ($WorkDirectory -cmatch '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $WorkDirectory)) 'Fresh absolute local work directory required'
$work=[IO.Path]::GetFullPath($WorkDirectory);$parent=Local-Directory ([IO.Path]::GetDirectoryName($work))
Require (-not $work.StartsWith($cache+'\',[StringComparison]::OrdinalIgnoreCase) -and -not [String]::Equals($work,$cache,[StringComparison]::OrdinalIgnoreCase)) 'Source work must be outside receiver cache'
$id=[Guid]::NewGuid().ToString('N');$readyPath=Join-Path $attempt ('seed-ready-'+$id+'.json');$endPath=Join-Path $attempt ('seed-end-'+$id+'.json')
$info=New-Object Diagnostics.ProcessStartInfo
$info.FileName=$exe;$info.WorkingDirectory=$parent;$info.UseShellExecute=$false;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.CreateNoWindow=$true
$mode=if ($Relay) {'--relay'} else {"--bind-ip $BindIp"}
$info.Arguments="seed-once --file $(Quote-LocalArg $blob.FullName) --sha256 $pin --bytes $bytes --work-dir $(Quote-LocalArg $work) $mode --seconds $Seconds --min-ready-seconds $MinReadySeconds"
# Clean child environment; no ambient registry/worker/relay or caller seeds.
foreach ($key in @($info.EnvironmentVariables.Keys)) {if ([string]$key -match '^(BURNCLOUD|OLAMA|OLLAMA)_') {$info.EnvironmentVariables.Remove([string]$key)}}
$info.EnvironmentVariables['BURNCLOUD_P2P_UPLOAD_BPS']=[string]$UploadBps
if ($Relay) {
    $config=Local-File $OwnedRelayConfig;Require ($config.Length -gt 0 -and $config.Length -le 4096) 'Invalid bounded relay config'
    $stream=[IO.File]::Open($config.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Require ($stream.Length -gt 0 -and $stream.Length -le 4096) 'Invalid bounded relay config'
        $raw=[byte[]]::new([int]$stream.Length);$offset=0
        while ($offset -lt $raw.Length) {$n=$stream.Read($raw,$offset,$raw.Length-$offset);Require ($n -gt 0) 'Relay config changed while reading';$offset+=$n}
        Require ($stream.ReadByte() -eq -1) 'Relay config changed while reading'
        $info.EnvironmentVariables['BURNCLOUD_P2P_RELAY_URLS']=Decode-RelayMap $raw $OwnedRelaySha256
    } finally {$stream.Dispose()}
    $auth=Local-File $OwnedRelayAuthFile;Require ($auth.Length -gt 0 -and $auth.Length -le 16384) 'Invalid protected relay authorization metadata'
    # The native child alone reads/validates this protected file. Do not read it here.
    $info.EnvironmentVariables['BURNCLOUD_P2P_RELAY_AUTH_FILE']=$auth.FullName
}
$proc=New-Object Diagnostics.Process;$proc.StartInfo=$info;$started=$false;$readySeen=$false;$end=[ordered]@{acquisition_verified=$true;seed_session='failed';sha256=$pin;bytes=$bytes;binary_sha256=$BinarySha256;source_sha=$SourceSha}
try {
    Require ($proc.Start()) 'Cannot launch owned source';$started=$true
    $err=$proc.StandardError.ReadToEndAsync()
    $line=$proc.StandardOutput.ReadLineAsync()
    Require ($line.Wait($Seconds*1000) -and $null -ne $line.Result -and $line.Result.Length -le 65536) 'No bounded source readiness receipt'
    $ready=Check-SeedReady ($line.Result|ConvertFrom-Json) $pin $bytes ([bool]$Relay) $Seconds $MinReadySeconds
    # Metadata only. The ticket remains in the explicitly selected private work directory.
    $null=Local-File (Join-Path $work 'ticket.private')
    $ready['acquisition_verified']=$true;$ready['sha256']=$pin;$ready['bytes']=$bytes;$ready['binary_sha256']=$BinarySha256;$ready['source_sha']=$SourceSha
    Write-NewJson $readyPath $ready;$readySeen=$true
    Write-Output ("Source ready; protected local ticket in chosen work directory. Readiness report: "+$readyPath)
    $rest=$proc.StandardOutput.ReadToEndAsync()
    Require ($proc.WaitForExit(($Seconds+10)*1000) -and $proc.ExitCode -eq 0) 'Bounded source process did not exit cleanly'
    Require ($rest.Wait(5000) -and $err.Wait(5000) -and $rest.Result.Length -le 65536) 'Source stop receipt unavailable'
    $stopLines=@($rest.Result.Split([char]10)|Where-Object {$_.Trim().Length -gt 0})
    Require ($stopLines.Count -eq 1) 'Unexpected source stop receipt count'
    $stop=$stopLines[0]|ConvertFrom-Json
    Require ($stop.seed_stopped -is [bool] -and $stop.seed_stopped -and @(Get-ChildItem -LiteralPath $work -Filter 'seed-scratch-*').Count -eq 0) 'Source stop or scratch cleanup not proven'
    $end.seed_session='stopped'
} catch {
    # Do not expose arbitrary stderr, file paths, relay configuration or ticket contents.
    $end.failure_type=$_.Exception.GetType().Name
} finally {
    if ($started -and -not $proc.HasExited) {try {$proc.Kill();Require ($proc.WaitForExit(10000)) "Owned source cleanup timed out"} catch {$end.seed_session='cleanup-failed'}}
    $proc.Dispose();$end.seed_ready_observed=$readySeen;$end.end_utc=[DateTime]::UtcNow.ToString('o');Write-NewJson $endPath $end
    Write-Output ("Source session report: "+$endPath)
}
Require ($end.seed_session -ceq 'stopped') 'Source session failed; the independently verified acquisition remains intact. Use a fresh work directory to retry locally.'
