# Exact PowerShell production summary then independent Python recomputation.
# All receipts are synthetic and temporary; no model, ticket, network or GPU.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {$PSNativeCommandUseErrorActionPreference=$false}
$source=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
$verifier=Join-Path $PSScriptRoot 'verify-native-full-acquisition.py'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) {throw ($errors|Out-String)}
$wanted=@('Require','Count-Exact','Post300-ObservationGap','Full-Trace-Performance')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) {throw 'Missing exact full performance functions'}
. ([ScriptBlock]::Create(($defs|ForEach-Object {$_.Extent.Text}) -join "`n"))
$bytes=2497280256L;$pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$sourceSha='a'*40;$binary='b'*64;$config='c'*64
function New-FullReport([long[]]$Times,[string]$Case,[string]$Route='direct') {
    $last=$Times[-1]
    function Peer([long]$At) {
        if ($Case -ceq 'slow' -and $At -gt 165000L) {return 165000L*2200L+($At-165000L)*100L}
        return $At*2200L
    }
    $cache=$bytes-(Peer $last);$rows=New-Object 'System.Collections.Generic.List[object]'
    $missing=0L;$transfer=$null
    foreach ($ms in $Times) {
        if ($Case -ceq 'missing' -and $ms -in @(30000L,45000L)) {
            $rows.Add([ordered]@{wall_elapsed_ms=$ms;observation='unavailable-or-rejected'});$missing++;continue
        }
        $n=Peer $ms
        $direct=if ($Case -ceq 'unknown' -or $Route -ceq 'forced-relay') {0L} elseif ($Route -ceq 'owned-relay') {[long]($n/2)} else {$n}
        $unknown=if ($Case -ceq 'unknown') {$n} else {0L}
        $relayBytes=$n-$direct-$unknown
        $row=[ordered]@{wall_elapsed_ms=$ms;observation='available';status=$(if ($ms -eq $last) {'success'} else {'downloading verified pieces'});
            completed_bytes=$n+$cache;peer_bytes=$n;reused_bytes=$cache;origin_bytes=0L;direct_bytes=$direct;relay_bytes=$relayBytes;unknown_bytes=$unknown}
        $rows.Add($row)
        $transfer=[ordered]@{peer_bytes=$n;reused_bytes=$cache;origin_bytes=0L;direct_bytes=$direct;relay_bytes=$relayBytes;unknown_bytes=$unknown}
    }
    $relay=$Route -cne 'direct';$force=$Route -ceq 'forced-relay';$policy=if ($relay) {'custom'} else {'disabled'}
    $trace=[ordered]@{elapsed_ms=$last;interval_target_ms=10000L;transfer_started_utc='2027-01-01T00:00:00Z';
        available_samples=[long]($rows.Count-$missing);unavailable_or_rejected_samples=$missing;final_sample_proven=$true;samples=$rows.ToArray()}
    $performance=Full-Trace-Performance $trace.samples $last $bytes $relay $force $true $true
    $report=[ordered]@{result='pass';verified=$true;source_sha=$sourceSha;binary_sha256=$binary;model='qwen3-4b-pilot:q4_k_m';sha256=$pin;bytes=$bytes;
        acquisition='p2p-transfer-or-verified-resume';probe_profile='Resume';relay_allowed=$relay;requested_relay_policy=$policy;confirmed_relay_policy=$policy;
        requested_relay_only=$force;confirmed_relay_only=$force;requested_relay_auth_configured=$relay;confirmed_relay_auth_configured=$relay;
        relay_only_route_proven=$force;start_utc='2027-01-01T00:00:00Z';end_utc='2027-01-01T00:10:00Z';
        transfer=$transfer;full_transfer_trace=$trace;full_transfer_performance=$performance}
    if ($relay) {$report.owned_relay_config_sha256=$config}
    return $report
}
$directory=Join-Path ([IO.Path]::GetTempPath()) ('bc-full-audit-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directory | Out-Null
function Test-Receipt([object]$Report,[string]$Label,[int]$Expected,[string]$Route='direct',[bool]$AllowShort=$false) {
    $file=Join-Path $directory ($Label+'.json')
    [IO.File]::WriteAllText($file,($Report|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    $digest=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $argsList=@($verifier,'--report',$file,'--report-sha256',$digest,'--source-sha',$sourceSha,'--binary-sha256',$binary,'--route',$Route)
    if ($Route -cne 'direct') {$argsList+=@('--owned-relay-config-sha256',$config)}
    if ($AllowShort) {$argsList+='--allow-short-completion'}
    $raw=& python @argsList
    $code=$LASTEXITCODE
    Require ($code -eq $Expected) ('Independent cross-check exit mismatch: '+$Label)
    $value=$raw|ConvertFrom-Json
    $expectedResult=@{0='pass';1='fail';2='invalid'}[$Expected]
    Require ($value.result -ceq $expectedResult) ('Independent cross-check status mismatch: '+$Label)
}
try {
    $times=@(0..20|ForEach-Object {[long]$_*15000L})
    Test-Receipt (New-FullReport $times 'good') 'dense' 0
    Test-Receipt (New-FullReport $times 'slow') 'slow-tail' 1
    Test-Receipt (New-FullReport $times 'unknown') 'unknown-route' 1
    Test-Receipt (New-FullReport $times 'missing') 'missing-frames' 1
    Test-Receipt (New-FullReport @(0L,15000L,30000L) 'good') 'short-strict' 1
    Test-Receipt (New-FullReport @(0L,15000L,30000L) 'good') 'short-explicit' 0 'direct' $true
    Test-Receipt (New-FullReport $times 'good' 'owned-relay') 'mixed-owner-relay' 0 'owned-relay'
    Test-Receipt (New-FullReport $times 'good' 'forced-relay') 'forced-owner-relay' 0 'forced-relay'
    $longTimes=@(0..40|ForEach-Object {[long]$_*10000L})
    Test-Receipt (New-FullReport $longTimes 'good') 'v15-dense' 0
    $historical=@(0..26|ForEach-Object {[long]$_*15000L})+@(400000L)
    Test-Receipt (New-FullReport $historical 'good') 'v15-legacy-cadence-refused' 1
    $tampered=New-FullReport $times 'good';$tampered.full_transfer_performance.minimum_rolling_verified_goodput_bps=999L
    Test-Receipt $tampered 'rehashed-self-summary-mismatch' 2
    Write-Output '11 exact PowerShell full acquisition summaries independently cross-checked; no model/network/GPU.'
} finally {Remove-Item -LiteralPath $directory -Recurse -Force}
