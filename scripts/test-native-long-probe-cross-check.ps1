# Cross-language synthetic controls. Never performs a transfer, reads a real
# ticket or report, launches Node, or claims a physical result.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$source=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
$audit=Join-Path $PSScriptRoot 'verify-native-long-probe.py'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw 'Pilot syntax failed' }
$wanted=@('Require','Count-Exact','Post300-ObservationGap','Long-Direct-Window','Probe-Receipt')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) {throw 'Missing exact probe functions'}
. ([ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n"))
$dir=Join-Path ([IO.Path]::GetTempPath()) ('bc-synthetic-cross-audit-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
$sourceSha='a'*40;$binarySha='b'*64;$modelPin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
function New-Rows([string]$Case) {
    $n=0L;$rows=@()
    $step=if ($Case -ceq 'historic-cadence') {15000L} else {10000L}
    $count=900000L/$step
    for ($i=0;$i -le $count;$i++) {
        if ($i -gt 0) {
            $n+= $(if ($Case -ceq 'zero') {0L} elseif ($Case -ceq 'trough') {if ($i -ge 31 -and $i -le 49) {4194304L} else {16777216L}} else {8388608L})
        }
        $progress=@();$paths=@()
        if ($n -gt 0) {$progress+=,[ordered]@{slot=0L;verified_bytes=$n};$paths=@('direct_ipv4')}
        $rows+=,[ordered]@{elapsed_ms=[long]($i*$step);peer_bytes=$n;reused_bytes=0L;origin_bytes=0L;
            direct_bytes=$n;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=$paths;selected_relay_endpoint_slots=@();
            contributing_sources=[long]$progress.Count;source_progress=$progress}
    }
    if ($Case -ceq 'gappy') {$rows=@($rows|Where-Object {$_.elapsed_ms -lt 450000L -or $_.elapsed_ms -gt 480000L})}
    return $rows
}
function Invoke-Audit([string]$Case,[int]$Expected) {
    $rows=@(New-Rows $Case)
    $probe=Probe-Receipt $rows 900 'Cold' $false $true
    if ($Case -ceq 'trough') {Require ($probe.network_result -ceq 'pass' -and $probe.long_window.result -ceq 'fail') 'Synthetic trough must fail only rolling gate'}
    if ($Case -ceq 'historic-cadence') {Require (-not $probe.post_300_coverage_proven -and $probe.result -ceq 'fail') 'Old 15-second sample interval falsely passed'}
    if ($Case -ceq 'gappy') {Require (-not $probe.long_window.coverage_proven) 'Synthetic observation coverage unexpectedly passed'}
    $reply=[ordered]@{scope='native pinned Qwen3-4B model acquisition only; no GPU or production claim';
        source_sha=$sourceSha;binary_sha256=$binarySha;model='qwen3-4b-pilot:q4_k_m';sha256=$modelPin;bytes=2497280256L;
        probe_profile='Cold';long_direct_probe=$true;require_two_relay_endpoints=$false;relay_allowed=$false;
        requested_relay_policy='disabled';confirmed_relay_policy='disabled';requested_relay_only=$false;confirmed_relay_only=$false;
        requested_relay_auth_configured=$false;confirmed_relay_auth_configured=$false;relay_only_route_proven=$false;
        requested_parallelism=1L;confirmed_parallelism=1L;receiver_startup_step='confirmed';ticket_path_validated=$true;
        ticket_envelope_validated=$true;ticket_stdin_no_preamble=$true;verified=$false;
        start_utc='2026-12-30T00:00:00.0000000Z';end_utc='2026-12-30T00:15:10.0000000Z';
        result=$(if ($probe.result -ceq 'pass') {'probe-pass'} else {'probe-fail'});probe=$probe}
    if ($Case -ceq 'tampered') {$reply.probe.verified_goodput_bps+=1L}
    $path=Join-Path $dir ($Case+'.json')
    [IO.File]::WriteAllText($path,($reply|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    $sha=(Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    $out=& python $audit --report $path --report-sha256 $sha --source-sha $sourceSha --binary-sha256 $binarySha --parallelism 1 --require-v15
    $code=$LASTEXITCODE
    $result=$out|ConvertFrom-Json
    Require ($code -eq $Expected) 'Independent Python audit exit differs from exact PowerShell control'
    $want=@('consistent-probe-pass','consistent-probe-fail','inconsistent-or-incomplete')[$Expected]
    Require ($result.result -ceq $want) 'Independent Python audit outcome differs'
    Write-Output ("Synthetic "+$Case+": "+$want)
}
try {
    Invoke-Audit 'fast' 0
    Invoke-Audit 'trough' 1
    Invoke-Audit 'gappy' 1
    Invoke-Audit 'zero' 1
    Invoke-Audit 'historic-cadence' 1
    Invoke-Audit 'tampered' 2
    Write-Output 'PASS six exact PowerShell-to-independent-Python report controls; no network or physical data.'
} finally {Remove-Item -LiteralPath $dir -Recurse -Force}
