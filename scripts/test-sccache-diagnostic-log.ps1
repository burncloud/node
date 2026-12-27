# Offline synthetic controls; not a real sccache, compiler, or build observation.
$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP ('burncloud-log-controls-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$measure=Join-Path $PSScriptRoot 'measure-sccache-diagnostic-log.ps1'
try {
    $counter=Join-Path $root 'counters.json'
    $log=Join-Path $root 'private.log'
    $stats=[ordered]@{source_sha=$env:GITHUB_SHA;ci_run_id=$env:GITHUB_RUN_ID;result='diagnostics-completed'
        stages=@{explicit_syntax_negative=@{exit_code=2;compile_fails=1}}}
    $stats | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $counter
    function Check([string]$Case,[bool]$Pass) {
        $report=Join-Path $root ($Case+'.json')
        $ok=$true
        try { & $measure -Log $log -Counters $counter -Report $report } catch { $ok=$false }
        if ($ok -ne $Pass) { throw "Unexpected synthetic result $Case" }
        $receipt=Get-Content -Raw -LiteralPath $report | ConvertFrom-Json
        if (($receipt.result -eq 'diagnostic-readback-pass') -ne $Pass) { throw "Unexpected synthetic receipt $Case" }
        if ((Get-Content -Raw -LiteralPath $report) -match 'private-marker-must-not-leak') { throw 'Raw log leaked' }
    }
    'private-marker-must-not-leak [fake.obj]: compile result: compile failed' | Set-Content -LiteralPath $log
    Check 'valid' $true
    'private-marker-must-not-leak no failure marker' | Set-Content -LiteralPath $log
    Check 'missing-marker' $false
    'Compilation failed: private-marker-must-not-leak' | Set-Content -LiteralPath $log
    Check 'process-error-marker' $true
    'synthetic prior log' | Set-Content -LiteralPath ($log+'.1')
    Check 'rotation' $false
    Remove-Item -LiteralPath ($log+'.1')
    $stats.ci_run_id='wrong-synthetic-run'
    $stats | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $counter
    Check 'wrong-run' $false
    $stats.ci_run_id=$env:GITHUB_RUN_ID
    $stats | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $counter
    [IO.File]::WriteAllBytes($log,[byte[]]::new(0))
    Check 'empty' $false
    $file=[IO.File]::Open($log,[IO.FileMode]::Open,[IO.FileAccess]::Write)
    try { $file.SetLength(33554433) } finally { $file.Dispose() }
    Check 'oversized' $false
    Remove-Item -LiteralPath $log
    Check 'missing-log' $false
    Write-Output 'PASS 8 synthetic log receipt controls; no actual compiler or timing evidence'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
