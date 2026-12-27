$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'read-sccache-arm-log.ps1')
$root=Join-Path $env:RUNNER_TEMP ('burncloud-arm-controls-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $log=Join-Path $root 'private.log'
    @'
DEBUG [private-source-must-not-leak.obj]: compile result: compile failed
DEBUG Compilation failed: Output stderr="CMakeScratch/TryCompile secret-private-source.cpp fatal error C1083: cannot open include file"
DEBUG Compilation failed: Output stderr="error C1041 cannot open program database"
DEBUG unrelated error C9999 private-source-must-not-leak
'@ | Set-Content -LiteralPath $log
    $r=Read-SccacheArmLog $log 3
    if (-not $r.available -or -not $r.count_matches -or $r.compile_failed_markers -ne 1 -or
        $r.process_error_markers -ne 2 -or $r.cmake_try_compile_markers -ne 1 -or
        $r.missing_include_markers -ne 1 -or $r.shared_pdb_markers -ne 1 -or
        ($r.msvc_error_codes -join ',') -cne 'C1041,C1083' -or
        ($r | ConvertTo-Json -Depth 6) -match 'private-source|secret-private') { throw 'Sanitized classification failed' }
    if ((Read-SccacheArmLog $log 2).count_matches) { throw 'Counter mismatch accepted' }
    'DEBUG no actual compiler failures' | Set-Content -LiteralPath $log
    $r=Read-SccacheArmLog $log 0
    if (-not $r.available -or -not $r.count_matches) { throw 'Zero failure receipt rejected' }
    'previous log' | Set-Content -LiteralPath ($log+'.1')
    if ((Read-SccacheArmLog $log 0).available) { throw 'Rotated log accepted' }
    Remove-Item -LiteralPath ($log+'.1')
    [IO.File]::WriteAllBytes($log,[byte[]]::new(0))
    if ((Read-SccacheArmLog $log 0).available) { throw 'Empty log accepted' }
    $f=[IO.File]::Open($log,[IO.FileMode]::Open,[IO.FileAccess]::Write)
    try { $f.SetLength(33554433) } finally { $f.Dispose() }
    if ((Read-SccacheArmLog $log 0).available) { throw 'Oversized log accepted' }
    Remove-Item -LiteralPath $log
    if ((Read-SccacheArmLog $log 0).available) { throw 'Missing log accepted' }
    Write-Output 'PASS 7 synthetic per-arm log controls; no actual compiler or timing evidence'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
