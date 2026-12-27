# Bounded sanitized receipt from a stopped isolated sccache server.
param(
    [Parameter(Mandatory=$true)][string]$Log,
    [Parameter(Mandatory=$true)][string]$Counters,
    [Parameter(Mandatory=$true)][string]$Report
)
$ErrorActionPreference = 'Stop'
$runner = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
foreach ($p in @($Log,$Counters,$Report)) {
    $full=[IO.Path]::GetFullPath($p)
    if (-not $full.StartsWith($runner + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Diagnostic file outside isolated runner temp'
    }
}
if (Test-Path -LiteralPath $Report) { throw 'Refuse to overwrite diagnostic report' }
$proof=[ordered]@{ source_sha=$env:GITHUB_SHA; ci_run_id=$env:GITHUB_RUN_ID; result='diagnostic-not-pass'
    scope='bounded sanitized local compiler log after server shutdown; no raw log, cache, executable or speed claim'
    log_bytes=0; compile_failed_markers=0; process_error_markers=0; syntax_counter_failures=0; log_read=$false }
try {
    $counterFile=Get-Item -LiteralPath $Counters
    if ($counterFile.PSIsContainer -or ($counterFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $counterFile.Length -le 0 -or $counterFile.Length -gt 1048576) { throw 'Invalid bounded counter file' }
    $stats=Get-Content -Raw -LiteralPath $Counters | ConvertFrom-Json -AsHashtable
    if ($stats.source_sha -cne $env:GITHUB_SHA -or $stats.ci_run_id -cne $env:GITHUB_RUN_ID -or
        $stats.result -ne 'diagnostics-completed' -or $stats.stages.explicit_syntax_negative.exit_code -eq 0 -or
        $stats.stages.explicit_syntax_negative.compile_fails -lt 1) { throw 'Exact actual syntax failure counter unavailable' }
    $proof.syntax_counter_failures=[int]$stats.stages.explicit_syntax_negative.compile_fails
    # Never combine rotated/truncated logs or expose any raw compiler data.
    if ((Test-Path -LiteralPath ($Log+'.1')) -or -not (Test-Path -LiteralPath $Log -PathType Leaf)) {
        throw 'Missing or rotated private compiler log'
    }
    $item=Get-Item -LiteralPath $Log
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected diagnostic log reparse point' }
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $length=$stream.Length
        if ($length -le 0 -or $length -gt 33554432) { throw 'Diagnostic log empty or exceeds bound' }
        $proof.log_bytes=$length
        $bytes=[byte[]]::new([int]$length)
        $offset=0
        while ($offset -lt $bytes.Length) {
            $read=$stream.Read($bytes,$offset,$bytes.Length-$offset)
            if ($read -le 0) { throw 'Incomplete private log read' }
            $offset+=$read
        }
        if ($stream.Length -ne $length) { throw 'Compiler log changed after shutdown' }
        $text=[Text.Encoding]::UTF8.GetString($bytes)
        $proof.compile_failed_markers=[regex]::Matches($text,'compile result: compile failed').Count
        $proof.process_error_markers=[regex]::Matches($text,'Compilation failed:').Count
        $proof.log_read=$true
    } finally { $stream.Dispose() }
    if (($proof.compile_failed_markers+$proof.process_error_markers) -lt $proof.syntax_counter_failures) {
        throw 'Known actual syntax failure missing in sanitized log'
    }
    $proof.result='diagnostic-readback-pass'
} finally {
    $proof | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Report -Encoding utf8
}
