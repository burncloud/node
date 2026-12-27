# Per-arm stopped-server diagnostic. Return fixed categories only; never paths,
# compiler arguments, stderr, source text, or contents.
function Read-SccacheArmLog([string]$Log,[int]$ExpectedFailures) {
    $r=[ordered]@{scope='one stopped private sccache server arm, bounded sanitized summary'
        available=$false; count_matches=$false; log_bytes=0
        compile_failed_markers=0;process_error_markers=0;expected_compile_failures=$ExpectedFailures
        msvc_error_codes=@();rust_error_codes=@();cmake_try_compile_markers=0
        cuda_error_markers=0;shared_pdb_markers=0;missing_include_markers=0
        status='unavailable'}
    try {
        $runner=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
        $full=[IO.Path]::GetFullPath($Log)
        if (-not $full.StartsWith($runner+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
            $r.status='outside-runner-temp'; return $r
        }
        if ((Test-Path -LiteralPath ($full+'.1')) -or -not (Test-Path -LiteralPath $full -PathType Leaf)) {
            $r.status='missing-or-rotated'; return $r
        }
        $item=Get-Item -LiteralPath $full
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $r.status='reparse-point'; return $r }
        $stream=[IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,
            ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            $length=$stream.Length
            if ($length -le 0 -or $length -gt 33554432) { $r.status='size-outside-bound'; return $r }
            $r.log_bytes=$length
            $bytes=[byte[]]::new([int]$length)
            $offset=0
            while ($offset -lt $bytes.Length) {
                $n=$stream.Read($bytes,$offset,$bytes.Length-$offset)
                if ($n -le 0) { $r.status='incomplete-read'; return $r }
                $offset+=$n
            }
            if ($stream.Length -ne $length) { $r.status='changed-during-read'; return $r }
            $text=[Text.Encoding]::UTF8.GetString($bytes)
        } finally { $stream.Dispose() }
        # Error codes and known categories are extracted only from lines
        # explicitly logged as a failure by the pinned server. Counts alone
        # cannot establish whether a failure was an expected feature probe.
        $msvc=[Collections.Generic.HashSet[string]]::new()
        $rust=[Collections.Generic.HashSet[string]]::new()
        foreach ($line in $text.Split("`n")) {
            $a=[regex]::Matches($line,'compile result: compile failed').Count
            $b=[regex]::Matches($line,'Compilation failed:').Count
            if (($a+$b) -eq 0) { continue }
            $r.compile_failed_markers+=$a
            $r.process_error_markers+=$b
            foreach ($m in [regex]::Matches($line,'(?i)\b(?:fatal error|error)\s+(C\d{4}|D\d{4}|LNK\d{4})\b')) {
                if ($msvc.Count -lt 32) { [void]$msvc.Add($m.Groups[1].Value.ToUpperInvariant()) }
            }
            foreach ($m in [regex]::Matches($line,'\berror\[(E\d{4})\]')) {
                if ($rust.Count -lt 32) { [void]$rust.Add($m.Groups[1].Value) }
            }
            if ($line -match '(?i)CMakeScratch|TryCompile') { $r.cmake_try_compile_markers++ }
            if ($line -match '(?i)nvcc fatal|ptxas fatal|cuda compilation error') { $r.cuda_error_markers++ }
            if ($line -match '(?i)C1041|C1090|shared (?:program database|PDB)|cannot open program database') { $r.shared_pdb_markers++ }
            if ($line -match "(?i)C1083|cannot open include file|file not found") { $r.missing_include_markers++ }
        }
        $r.msvc_error_codes=@($msvc | Sort-Object)
        $r.rust_error_codes=@($rust | Sort-Object)
        $r.available=$true
        $r.count_matches=(($r.compile_failed_markers+$r.process_error_markers) -eq $ExpectedFailures)
        $r.status=if ($r.count_matches) {'counter-matched'} else {'counter-mismatch'}
    } catch { $r.status='read-failed' }
    return $r
}
