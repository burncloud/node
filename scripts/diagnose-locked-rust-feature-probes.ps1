# Reproduce exact locked dependency feature probes on stable Rust 1.92, with
# and without the real pinned wrapper. No product build, cache bypass or GPU.
param([Parameter(Mandatory=$true)][string]$Sccache,
      [Parameter(Mandatory=$true)][string]$DiagnosticRoot)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($DiagnosticRoot)
$runner=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $root)) { throw 'Expected fresh feature probe root' }
$Sccache=(Resolve-Path -LiteralPath $Sccache).ProviderPath
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') { throw 'Pinned sccache differs' }
$source=(git rev-parse HEAD).Trim();$tree=(git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA -or $tree -notmatch '^[0-9a-f]{40}$') { throw 'Exact feature probe identity unavailable' }
$rust=(rustup which rustc --toolchain 1.92.0).Trim()
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $rust -PathType Leaf)) { throw 'Pinned native Rust compiler unavailable' }
$version=@(& $rust -vV)
if ($LASTEXITCODE -ne 0 -or $version -notcontains 'release: 1.92.0' -or $version -notcontains 'host: x86_64-pc-windows-msvc') { throw 'Unexpected Rust compiler host/version' }
Remove-Item Env:RUSTC_BOOTSTRAP,Env:RUSTC_WRAPPER,Env:RUSTC_WORKSPACE_WRAPPER,Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $root | Out-Null
$record=[ordered]@{source_sha=$source;source_tree=$tree;ci_run_id=$env:GITHUB_RUN_ID;result='incomplete';
    scope='exact locked stable/nightly feature probe unit invocations; not full build attribution, GPU or speed claim';
    rust_version='1.92.0';target='x86_64-pc-windows-msvc';stages=[ordered]@{}}
$running=$false
try {
    . (Join-Path $PSScriptRoot 'read-sccache-arm-log.ps1')
    $crates=@(
        @{name='anyhow';version='1.0.105';bytes=49005;sha='2cb931c189b85683d69a5cfad41d4d418671e1ac413dd209f3f2fc31e3cfd902'},
        @{name='proc-macro2';version='1.0.107';bytes=59588;sha='985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9'},
        @{name='thiserror';version='2.0.24';bytes=29509;sha='c21300cb2a837045128c2d4c73955e9e85128ad08d789c1b41c24ee1b116d8d6'}
    )
    $lock=Get-Content -LiteralPath 'Cargo.lock' -Raw
    foreach ($c in $crates) {
        $pattern='(?m)^name = "'+[regex]::Escape($c.name)+'"\r?\nversion = "'+[regex]::Escape($c.version)+'"\r?\nsource = "registry\+https://github.com/rust-lang/crates.io-index"\r?\nchecksum = "'+$c.sha+'"'
        if ($lock -notmatch $pattern) { throw 'Exact feature probe crate absent in locked graph' }
        $prefix="$($c.name)-$($c.version)";$archive=Join-Path $root "$prefix.crate"
        curl.exe -fLsS --max-time 60 --max-filesize $c.bytes "https://static.crates.io/crates/$($c.name)/$prefix.crate" -o $archive
        if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $archive).Length -ne $c.bytes -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $c.sha) { throw 'Pinned feature probe crate differs' }
        python -c "import pathlib,sys,tarfile; t=tarfile.open(sys.argv[1]); m=t.getmembers(); assert 0<len(m)<1000 and sum(x.size for x in m)<16777216; assert all((x.isfile() or x.isdir()) and pathlib.PurePosixPath(x.name).parts[0]==sys.argv[3] and '..' not in pathlib.PurePosixPath(x.name).parts and not pathlib.PurePosixPath(x.name).is_absolute() for x in m); t.extractall(sys.argv[2],members=m,filter='data')" $archive $root $prefix
        if ($LASTEXITCODE -ne 0) { throw 'Pinned crate extraction refused' }
    }
    $record.locked_crates=@($crates | ForEach-Object {[ordered]@{name=$_.name;version=$_.version;sha256=$_.sha}})
    $env:SCCACHE_DIR=Join-Path $root 'local-cache';$env:SCCACHE_CACHE_SIZE='128M';$env:SCCACHE_GHA_ENABLED='false';$env:SCCACHE_SERVER_PORT=[string](Get-Random -Minimum 43000 -Maximum 55000)
    $env:SCCACHE_ERROR_LOG=Join-Path $root 'probes.log';$env:SCCACHE_LOG='sccache::server=debug';$env:SCCACHE_ERROR_LOG_MAX_SIZE='16M'
    Remove-Item Env:SCCACHE_IGNORE_SERVER_IO_ERROR -ErrorAction SilentlyContinue
    & $Sccache --start-server
    if ($LASTEXITCODE -ne 0) { throw 'Pinned probe cache server failed to start' }
    $running=$true
    $cases=@(
      @{name='anyhow_unstable';crate='anyhow';file='anyhow-1.0.105/src/nightly.rs';edition='2018';cfg='anyhow_build_probe';negative=$true},
      @{name='proc_macro2_unstable';crate='proc_macro2';file='proc-macro2-1.0.107/src/probe/proc_macro_span.rs';edition='2021';cfg='procmacro2_build_probe';negative=$true},
      @{name='thiserror_unstable';crate='thiserror';file='thiserror-2.0.24/build/probe.rs';edition='2018';cfg='';negative=$true},
      @{name='proc_macro2_stable_location';crate='proc_macro2';file='proc-macro2-1.0.107/src/probe/proc_macro_span_location.rs';edition='2021';cfg='procmacro2_build_probe';negative=$false},
      @{name='proc_macro2_stable_file';crate='proc_macro2';file='proc-macro2-1.0.107/src/probe/proc_macro_span_file.rs';edition='2021';cfg='procmacro2_build_probe';negative=$false}
    )
    $totalFails=0
    foreach ($case in $cases) {
        $src=Join-Path $root $case.file
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw 'Expected locked probe source missing' }
        $directOut=Join-Path $root "$($case.name)-direct";$cachedOut=Join-Path $root "$($case.name)-cached"
        New-Item -ItemType Directory -Path $directOut,$cachedOut | Out-Null
        $common=@("--edition=$($case.edition)","--crate-name=$($case.crate)",'--crate-type=lib','--cap-lints=allow','--emit=dep-info,metadata','--target','x86_64-pc-windows-msvc')
        if ($case.cfg) { $common+= "--cfg=$($case.cfg)" }
        $stderr=Join-Path $root "$($case.name)-direct.stderr"
        $old=$PSNativeCommandUseErrorActionPreference
        try {
            $PSNativeCommandUseErrorActionPreference=$false
            & $rust @common --out-dir $directOut $src 2>$stderr
            $directCode=$LASTEXITCODE
        } finally {$PSNativeCommandUseErrorActionPreference=$old}
        $raw=Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue
        # A successful stable probe can produce an empty stderr, for which
        # PowerShell Get-Content -Raw returns null. No error code is then correct.
        $codes=@()
        if ($null -ne $raw -and $raw.Length -gt 0) {
            $codes=@([regex]::Matches($raw,'\bE\d{4}\b') | ForEach-Object {$_.Value} | Sort-Object -Unique)
        }
        if (($case.negative -and ($directCode -eq 0 -or $codes -notcontains 'E0554')) -or (-not $case.negative -and $directCode -ne 0)) { throw 'Unexpected stable feature probe result' }
        & $Sccache --zero-stats | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Probe cache counters unavailable' }
        try {
            $PSNativeCommandUseErrorActionPreference=$false
            & $Sccache $rust @common --out-dir $cachedOut $src 2>$null
            $cacheCode=$LASTEXITCODE
        } finally {$PSNativeCommandUseErrorActionPreference=$old}
        $lines=@(& $Sccache --show-stats --stats-format=json)
        if ($LASTEXITCODE -ne 0) { throw 'Probe counter read failed' }
        $stats=($lines -join "`n") | ConvertFrom-Json -AsHashtable
        if ($stats.version -cne '0.23.0' -or $stats.stats.compile_requests -lt 1 -or $null -eq $stats.stats.compile_fails) { throw 'Actual cached feature probe not observed' }
        $totalFails+=[int]$stats.stats.compile_fails
        $record.stages[$case.name]=[ordered]@{expected_stable_rejection=$case.negative;direct_exit_code=$directCode;direct_error_codes=$codes;
            cache_exit_code=$cacheCode;compile_requests=$stats.stats.compile_requests;compile_fails=$stats.stats.compile_fails;
            cache_read_errors=$stats.stats.cache_read_errors;cache_write_errors=$stats.stats.cache_write_errors}
        if (($case.negative -and $cacheCode -eq 0) -or (-not $case.negative -and $cacheCode -ne 0)) { throw 'Cache changed expected compiler outcome' }
    }
    & $Sccache --stop-server | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Feature probe cache shutdown failed' }
    $running=$false
    $record.cache_log=Read-SccacheArmLog $env:SCCACHE_ERROR_LOG $totalFails
    if (-not $record.cache_log.count_matches) { throw 'Feature probe log/counter mismatch' }
    $record.total_compile_fails=$totalFails
    $record.result='feature-probe-diagnostics-completed'
} finally {
    if ($running) { & $Sccache --stop-server | Out-Null }
    $record | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'feature-probe-diagnostic.json') -Encoding utf8
}
