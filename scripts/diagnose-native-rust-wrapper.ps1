# Hosted Windows diagnostic: isolate the locked seed Rust build with only
# RUSTC_WRAPPER, without llama.cpp, CUDA, compiler-launcher or full A/B.
param([Parameter(Mandatory=$true)][string]$Sccache,
      [Parameter(Mandatory=$true)][string]$DiagnosticRoot,
      [switch]$IsolateLockedProbes)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($DiagnosticRoot)
$runner=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $root)) { throw 'Expected new isolated Rust wrapper root' }
$Sccache=(Resolve-Path -LiteralPath $Sccache).ProviderPath
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') { throw 'Pinned sccache executable differs' }
$source=(git rev-parse HEAD).Trim()
$tree=(git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA -or $tree -notmatch '^[0-9a-f]{40}$') { throw 'Exact Rust diagnostic identity unavailable' }
New-Item -ItemType Directory -Path $root | Out-Null
$report=[ordered]@{source_sha=$source;source_tree=$tree;ci_run_id=$env:GITHUB_RUN_ID;result='incomplete';
  scope='locked native Windows seed build only, Rust wrapper isolated; no llama.cpp, CUDA, full A/B, runtime or speed claim'}
$running=$false
try {
    . (Join-Path $PSScriptRoot 'read-sccache-arm-log.ps1')
    # Do not print dependency output or environment. Ensure the locked seed
    # graph does not select the llama inference crate before building.
    $deps=@(cargo tree --locked --no-default-features -e normal,build)
    if ($LASTEXITCODE -ne 0 -or ($deps -match 'llama-cpp|llama_cpp')) { throw 'Seed graph failed or contains inference dependency' }
    $report.seed_graph_without_llama=$true
    foreach ($language in @('C','CXX','CUDA')) {
        [Environment]::SetEnvironmentVariable("CMAKE_${language}_COMPILER_LAUNCHER",$null,'Process')
    }
    Remove-Item Env:RUSTC_WORKSPACE_WRAPPER -ErrorAction SilentlyContinue
    Remove-Item Env:SCCACHE_IGNORE_SERVER_IO_ERROR -ErrorAction SilentlyContinue
    $env:RUSTC_WRAPPER=$Sccache
    if ($IsolateLockedProbes) {
        $wrapper=@(& (Join-Path $PSScriptRoot 'prepare-locked-rust-probe-wrapper.ps1') -Root (Join-Path $root 'wrapper') -Sccache $Sccache)
        if ($wrapper.Count -lt 1 -or -not (Test-Path -LiteralPath $wrapper[-1] -PathType Leaf)) { throw 'Pinned wrapper setup failed' }
        $env:RUSTC_WRAPPER=$wrapper[-1]
        $env:RUSTC=$env:BURNCLOUD_PROBE_RUSTC
        if ($env:CARGO_ENCODED_RUSTFLAGS -or $env:RUSTFLAGS) { throw 'Unexpected compiler flag override in isolated experiment' }
        $report.probe_wrapper_sha256=(Get-FileHash -LiteralPath $env:RUSTC_WRAPPER -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $env:CARGO_TARGET_DIR=Join-Path $root 'target'
    $env:CARGO_BUILD_JOBS='3'
    $env:SCCACHE_DIR=Join-Path $root 'compiler-cache'
    $env:SCCACHE_CACHE_SIZE='2G'
    $env:SCCACHE_GHA_ENABLED='false'
    $env:SCCACHE_SERVER_PORT=[string](Get-Random -Minimum 43000 -Maximum 55000)
    $env:SCCACHE_ERROR_LOG=Join-Path $root 'rust-wrapper.log'
    $env:SCCACHE_LOG='sccache::server=debug'
    $env:SCCACHE_ERROR_LOG_MAX_SIZE='32M'
    & $Sccache --start-server
    if ($LASTEXITCODE -ne 0) { throw 'Rust cache server failed to start' }
    $running=$true
    & $Sccache --zero-stats | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Rust cache stats reset failed' }
    $watch=[Diagnostics.Stopwatch]::StartNew();$old=$PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference=$false
        cargo build --locked --release --no-default-features --bin burncloud
        $code=$LASTEXITCODE
    } finally {$PSNativeCommandUseErrorActionPreference=$old;$watch.Stop()}
    $report.build_exit_code=$code
    $report.elapsed_s=[Math]::Round($watch.Elapsed.TotalSeconds,3)
    $lines=@(& $Sccache --show-stats --stats-format=json)
    if ($LASTEXITCODE -ne 0) { throw 'Rust wrapper counters unavailable' }
    $stats=($lines -join "`n") | ConvertFrom-Json -AsHashtable
    if ($stats.version -cne '0.23.0' -or $null -eq $stats.stats.compile_requests -or $null -eq $stats.stats.compile_fails) { throw 'Invalid Rust cache counters' }
    $report.stats=[ordered]@{compile_requests=$stats.stats.compile_requests;compile_fails=$stats.stats.compile_fails;
        requests_executed=$stats.stats.requests_executed;cache_read_errors=$stats.stats.cache_read_errors;
        cache_write_errors=$stats.stats.cache_write_errors;advanced_hits=$stats.stats.cache_hits.adv_counts;
        advanced_misses=$stats.stats.cache_misses.adv_counts}
    & $Sccache --stop-server | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Rust cache shutdown failed' }
    $running=$false
    $report.cache_log=Read-SccacheArmLog $env:SCCACHE_ERROR_LOG ([int]$stats.stats.compile_fails)
    $binary=Join-Path $env:CARGO_TARGET_DIR 'release/burncloud.exe'
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Actual seed build failed' }
    if ($stats.stats.compile_requests -lt 1 -or -not $report.cache_log.count_matches) { throw 'Rust wrapper observation unavailable' }
    if ($IsolateLockedProbes) {
        $files=@(Get-ChildItem -LiteralPath $env:BURNCLOUD_PROBE_AUDIT -File)
        $receipts=@($files | ForEach-Object {Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json -AsHashtable})
        $report.direct_probe_receipts=$receipts
        $ids=@($receipts | ForEach-Object {$_.id} | Sort-Object)
        if ($files.Count -ne 3 -or ($ids -join ',') -cne 'anyhow_unstable,proc_macro2_unstable,thiserror_unstable' -or
            @($receipts | Where-Object {$_.exit -ne 1 -or $_.e0554 -ne $true}).Count -ne 0 -or
            $stats.stats.compile_fails -ne 0 -or $stats.stats.cache_read_errors -ne 0 -or $stats.stats.cache_write_errors -ne 0) {
            throw 'Exact unstable probe receipts or unexplained compiler/cache errors failed'
        }
        $report.result='locked-probe-isolation-seed-completed'
    } else {
        $report.result='rust-wrapper-diagnostics-completed'
    }
} finally {
    if ($running) { & $Sccache --stop-server | Out-Null }
    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'rust-wrapper-diagnostic.json') -Encoding utf8
}
