# Isolated hosted-runner cold/warm experiment. No release, no remote cache, no CUDA execution.
param(
    [Parameter(Mandatory=$true)][string]$Toolkit,
    [Parameter(Mandatory=$true)][string]$Sccache,
    [Parameter(Mandatory=$true)][string]$ExperimentRoot
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($ExperimentRoot)
$runner = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner + '\', [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $root)) { throw 'Use a new experiment root within the hosted runner temp directory' }
$Toolkit = (Resolve-Path -LiteralPath $Toolkit).ProviderPath
$Sccache = (Resolve-Path -LiteralPath $Sccache).ProviderPath
# Upstream sccache v0.23.0 cmdline.rs treats alternate argv[0] as compiler wrapper.
if ([IO.Path]::GetFileName($Sccache) -ine 'sccache.exe') { throw 'sccache must retain its standard basename' }
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -ne
    'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') {
    throw 'Pinned sccache executable SHA differs'
}
New-Item -ItemType Directory -Path $root | Out-Null
$cache = Join-Path $root 'compiler-cache'
$target = Join-Path $root 'target'
$out = Join-Path $root 'evidence'
New-Item -ItemType Directory -Path $cache,$out | Out-Null
# Keep the exact Release try_compile proof from the successful minimal probe.
# Only the isolated hosted experiment receives this init file.
if ($env:CMAKE_TOOLCHAIN_FILE) { throw 'Unexpected existing CMake toolchain override' }
$releaseProbe = Join-Path $root 'release-probe.cmake'
@'
set(CMAKE_TRY_COMPILE_CONFIGURATION Release CACHE STRING "Release cache experiment compiler probe")
message(STATUS "BurnCloud cache benchmark try_compile configuration: ${CMAKE_TRY_COMPILE_CONFIGURATION}")
'@ | Set-Content -LiteralPath $releaseProbe -Encoding ascii
$env:CMAKE_TOOLCHAIN_FILE = $releaseProbe.Replace('\','/')
$env:SCCACHE_ERROR_LOG = Join-Path $root 'sccache-local-error.log'
# Pinned upstream v0.23.0 server.rs emits each actual compile-failure marker
# at debug level. Keep raw logs private to the disposable hosted runner.
$env:SCCACHE_LOG = 'sccache::server=debug'
$env:SCCACHE_DIR = $cache
$env:SCCACHE_CACHE_SIZE = '5G'
$env:SCCACHE_GHA_ENABLED = 'false'
$env:SCCACHE_C_CUSTOM_CACHE_BUSTER = 'burncloud-sm86-v143-cuda13.0.2-local-ab-v1'
$env:SCCACHE_SERVER_PORT = [string](Get-Random -Minimum 43000 -Maximum 55000)
$env:RUSTC_WRAPPER = $Sccache
foreach ($language in @('C','CXX','CUDA')) {
    [Environment]::SetEnvironmentVariable("CMAKE_${language}_COMPILER_LAUNCHER", $Sccache.Replace('\','/'),'Process')
}
Remove-Item Env:SCCACHE_IGNORE_SERVER_IO_ERROR -ErrorAction SilentlyContinue
$source = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA) { throw 'Exact benchmark source unavailable' }
$tree = (git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0) { throw 'Tree unavailable' }
Write-Output "Sccache cold/warm exact source=$source tree=$tree"
& $Sccache --version
if ($LASTEXITCODE -ne 0) { throw 'sccache version query failed' }
& $Sccache --start-server
if ($LASTEXITCODE -ne 0) { throw 'sccache local server failed to start' }
try {
    foreach ($arm in @('cold','warm')) {
        if (Test-Path -LiteralPath $target) { throw 'Build target must be fresh for each arm' }
        & $Sccache --zero-stats
        if ($LASTEXITCODE -ne 0) { throw 'sccache stats reset failed' }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        # Existing full native static gate: never execute the candidate.
        # Use a new native shell for each arm: VS/CUDA environment mutation
        # inside the existing preflight must not alter the next arm's input.
        $pwsh = (Get-Process -Id $PID).Path
        & $pwsh -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'cuda-compile-preflight-windows.ps1') -Toolkit $Toolkit -Target $target -CacheExperimentShortCl
        $watch.Stop()
        if ($LASTEXITCODE -ne 0) { throw "Actual native $arm build failed" }
        $cacheFiles = @(Get-ChildItem "$target/release/build/llama-cpp-sys-*/out/build/CMakeCache.txt")
        if ($cacheFiles.Count -ne 1) { throw 'Expected exact unique CMake cache' }
        $actual = @{}
        foreach ($line in (Get-Content -LiteralPath $cacheFiles[0].FullName)) {
            if ($line -match '^([A-Za-z0-9_]+):[^=]+=(.*)$') { $actual[$Matches[1]] = $Matches[2] }
        }
        if ($actual['CMAKE_TRY_COMPILE_CONFIGURATION'] -cne 'Release') {
            throw 'Actual compiler test configuration was not Release'
        }
        foreach ($language in @('C','CXX','CUDA')) {
            $key = "CMAKE_${language}_COMPILER_LAUNCHER"
            if (-not $actual.ContainsKey($key) -or
                [IO.Path]::GetFullPath($actual[$key]) -ine [IO.Path]::GetFullPath($Sccache)) {
                throw "Actual $key does not select the pinned sccache executable"
            }
        }
        $statLines = @(& $Sccache --show-stats --stats-format=json)
        if ($LASTEXITCODE -ne 0) { throw 'sccache statistics unavailable' }
        $stats = ($statLines -join "`n") | ConvertFrom-Json -AsHashtable
        if ($stats.version -ne '0.23.0' -or $stats.stats.compile_requests -lt 1) { throw 'No real compiler requests observed' }
        # Retain bounded public-run metrics even when the strict failure gate rejects
        # an arm. Do not publish raw compiler logs, caches, environment, EXEs or DLLs.
        $counts = [ordered]@{
            compile_requests = $stats.stats.compile_requests
            requests_executed = $stats.stats.requests_executed
            cache_hits = $stats.stats.cache_hits.counts
            cache_misses = $stats.stats.cache_misses.counts
            advanced_hits = $stats.stats.cache_hits.adv_counts
            advanced_misses = $stats.stats.cache_misses.adv_counts
            cache_read_errors = $stats.stats.cache_read_errors
            cache_write_errors = $stats.stats.cache_write_errors
            compile_fails = $stats.stats.compile_fails
        }
        $failureLog = [ordered]@{
            scope = 'cumulative private runner log, bounded sanitized diagnostic'
            available = $false; compile_failed_markers = 0; process_error_markers = 0
            output_basenames = @(); note = 'No raw log or command line uploaded'
        }
        if (Test-Path -LiteralPath $env:SCCACHE_ERROR_LOG -PathType Leaf) {
            $logFile = Get-Item -LiteralPath $env:SCCACHE_ERROR_LOG
            if ($logFile.Length -le 33554432) {
                $sizes = [Collections.Generic.HashSet[string]]::new()
                try {
                    foreach ($logLine in [IO.File]::ReadLines($logFile.FullName)) {
                        if ($logLine -match '\[([^\]]{1,512})\]: compile result: compile failed') {
                            $failureLog.compile_failed_markers++
                            $base = [IO.Path]::GetFileName($Matches[1])
                            if ($base -match '^[A-Za-z0-9_.-]{1,120}$' -and $sizes.Count -lt 32) {
                                [void]$sizes.Add($base)
                            }
                        }
                        if ($logLine -match 'Compilation failed:') { $failureLog.process_error_markers++ }
                    }
                    $failureLog.output_basenames = @($sizes | Sort-Object)
                    $failureLog.available = $true
                } catch {
                    $failureLog.note = 'Log could not be read completely; counts are not authoritative'
                }
            } else { $failureLog.note = 'Private log exceeded 32 MiB; not read or uploaded' }
        }
        [ordered]@{
            source_sha = $source; source_tree = $tree; ci_run_id = $env:GITHUB_RUN_ID
            arm = $arm; elapsed_seconds = [Math]::Round($watch.Elapsed.TotalSeconds,3)
            build_exit_zero = $true; stats = $counts; failure_log = $failureLog
            result = 'diagnostic-only; not accepted A/B evidence'
        } | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $out "$arm-diagnostic.json") -Encoding utf8
        Write-Output "Observed $arm cache compiler failures=$($counts.compile_fails), requests=$($counts.compile_requests), read errors=$($counts.cache_read_errors), write errors=$($counts.cache_write_errors)"
        if ($stats.stats.compile_fails -ne 0) { throw "Actual $arm compiler cache reports failed requests" }
        $exe = Join-Path $target 'release/burncloud.exe'
        $map = Join-Path $target 'burncloud-link.map'
        $link = @(python (Join-Path $PSScriptRoot 'verify-windows-cuda-link.py') --binary $exe --linker-map $map --toolkit $Toolkit)
        if ($LASTEXITCODE -ne 0) { throw 'Independent PE/MAP static gate failed' }
        $linkage = ($link -join "`n") | ConvertFrom-Json -AsHashtable
        $cubins = @(& (Join-Path $Toolkit 'bin/cuobjdump.exe') --list-elf $exe)
        if ($LASTEXITCODE -ne 0) { throw 'Independent cuobjdump failed' }
        $count = @($cubins -match 'sm_86\.cubin').Count
        if ($count -lt 1 -or $linkage.result -ne 'static-evidence-pass') { throw 'Native CUDA evidence unavailable' }
        # No reuse of the final EXE: each arm rebuilt and linked from absent target.
        [ordered]@{
            source_sha = $source
            source_tree = $tree
            ci_run_id = $env:GITHUB_RUN_ID
            arm = $arm
            elapsed_seconds = [Math]::Round($watch.Elapsed.TotalSeconds,3)
            native_sm86_cubins = $count
            linkage = $linkage
            stats = $counts
            scope = 'native Windows build-only benchmark, no GPU execution or release'
        } | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $out "$arm.json") -Encoding utf8
        if ($arm -eq 'cold') {
            if ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Target is a reparse point' }
            Remove-Item -LiteralPath $target -Recurse -Force
            if (Test-Path -LiteralPath $target) { throw 'Cold build outputs not cleared' }
        }
    }
    python (Join-Path $PSScriptRoot 'summarize-native-cache-benchmark.py') --cold (Join-Path $out 'cold.json') --warm (Join-Path $out 'warm.json') --out (Join-Path $out 'comparison.json')
    if ($LASTEXITCODE -ne 0) { throw 'Invalid cold/warm benchmark evidence' }
} finally {
    & $Sccache --stop-server | Out-Null
}
