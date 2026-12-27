# Experimental focused compiler-counter diagnostics on an isolated hosted Windows runner.
# Requires the verified CUDA/MSVC environment left by the existing minimal build probe.
param(
    [Parameter(Mandatory=$true)][string]$Sccache,
    [Parameter(Mandatory=$true)][string]$DiagnosticRoot
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($DiagnosticRoot)
$runner = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner + '\',[StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $root)) { throw 'Expected a new diagnostic root in runner temp' }
$Sccache = (Resolve-Path -LiteralPath $Sccache).ProviderPath
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -ne
    'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') {
    throw 'Pinned compiler cache checksum differs'
}
$cl = $env:CMAKE_CUDA_HOST_COMPILER
foreach ($p in @($cl,$env:CMAKE_CUDA_COMPILER,$env:CMAKE_MAKE_PROGRAM,$env:CMAKE_TOOLCHAIN_FILE)) {
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { throw 'Verified native probe environment unavailable' }
}
$source = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA) { throw 'Exact source unavailable' }
$tree = (git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $tree -notmatch '^[0-9a-f]{40}$') { throw 'Exact tree unavailable' }
New-Item -ItemType Directory -Path $root | Out-Null
$record = [ordered]@{ source_sha=$source; source_tree=$tree; ci_run_id=$env:GITHUB_RUN_ID
    result='incomplete'; scope='focused compiler counter diagnostics; no product build, GPU execution or speed claim'
    stages=[ordered]@{} }
function Reset-CacheCounters {
    & $Sccache --zero-stats | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot reset compiler counters' }
}
function Save-CacheCounters([string]$Stage,[int]$ExitCode) {
    $lines = @(& $Sccache --show-stats --stats-format=json)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot recover compiler counters' }
    $stats = ($lines -join "`n") | ConvertFrom-Json -AsHashtable
    if ($stats.version -ne '0.23.0' -or $null -eq $stats.stats.compile_requests -or $stats.stats.compile_requests -lt 0 -or
        $null -eq $stats.stats.compile_fails) { throw 'Actual compiler counters missing' }
    # Explicit numeric counters/maps only; no raw compiler command lines or logs.
    $record.stages[$Stage] = [ordered]@{
        exit_code=$ExitCode; compile_requests=$stats.stats.compile_requests
        requests_executed=$stats.stats.requests_executed; compile_fails=$stats.stats.compile_fails
        cache_read_errors=$stats.stats.cache_read_errors; cache_write_errors=$stats.stats.cache_write_errors
        cache_hits=$stats.stats.cache_hits.counts; cache_misses=$stats.stats.cache_misses.counts
    }
    Write-Output "Stage $Stage compiler failures=$($stats.stats.compile_fails) requests=$($stats.stats.compile_requests) exit=$ExitCode"
}
# Reset counters between distinct experiments so a deliberately rejected feature
# check cannot be confused with an unexplained failure in a clean build.
try {
    $mixed = Join-Path $root 'mixed'
    New-Item -ItemType Directory -Path $mixed | Out-Null
    @'
cmake_minimum_required(VERSION 3.25)
project(cache_diagnostic LANGUAGES C CXX CUDA)
add_library(cache_c STATIC probe.c)
add_library(cache_cpp STATIC probe.cpp)
add_library(cache_cuda STATIC probe.cu)
'@ | Set-Content -LiteralPath (Join-Path $mixed 'CMakeLists.txt') -Encoding ascii
    'int burncloud_probe_c(void) { return 1; }' | Set-Content -LiteralPath (Join-Path $mixed 'probe.c') -Encoding ascii
    'int burncloud_probe_cpp() { return 2; }' | Set-Content -LiteralPath (Join-Path $mixed 'probe.cpp') -Encoding ascii
    '__global__ void probe(int* out) { out[threadIdx.x] = threadIdx.x; }' | Set-Content -LiteralPath (Join-Path $mixed 'probe.cu') -Encoding ascii
    $build = Join-Path $root 'mixed-build'
    $launcher = $Sccache.Replace('\','/')
    Reset-CacheCounters
    cmake -S $mixed -B $build -G Ninja "-DCMAKE_MAKE_PROGRAM=$env:CMAKE_MAKE_PROGRAM" `
        "-DCMAKE_C_COMPILER=$cl" "-DCMAKE_CXX_COMPILER=$cl" "-DCMAKE_CUDA_COMPILER=$env:CMAKE_CUDA_COMPILER" `
        "-DCMAKE_CUDA_HOST_COMPILER=$cl" "-DCMAKE_C_COMPILER_LAUNCHER=$launcher" `
        "-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher" "-DCMAKE_CUDA_COMPILER_LAUNCHER=$launcher" `
        '-DCMAKE_CUDA_ARCHITECTURES=86-real' '-DCMAKE_BUILD_TYPE=Release'
    $code = $LASTEXITCODE
    Save-CacheCounters 'mixed_configure' $code
    if ($code -ne 0) { throw 'Mixed compiler configure failed' }
    Reset-CacheCounters
    cmake --build $build --verbose
    $code = $LASTEXITCODE
    Save-CacheCounters 'mixed_compile' $code
    if ($code -ne 0 -or $record.stages['mixed_compile'].compile_requests -lt 1) { throw 'Mixed compiler build or actual cache observation failed' }
    foreach ($lib in @('cache_c.lib','cache_cpp.lib','cache_cuda.lib')) {
        if (-not (Test-Path -LiteralPath (Join-Path $build $lib) -PathType Leaf)) { throw 'Missing mixed compiler output' }
    }
    # Deliberately unsupported C feature check, under the same compiler cache.
    # This is a negative control, never a successful product compiler request.
    $negative = Join-Path $root 'negative'
    New-Item -ItemType Directory -Path $negative | Out-Null
    @'
cmake_minimum_required(VERSION 3.25)
project(cache_negative LANGUAGES C)
include(CheckCSourceCompiles)
check_c_source_compiles("#error deliberate synthetic negative feature probe" EXPECTED_REJECT)
if(EXPECTED_REJECT)
  message(FATAL_ERROR "bad feature must be rejected")
endif()
'@ | Set-Content -LiteralPath (Join-Path $negative 'CMakeLists.txt') -Encoding ascii
    Reset-CacheCounters
    cmake -S $negative -B (Join-Path $root 'negative-build') -G Ninja "-DCMAKE_MAKE_PROGRAM=$env:CMAKE_MAKE_PROGRAM" `
      "-DCMAKE_C_COMPILER=$cl" "-DCMAKE_C_COMPILER_LAUNCHER=$launcher" '-DCMAKE_BUILD_TYPE=Release'
    $code = $LASTEXITCODE
    Save-CacheCounters 'expected_feature_rejection' $code
    # CMake's try_compile may omit the launcher for this feature probe (actual
    # previous diagnostic observed zero requests). Preserve that observation.
    if ($code -ne 0) { throw 'Feature-check harness failed' }
    $cache = Join-Path $root 'negative-build/CMakeCache.txt'
    if (-not (Select-String -LiteralPath $cache -Pattern '^EXPECTED_REJECT:INTERNAL=$' -Quiet)) {
        throw 'Expected negative CMake feature outcome absent'
    }
    # Distinguish a normal CMake rejection from an actual rejected compiler
    # request submitted through the pinned cache wrapper. This deliberately bad
    # C fixture is isolated; an accepted compile or missing observation fails.
    $badSource = Join-Path $root 'expected-fail.c'
    $badObject = Join-Path $root 'expected-fail.obj'
    '#error intentional synthetic compiler failure' | Set-Content -LiteralPath $badSource -Encoding ascii
    Reset-CacheCounters
    $oldNativePreference = $PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference = $false
        & $Sccache $cl /nologo /c /O2 /MD "/Fo$badObject" $badSource
        $code = $LASTEXITCODE
    } finally { $PSNativeCommandUseErrorActionPreference = $oldNativePreference }
    Save-CacheCounters 'explicit_negative_compiler' $code
    if ($code -eq 0 -or (Test-Path -LiteralPath $badObject) -or
        $record.stages['explicit_negative_compiler'].compile_requests -lt 1) {
        throw 'Direct compiler negative control was not actually rejected/observed'
    }
    # A syntax error survives preprocessing, unlike #error. Require the
    # actual compile-failure counter to increment, for log readback control.
    $syntaxSource = Join-Path $root 'expected-syntax-fail.c'
    $syntaxObject = Join-Path $root 'expected-syntax-fail.obj'
    'int burncloud_syntax_error(void) { return 1 + ; }' | Set-Content -LiteralPath $syntaxSource -Encoding ascii
    Reset-CacheCounters
    $oldNativePreference = $PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference = $false
        & $Sccache $cl /nologo /c /O2 /MD "/Fo$syntaxObject" $syntaxSource
        $code = $LASTEXITCODE
    } finally { $PSNativeCommandUseErrorActionPreference = $oldNativePreference }
    Save-CacheCounters 'explicit_syntax_negative' $code
    if ($code -eq 0 -or (Test-Path -LiteralPath $syntaxObject) -or
        $record.stages['explicit_syntax_negative'].compile_requests -lt 1 -or
        $record.stages['explicit_syntax_negative'].compile_fails -lt 1) {
        throw 'Actual syntax failure was not recorded by cache counter'
    }
    # Exercise isolated actual Rust compiler wrapper (no dependency/no network).
    $rust = Join-Path $root 'rust'
    New-Item -ItemType Directory -Path (Join-Path $rust 'src') -Force | Out-Null
    @'
[package]
name = "cache_diagnostic"
version = "0.1.0"
edition = "2024"
'@ | Set-Content -LiteralPath (Join-Path $rust 'Cargo.toml') -Encoding ascii
    'pub fn diagnostic() -> u32 { 42 }' | Set-Content -LiteralPath (Join-Path $rust 'src/lib.rs') -Encoding ascii
    $env:RUSTC_WRAPPER = $Sccache
    $env:CARGO_TARGET_DIR = Join-Path $root 'rust-target'
    cargo generate-lockfile --offline --manifest-path (Join-Path $rust 'Cargo.toml')
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic Rust lockfile creation failed' }
    Reset-CacheCounters
    cargo build --offline --locked --release --manifest-path (Join-Path $rust 'Cargo.toml')
    $code = $LASTEXITCODE
    Save-CacheCounters 'rust_compile' $code
    if ($code -ne 0 -or $record.stages['rust_compile'].compile_requests -lt 1 -or -not (Test-Path -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/libcache_diagnostic.rlib'))) {
        throw 'Actual synthetic Rust build failed'
    }
    $record.result='diagnostics-completed'
} finally {
    $record | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'diagnostics.json') -Encoding utf8
}
