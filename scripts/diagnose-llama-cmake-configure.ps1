# Configure-only replica of the pinned llama-cpp-sys native CUDA setup.
# This does not build or execute llama.cpp and cannot prove full A/B performance.
param(
    [Parameter(Mandatory=$true)][string]$Sccache,
    [Parameter(Mandatory=$true)][string]$DiagnosticRoot,
    [Parameter(Mandatory=$true)][string]$FocusedSyntaxLog
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($DiagnosticRoot)
$runner=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $root)) { throw 'Expected fresh configure-only root in runner temp' }
$Sccache=(Resolve-Path -LiteralPath $Sccache).ProviderPath
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') { throw 'Pinned compiler cache differs' }
foreach ($p in @($env:CMAKE_CUDA_COMPILER,$env:CMAKE_CUDA_HOST_COMPILER,$env:CMAKE_MAKE_PROGRAM,$env:CMAKE_TOOLCHAIN_FILE)) {
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { throw 'Native compiler probe environment unavailable' }
}
$source=(git rev-parse HEAD).Trim()
$tree=(git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA -or $tree -notmatch '^[0-9a-f]{40}$') { throw 'Exact source unavailable' }
New-Item -ItemType Directory -Path $root | Out-Null
$report=[ordered]@{source_sha=$source;source_tree=$tree;ci_run_id=$env:GITHUB_RUN_ID;result='incomplete';
    scope='configure-only replica of pinned llama.cpp options; not exact Cargo build, GPU, full A/B or failure attribution';
    crate_sha256='e9bea77fde41bbc15a278891cd5edd2ba07c5260d162614b41080ba1f100b39b'}
$running=$false
try {
    . (Join-Path $PSScriptRoot 'read-sccache-arm-log.ps1')
    $syntax=Read-SccacheArmLog $FocusedSyntaxLog 1
    $report.known_syntax_classifier=[ordered]@{log_available=$syntax.available;counter_matches=$syntax.count_matches;
        expected_msvc_C2059_observed=($syntax.msvc_error_codes -contains 'C2059')}
    $crate=Join-Path $root 'llama-cpp-sys-2-0.1.161.crate'
    curl.exe -fLsS --max-time 120 --max-filesize 5834269 'https://static.crates.io/crates/llama-cpp-sys-2/llama-cpp-sys-2-0.1.161.crate' -o $crate
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $crate).Length -ne 5834269 -or (Get-FileHash -LiteralPath $crate -Algorithm SHA256).Hash.ToLowerInvariant() -cne $report.crate_sha256) { throw 'Pinned llama.cpp crate differs' }
    $extract=Join-Path $root 'source'
    New-Item -ItemType Directory -Path $extract | Out-Null
    # Strict bounded regular files/dirs only, exact crate contents checked above.
    python -c "import sys,tarfile,pathlib; t=tarfile.open(sys.argv[1]); m=t.getmembers(); assert 0<len(m)<10000 and sum(x.size for x in m)<134217728; assert all((x.isfile() or x.isdir()) and pathlib.PurePosixPath(x.name).parts[0]=='llama-cpp-sys-2-0.1.161' and '..' not in pathlib.PurePosixPath(x.name).parts and not pathlib.PurePosixPath(x.name).is_absolute() for x in m); t.extractall(sys.argv[2],members=m,filter='data')" $crate $extract
    if ($LASTEXITCODE -ne 0) { throw 'Pinned crate extraction refused' }
    $llama=Join-Path $extract 'llama-cpp-sys-2-0.1.161/llama.cpp'
    if (-not (Test-Path -LiteralPath (Join-Path $llama 'CMakeLists.txt') -PathType Leaf)) { throw 'Pinned llama source missing' }
    $env:SCCACHE_DIR=Join-Path $root 'compiler-cache'
    $env:SCCACHE_CACHE_SIZE='512M'
    $env:SCCACHE_GHA_ENABLED='false'
    $env:SCCACHE_SERVER_PORT=[string](Get-Random -Minimum 43000 -Maximum 55000)
    $env:SCCACHE_ERROR_LOG=Join-Path $root 'configure-sccache.log'
    $env:SCCACHE_LOG='sccache::server=debug'
    $env:SCCACHE_ERROR_LOG_MAX_SIZE='16M'
    & $Sccache --start-server
    if ($LASTEXITCODE -ne 0) { throw 'Configure cache server failed to start' }
    $running=$true
    & $Sccache --zero-stats | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Configure counters unavailable' }
    $launcher=$Sccache.Replace('\','/')
    $build=Join-Path $root 'build'
    $cl=$env:CMAKE_CUDA_HOST_COMPILER
    # Match locked crate's key CUDA/CPU switches and target profile. This is not a
    # claim to recreate every cmake-rs or cc-rs implicit flag or Cargo build step.
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $old=$PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference=$false
        cmake -S $llama -B $build -G Ninja "-DCMAKE_MAKE_PROGRAM=$env:CMAKE_MAKE_PROGRAM" `
            "-DCMAKE_C_COMPILER=$cl" "-DCMAKE_CXX_COMPILER=$cl" "-DCMAKE_CUDA_COMPILER=$env:CMAKE_CUDA_COMPILER" `
            "-DCMAKE_CUDA_HOST_COMPILER=$cl" "-DCMAKE_C_COMPILER_LAUNCHER=$launcher" "-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher" `
            "-DCMAKE_CUDA_COMPILER_LAUNCHER=$launcher" "-DCMAKE_TOOLCHAIN_FILE=$env:CMAKE_TOOLCHAIN_FILE" `
            '-DCMAKE_BUILD_TYPE=Release' '-DCMAKE_CUDA_ARCHITECTURES=86-real' '-DCMAKE_C_FLAGS=/O2 /DNDEBUG /Ob2' `
            '-DCMAKE_CXX_FLAGS=/O2 /DNDEBUG /Ob2' '-DBUILD_SHARED_LIBS=OFF' '-DGGML_CUDA=ON' '-DGGML_CUDA_NCCL=OFF' `
            '-DGGML_NATIVE=OFF' '-DGGML_OPENMP=OFF' '-DGGML_WEBGPU=OFF' '-DLLAMA_BUILD_TESTS=OFF' `
            '-DLLAMA_BUILD_EXAMPLES=OFF' '-DLLAMA_BUILD_SERVER=OFF' '-DLLAMA_BUILD_TOOLS=OFF' '-DLLAMA_BUILD_APP=OFF' `
            '-DLLAMA_BUILD_COMMON=ON' '-DLLAMA_CURL=OFF'
        $code=$LASTEXITCODE
    } finally {$PSNativeCommandUseErrorActionPreference=$old;$watch.Stop()}
    $report.configure_exit_code=$code
    $report.configure_elapsed_s=[Math]::Round($watch.Elapsed.TotalSeconds,3)
    $lines=@(& $Sccache --show-stats --stats-format=json)
    if ($LASTEXITCODE -ne 0) { throw 'Configure cache stats unavailable' }
    $stats=($lines -join "`n") | ConvertFrom-Json -AsHashtable
    if ($stats.version -cne '0.23.0' -or $null -eq $stats.stats.compile_requests -or $null -eq $stats.stats.compile_fails) { throw 'Invalid configure cache stats' }
    $report.stats=[ordered]@{compile_requests=$stats.stats.compile_requests;compile_fails=$stats.stats.compile_fails;
        cache_read_errors=$stats.stats.cache_read_errors;cache_write_errors=$stats.stats.cache_write_errors}
    & $Sccache --stop-server | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Configure cache shutdown failed' }
    $running=$false
    $report.cache_log=Read-SccacheArmLog $env:SCCACHE_ERROR_LOG ([int]$stats.stats.compile_fails)
    $configureLog=Join-Path $build 'CMakeFiles/CMakeConfigureLog.yaml'
    $probeReceipt=Join-Path $root 'configure-events.json'
    python (Join-Path $PSScriptRoot 'summarize-cmake-configure-probes.py') $configureLog $probeReceipt
    if ($LASTEXITCODE -ne 0) { throw 'Bounded CMake configure-event summary failed' }
    $report.configure_events=Get-Content -LiteralPath $probeReceipt -Raw | ConvertFrom-Json -AsHashtable
    if ($code -ne 0) { throw 'Pinned llama configure-only replica failed' }
    if ($stats.stats.compile_requests -lt 1 -or -not $report.cache_log.count_matches) { throw 'Configure cache observation unavailable' }
    $report.result='configure-diagnostics-completed'
} finally {
    if ($running) { & $Sccache --stop-server | Out-Null }
    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'configure-diagnostic.json') -Encoding utf8
}
