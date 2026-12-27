# Test-only, same disposable public hosted runner; not a production cache.
# Never publish a cache archive, binary, target output or credentials.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:GITHUB_REF -cne 'refs/heads/test/ci-cpu-target-cache-20261227') {
    throw 'Run only on the dedicated native Windows hosted experiment branch'
}
$workspace = [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
if ([IO.Path]::GetFullPath((Get-Location).Path) -ine $workspace) { throw 'Wrong checkout' }
$source = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $source -cne $env:GITHUB_SHA) { throw 'Exact source unavailable' }
$tree = (git rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0) { throw 'Exact tree unavailable' }
$lock = (Get-FileHash -LiteralPath 'Cargo.lock' -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = (Get-FileHash -LiteralPath 'Cargo.toml' -Algorithm SHA256).Hash.ToLowerInvariant()
$rustVersion=@(rustc -vV)
if ($LASTEXITCODE -ne 0 -or $rustVersion.Count -lt 2) { throw 'Rust toolchain identity unavailable' }
$cmakeVersion=@(cmake --version)[0]
if ($LASTEXITCODE -ne 0) { throw 'CMake identity unavailable' }
$hostMemory=[int64](Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize*1024
$hostCpu=[Environment]::ProcessorCount
if ($hostMemory -le 0 -or $hostCpu -le 0) { throw 'Host capacity unavailable' }
$root = Join-Path $env:RUNNER_TEMP 'burncloud-cpu-cache-lab'
$target = Join-Path $root 'target'
$out = Join-Path $root 'evidence'
$archive = Join-Path $root 'dependencies.tar'
if (Test-Path -LiteralPath $root) { throw 'Cache laboratory must be fresh' }
New-Item -ItemType Directory -Path $out | Out-Null
$env:CARGO_TARGET_DIR = $target
$env:CARGO_INCREMENTAL='0'
# No global cache, target reuse, external provider, or compiler wrapper.
if ($env:RUSTC_WRAPPER -or $env:RUSTC_WORKSPACE_WRAPPER) { throw 'Unexpected compiler wrapper' }
$chatPin='f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57'
$embedPin='797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'
$chat=Join-Path $root 'chat.gguf'
$embed=Join-Path $root 'embed.gguf'
curl.exe -fLsS --retry 2 --max-time 300 "https://registry.ollama.ai/v2/library/smollm2/blobs/sha256:$chatPin" -o $chat
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $chat -Algorithm SHA256).Hash.ToLowerInvariant() -cne $chatPin) { throw 'Chat weight mismatch' }
curl.exe -fLsS --retry 2 --max-time 300 "https://registry.ollama.ai/v2/library/all-minilm/blobs/sha256:$embedPin" -o $embed
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $embed -Algorithm SHA256).Hash.ToLowerInvariant() -cne $embedPin) { throw 'Embedding weight mismatch' }
# Download sources once before timed arms. This is a compile-cache test, not a network test.
cargo fetch --locked
if ($LASTEXITCODE -ne 0) { throw 'Locked sources unavailable' }
function Assert-CpuNative {
    $files=@(Get-ChildItem -Path "$target/release/build/llama-cpp-sys-*/out/build/CMakeCache.txt")
    if ($files.Count -ne 1) { throw 'Native CMake cache must be unique' }
    $data=Get-Content -LiteralPath $files[0].FullName
    foreach ($line in @('GGML_NATIVE:BOOL=OFF','GGML_CUDA:BOOL=OFF','GGML_AVX2:BOOL=ON','GGML_AVX512:BOOL=OFF')) {
        if ($data -cnotcontains $line) { throw "Unexpected native configuration: $line" }
    }
}
function Assert-NoProduct {
    if (Test-Path -LiteralPath (Join-Path $target 'release/burncloud.exe')) { throw 'Final executable must be absent before warm build' }
    $dirs=@('deps','build','.fingerprint')
    foreach ($dir in $dirs) {
        $prefix=Join-Path "$target/release" $dir
        if (-not (Test-Path -LiteralPath $prefix -PathType Container)) { throw "Missing dependency directory $dir" }
        $productEntries=@(Get-ChildItem -LiteralPath $prefix -Recurse -Force | Where-Object {
            $_.Name -match '^(burncloud[-_.]|libburncloud[-_.]|burncloud$)'
        })
        if ($productEntries.Count -ne 0) { throw "Product output remains in dependency cache: $dir" }
    }
}
function Build-Arm([string] $arm, [double] $restoreSeconds) {
    $exe=Join-Path $target 'release/burncloud.exe'
    if (Test-Path -LiteralPath $exe) { throw 'Each arm must link a new product executable' }
    $buildLog=Join-Path $root "$arm-build.log"
    $timer=[Diagnostics.Stopwatch]::StartNew()
    cargo build --offline --locked --release --timings 2>&1 | Tee-Object -FilePath $buildLog
    $code=$LASTEXITCODE
    $timer.Stop()
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Actual $arm build failed" }
    if (-not (Select-String -LiteralPath $buildLog -Pattern 'Compiling\s+burncloud-node\s+v' -Quiet)) { throw "Product was not freshly compiled in $arm" }
    Assert-CpuNative
    # Cargo 1.92 emits structured timing units in its standalone HTML. Save
    # only the bounded crate names, modes, times and concurrency, not raw HTML.
    $timingFile=Join-Path $target 'cargo-timings/cargo-timing.html'
    $timingText=Get-Content -LiteralPath $timingFile -Raw
    $unitMatch=[regex]::Match($timingText,'(?s)const UNIT_DATA = (\[.*?\]);')
    $concurrencyMatch=[regex]::Match($timingText,'(?s)const CONCURRENCY_DATA = (\[.*?\]);')
    if (-not $unitMatch.Success -or -not $concurrencyMatch.Success) { throw 'Cargo timings data unavailable' }
    $units=@($unitMatch.Groups[1].Value | ConvertFrom-Json)
    $concurrency=@($concurrencyMatch.Groups[1].Value | ConvertFrom-Json)
    if ($units.Count -lt 1 -or $concurrency.Count -lt 1) { throw 'Cargo timings empty' }
    $top=@($units | Sort-Object duration -Descending | Select-Object -First 12 name,version,mode,target,start,duration)
    $maxActive=($concurrency | Measure-Object -Property active -Maximum).Maximum
    $maxWaiting=($concurrency | Measure-Object -Property waiting -Maximum).Maximum
    $binarySha=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $pilot=Join-Path $out "$arm-pilot.json"
    python scripts/test-native-cpu-pilot.py --binary $exe --chat $chat --embed $embed --report $pilot --source-sha $source --sha256 $binarySha --expected-os windows
    if ($LASTEXITCODE -ne 0) { throw "Actual $arm inference failed" }
    $receipt=Get-Content -LiteralPath $pilot -Raw | ConvertFrom-Json -AsHashtable
    if ($receipt.result -cne 'pass' -or $receipt.source_sha -cne $source -or
        $receipt.binary_sha256 -cne $binarySha) { throw "Actual $arm pilot evidence mismatch" }
    $record=[ordered]@{
        source_sha=$source; source_tree=$tree; run_id=$env:GITHUB_RUN_ID
        lock_sha256=$lock; manifest_sha256=$manifest; arm=$arm
        build_seconds=[Math]::Round($timer.Elapsed.TotalSeconds,3)
        restore_seconds=[Math]::Round($restoreSeconds,3)
        binary_sha256=$binarySha; pilot_sha256=(Get-FileHash -LiteralPath $pilot -Algorithm SHA256).Hash.ToLowerInvariant()
        product_freshly_compiled=$true; actual_native_cpu_pilot_pass=$true
        host_logical_cpus=$hostCpu; host_memory_bytes=$hostMemory
        rust_version=$rustVersion; cmake_version=$cmakeVersion
        cargo_jobs=$env:CARGO_BUILD_JOBS; cmake_jobs=$env:CMAKE_BUILD_PARALLEL_LEVEL
        compiled_units=$units.Count; peak_active_units=$maxActive; peak_waiting_units=$maxWaiting
        longest_units=$top
        scope='same-host Windows CPU build and real inference only; not CI-cache service or release approval'
    }
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out "$arm.json") -Encoding utf8
}
if (Test-Path -LiteralPath $target) { throw 'Cold target is not fresh' }
Build-Arm -arm cold -restoreSeconds 0
cargo clean --release -p burncloud-node
if ($LASTEXITCODE -ne 0) { throw 'Unable to strip product output before cache snapshot' }
Assert-NoProduct
$saveTimer=[Diagnostics.Stopwatch]::StartNew()
# Only compiled dependency state, no product executable, logs, raw model or source.
# PAX preserves subsecond Cargo fingerprint mtimes. A local synthetic
# plain tar roundtrip rebuilt the dependency; PAX preserved the cache hit.
tar.exe --format=pax -cf $archive -C "$target/release" deps build .fingerprint
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'Experiment cache snapshot failed' }
$saveTimer.Stop()
$archiveSha=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
$archiveSize=(Get-Item -LiteralPath $archive).Length
if ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected target reparse point' }
Remove-Item -LiteralPath $target -Recurse -Force
if (Test-Path -LiteralPath $target) { throw 'Cold target did not disappear' }
$restoreTimer=[Diagnostics.Stopwatch]::StartNew()
New-Item -ItemType Directory -Path "$target/release" | Out-Null
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $archiveSha) { throw 'Cache snapshot changed' }
tar.exe -xf $archive -C "$target/release"
if ($LASTEXITCODE -ne 0) { throw 'Dependency cache restore failed' }
Assert-NoProduct
$restoreTimer.Stop()
Build-Arm -arm warm -restoreSeconds $restoreTimer.Elapsed.TotalSeconds
$cold=Get-Content -LiteralPath (Join-Path $out 'cold.json') -Raw | ConvertFrom-Json -AsHashtable
$warm=Get-Content -LiteralPath (Join-Path $out 'warm.json') -Raw | ConvertFrom-Json -AsHashtable
foreach ($key in @('source_sha','source_tree','run_id','lock_sha256','manifest_sha256')) {
    if ($cold[$key] -cne $warm[$key]) { throw 'A/B source or toolchain mismatch' }
}
$warmTotal=$warm.build_seconds+$warm.restore_seconds
[ordered]@{
    source_sha=$source; source_tree=$tree; run_id=$env:GITHUB_RUN_ID
    lock_sha256=$lock; manifest_sha256=$manifest
    cold=$cold; warm=$warm; cache_archive_bytes=$archiveSize; cache_archive_sha256=$archiveSha
    snapshot_seconds=[Math]::Round($saveTimer.Elapsed.TotalSeconds,3)
    warm_total_seconds=[Math]::Round($warmTotal,3)
    improvement_percent=[Math]::Round(100*($cold.build_seconds-$warmTotal)/$cold.build_seconds,2)
    result=$(if ($warmTotal -lt $cold.build_seconds) {'faster-same-host'} else {'no-speedup'})
    scope='same-host disposable dependency restore; not cross-run cache, release, GPU, or formal acceptance'
} | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $out 'comparison.json') -Encoding utf8
Get-Content -LiteralPath (Join-Path $out 'comparison.json') -Raw
