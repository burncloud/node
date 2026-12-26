# Native Windows build/link only. No WSL, VM, Docker, driver install or EXE run.
param(
    [Parameter(Mandatory=$true)][string]$Toolkit,
    [Parameter(Mandatory=$true)][string]$Target,
    [string]$EvidencePath
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-native-build-tools.ps1')
Set-Location (Join-Path $PSScriptRoot '..')
$Toolkit = (Resolve-Path $Toolkit).Path
$Target = [IO.Path]::GetFullPath($Target)
if (Test-Path $Target) { throw 'Use a new CUDA target directory' }
$manifest = Join-Path $Toolkit 'redistrib_13.0.2.json'
if ((Get-FileHash $manifest -Algorithm SHA256).Hash.ToLowerInvariant() -ne
    'fce66717a81c510ffeb89ecc3e79849ab34af3b80139f750876d9033e31d71c2') {
    throw 'Unexpected CUDA manifest digest'
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = (& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -version '[17.0,18.0)' -property installationPath)
if ($LASTEXITCODE -ne 0 -or @($vs).Count -ne 1 -or -not $vs) { throw 'Visual Studio 2022 x64 toolchain unavailable' }
& (Join-Path $vs 'Common7/Tools/Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64' -and $env:VSCMD_ARG_TGT_ARCH -ne 'amd64') {
    throw 'Expected x64 Visual Studio developer environment'
}
# CUDA 13.0.2's actual host_config.h rejects _MSC_VER >= 1950.
# Require VS2022 v143 (14.3x/14.4x => MSVC 19.3x/19.4x); never bypass nvcc.
if ($env:VCToolsVersion -notmatch '^14\.[34][0-9]\.') {
    throw 'Expected CUDA 13.0.2 compatible VS2022 v143 toolset'
}
Write-Output "MSVC tools version: $env:VCToolsVersion"
# VS and Chocolatey can both provide Ninja. Get-Command .Source returns an
# array on this actual runner, which would become one invalid CMake filename.
# Use exact paths owned by the selected VS installation, never concatenate PATH results.
$vsRoot = [IO.Path]::GetFullPath($vs).TrimEnd('\')
$toolsRoot = [IO.Path]::GetFullPath($env:VCToolsInstallDir)
if (-not $toolsRoot.StartsWith($vsRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'MSVC tools are outside the selected Visual Studio installation'
}
$cl = Resolve-NativeToolPath -Root $toolsRoot -Relative 'bin/Hostx64/x64/cl.exe'
$dumpbin = Resolve-NativeToolPath -Root $toolsRoot -Relative 'bin/Hostx64/x64/dumpbin.exe'
$ninja = Resolve-NativeToolPath -Root $vsRoot -Relative 'Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe'
$ninjaVersion = @(& $ninja --version)
if ($LASTEXITCODE -ne 0 -or $ninjaVersion.Count -ne 1 -or $ninjaVersion[0] -notmatch '^[0-9]+\.[0-9]+') {
    throw 'Pinned native Ninja cannot execute its version query'
}
Write-Output "Ninja $($ninjaVersion[0]): $ninja"
$nvcc = Join-Path $Toolkit 'bin/nvcc.exe'
$cuobjdump = Join-Path $Toolkit 'bin/cuobjdump.exe'
foreach ($relative in @('bin/nvcc.exe','bin/cuobjdump.exe','include/cuda.h',
    'lib/x64/cuda.lib','lib/x64/cudart.lib','lib/x64/cublas.lib','lib/x64/cublasLt.lib')) {
    if (-not (Test-Path (Join-Path $Toolkit $relative) -PathType Leaf)) { throw "Missing pinned toolkit file: $relative" }
}
# These exact official CUDA 13.0.2 Windows libraries contain static loader
# implementations (rather than ordinary DLL import stubs).
foreach ($pair in @(
    @('lib/x64/cuda.lib','3011a59b772ae7716e1f03100765e8bc23ddaba704d53120a058ee7e7503583e'),
    @('lib/x64/cudart.lib','56f5a2620f8995eef5f149f3c378b221f6717fd0840676f95bbed05b22b0f9bb')
)) {
    if ((Get-FileHash -LiteralPath (Join-Path $Toolkit $pair[0]) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $pair[1]) {
        throw "Pinned Windows CUDA loader library mismatch: $($pair[0])"
    }
}
$env:CUDA_PATH = $Toolkit
$env:CUDA_ROOT = $Toolkit
$env:CUDA_TOOLKIT_ROOT_DIR = $Toolkit
$env:CUDAToolkit_ROOT = $Toolkit
$env:CUDA_LIBRARY_PATH = Join-Path $Toolkit 'lib/x64'
# Ninja does not require VS CUDA integration files from an installed Toolkit.
$env:CMAKE_GENERATOR = 'Ninja'
$env:CMAKE_MAKE_PROGRAM = $ninja.Replace('\','/')
$env:CMAKE_CUDA_COMPILER = $nvcc.Replace('\','/')
$env:CMAKE_CUDA_HOST_COMPILER = $cl.Replace('\','/')
$env:CMAKE_CUDA_ARCHITECTURES = '86-real'
$env:CMAKE_BUILD_PARALLEL_LEVEL = '3'
$env:CARGO_BUILD_JOBS = '3'
$env:CARGO_TARGET_DIR = $Target
$env:GGML_NATIVE = 'OFF'
$env:PATH = "$(Join-Path $Toolkit 'bin');$(Join-Path $Toolkit 'bin/x64');$env:PATH"
$source = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $source -notmatch '^[0-9a-f]{40}$') { throw 'Source identity unavailable' }
Write-Output "COMPILE/LINK ONLY native Windows, source=$source, architecture=sm_86"
& $nvcc --version
if ($LASTEXITCODE -ne 0) { throw 'nvcc version query failed' }
$codes = & $nvcc --list-gpu-code
if ($LASTEXITCODE -ne 0 -or $codes -notcontains 'sm_86') { throw 'SM86 unavailable in native nvcc' }
# Only the final burncloud binary receives the MAP option (not dependency build scripts).
$linkMap = Join-Path $Target 'burncloud-link.map'
cargo rustc --locked --release --features cuda --bin burncloud -- -C ("link-arg=/MAP:$linkMap")
if ($LASTEXITCODE -ne 0) { throw 'Native CUDA build failed' }
$cache = @(Get-ChildItem "$Target/release/build/llama-cpp-sys-*/out/build/CMakeCache.txt")
if ($cache.Count -ne 1) { throw 'Expected one CMake cache' }
$values = @{}
foreach ($line in (Get-Content $cache[0].FullName)) {
    if ($line -match '^([A-Za-z0-9_]+):[^=]+=(.*)$') { $values[$Matches[1]] = $Matches[2] }
}
foreach ($key in @('GGML_CUDA','GGML_NATIVE','CMAKE_CUDA_ARCHITECTURES','CMAKE_CUDA_COMPILER','CMAKE_CUDA_HOST_COMPILER','CMAKE_MAKE_PROGRAM','CMAKE_GENERATOR')) {
    Write-Output "$key=$($values[$key])"
}
if ($values['GGML_CUDA'] -ne 'ON' -or $values['GGML_NATIVE'] -ne 'OFF' -or
    $values['CMAKE_CUDA_ARCHITECTURES'] -ne '86-real' -or $values['CMAKE_GENERATOR'] -ne 'Ninja' -or
    [IO.Path]::GetFullPath($values['CMAKE_CUDA_COMPILER']) -ine $nvcc -or
    [IO.Path]::GetFullPath($values['CMAKE_CUDA_HOST_COMPILER']) -ine $cl -or
    [IO.Path]::GetFullPath($values['CMAKE_MAKE_PROGRAM']) -ine $ninja) {
    throw 'Unexpected actual CMake CUDA configuration'
}
$outputs = @(Get-ChildItem "$Target/release/build/llama-cpp-sys-*/output")
if ($outputs.Count -ne 1) { throw 'Expected unique llama build output' }
$search = Get-Content $outputs[0].FullName
$expected = "cargo:rustc-link-search=native=$(Join-Path $Toolkit 'lib/x64')"
if (@($search | Where-Object { $_.Replace('\','/') -ieq $expected.Replace('\','/') }).Count -ne 1) {
    throw 'Pinned CUDA linker search not verified'
}
$binary = Join-Path $Target 'release/burncloud.exe'
if (-not (Test-Path $binary -PathType Leaf)) { throw 'Missing Windows PE executable' }
$imports = & $dumpbin /DEPENDENTS $binary
if ($LASTEXITCODE -ne 0) { throw 'PE dependency inspection failed' }
$imports | Write-Output
# Inspect native code before evaluating loader proof; a later failure is not
# allowed to hide the actual compile/cubin evidence for diagnosis.
(Get-FileHash $binary -Algorithm SHA256) | Format-List
$cubins = & $cuobjdump --list-elf $binary
if ($LASTEXITCODE -ne 0) { throw 'Actual PE native cubin inspection failed' }
$count = @($cubins -match 'sm_86\.cubin').Count
if ($count -lt 1) { throw 'No native SM86 cubins in actual executable' }
Write-Output "Native sm_86 cubins: $count"
# cuda.lib and cudart.lib in the pinned Windows toolkit are static loader
# archives; direct nvcuda/cudart DLL imports alone are not the correct gate.
# Require linked object and symbol evidence in the final MSVC MAP plus explicit
# markers in the exact PE, not just presence of the toolkit files.
$staticLines = @(python scripts/verify-windows-cuda-link.py --binary "$binary" --linker-map "$linkMap" --toolkit "$Toolkit")
if ($LASTEXITCODE -ne 0) { throw 'Actual native CUDA loader linkage evidence failed' }
$staticLines | Write-Output
$static = ($staticLines -join "`n") | ConvertFrom-Json
if ($static.result -cne 'static-evidence-pass' -or
    $static.binary_sha256 -cne (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -or
    $static.linker_map_sha256 -cne (Get-FileHash -LiteralPath $linkMap -Algorithm SHA256).Hash.ToLowerInvariant()) {
    throw 'Final linker evidence identity mismatch'
}
# cuBLASLt can be transitive: MSVC may omit an unused direct import.
# Inspect the verified toolkit's exact cuBLAS runtime DLL, never load it.
$cublasNames = @($imports | Where-Object { $_ -match '(?i)^\s*cublas64_\d+\.dll\s*$' })
if ($cublasNames.Count -ne 1) { throw 'Expected one direct cuBLAS runtime import' }
$cublasDll = Join-Path (Join-Path $Toolkit 'bin/x64') ($cublasNames[0].Trim())
if (-not (Test-Path $cublasDll -PathType Leaf)) { throw 'Missing pinned cuBLAS runtime file' }
$cublasImports = & $dumpbin /DEPENDENTS $cublasDll
if ($LASTEXITCODE -ne 0) { throw 'cuBLAS runtime dependency inspection failed' }
$cublasImports | Write-Output
$ltNames = @(($imports + $cublasImports) | Where-Object { $_ -match '(?i)^\s*cublasLt64_\d+\.dll\s*$' } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
if ($ltNames.Count -ne 1 -or -not (Test-Path (Join-Path (Join-Path $Toolkit 'bin/x64') $ltNames[0]) -PathType Leaf)) {
    throw 'Verified direct or transitive cuBLASLt runtime dependency missing'
}
Write-Output 'PASS native Windows CUDA compile/link, PE hybrid loader linkage, cuBLAS dependencies and real SM86 cubins; physical GPU runtime NOT TESTED; no executable or DLL uploaded.'

# Optional local evidence for an explicitly requested encrypted test package.
# This is not a runtime report or a public release.
if ($EvidencePath) {
    $tree = (git rev-parse 'HEAD^{tree}').Trim()
    if ($LASTEXITCODE -ne 0 -or $tree -notmatch '^[0-9a-f]{40}$' -or
        $env:GITHUB_SHA -cne $source -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$') {
        throw 'Exact CI source/tree/run identity unavailable'
    }
    if (Test-Path -LiteralPath $EvidencePath) { throw 'Refuse to overwrite final build evidence' }
    $evidence = [ordered]@{
        result = 'native-windows-cuda-static-pass'
        source_sha = $source
        source_tree = $tree
        ci_run_id = $env:GITHUB_RUN_ID
        cuda_manifest_sha256 = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
        architecture = '86-real'
        native_cubin_count = $count
        static_linkage = $static
        cublas_direct = $cublasNames[0].Trim()
        cublaslt_direct_or_transitive = $ltNames[0]
    }
    $evidence | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $EvidencePath -Encoding utf8
}
