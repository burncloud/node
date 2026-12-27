# Prepare experiment-only compiler wrapper from pinned dependency source bytes.
# The host toolchain runs unchanged; no nightly flags or bootstrap are enabled.
param([Parameter(Mandatory=$true)][string]$Root,
      [Parameter(Mandatory=$true)][string]$Sccache)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($Root)
$runner=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
if (-not $root.StartsWith($runner+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $root)) { throw 'Expected fresh wrapper setup directory' }
$Sccache=(Resolve-Path -LiteralPath $Sccache).ProviderPath
if ((Get-FileHash -LiteralPath $Sccache -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'efc8bad318b14a0febcc7f37ee7f3885bf12a38e3f79cf73ea1f8469c1da7199') { throw 'Pinned real sccache differs' }
$rust=(rustup which rustc --toolchain 1.92.0).Trim()
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $rust -PathType Leaf)) { throw 'Pinned rustc unavailable' }
$version=@(& $rust -vV)
if ($LASTEXITCODE -ne 0 -or $version -notcontains 'release: 1.92.0' -or $version -notcontains 'host: x86_64-pc-windows-msvc') { throw 'Pinned rustc host/version differs' }
if (Test-Path Env:RUSTC_BOOTSTRAP) { throw 'Unexpected bootstrap environment' }
New-Item -ItemType Directory -Path $root | Out-Null
$fixtures=Join-Path $root 'fixtures'
$audit=Join-Path $root 'audit'
New-Item -ItemType Directory -Path $fixtures,$audit | Out-Null
$crates=@(
    @{name='anyhow';version='1.0.105';bytes=49005;sha='2cb931c189b85683d69a5cfad41d4d418671e1ac413dd209f3f2fc31e3cfd902';relative='src/nightly.rs';id='anyhow_unstable'},
    @{name='proc-macro2';version='1.0.107';bytes=59588;sha='985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9';relative='src/probe/proc_macro_span.rs';id='proc_macro2_unstable'},
    @{name='thiserror';version='2.0.24';bytes=29509;sha='c21300cb2a837045128c2d4c73955e9e85128ad08d789c1b41c24ee1b116d8d6';relative='build/probe.rs';id='thiserror_unstable'}
)
$lock=Get-Content -LiteralPath 'Cargo.lock' -Raw
foreach ($c in $crates) {
    $pattern='(?m)^name = "'+[regex]::Escape($c.name)+'"\r?\nversion = "'+[regex]::Escape($c.version)+'"\r?\nsource = "registry\+https://github.com/rust-lang/crates.io-index"\r?\nchecksum = "'+$c.sha+'"'
    if ($lock -notmatch $pattern) { throw 'Locked probe crate differs' }
    $prefix="$($c.name)-$($c.version)";$archive=Join-Path $root "$prefix.crate"
    curl.exe -fLsS --max-time 60 --max-filesize $c.bytes "https://static.crates.io/crates/$($c.name)/$prefix.crate" -o $archive
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $archive).Length -ne $c.bytes -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $c.sha) { throw 'Pinned probe crate differs' }
    $dst=Join-Path $fixtures "$($c.id).rs"
    python -c "import sys,tarfile; t=tarfile.open(sys.argv[1]); m=t.getmember(sys.argv[2]); assert m.isfile() and 0<m.size<4096; b=t.extractfile(m).read(); assert len(b)==m.size; open(sys.argv[3],'xb').write(b)" $archive "$prefix/$($c.relative)" $dst
    if ($LASTEXITCODE -ne 0) { throw 'Pinned probe source extraction failed' }
}
$env:BURNCLOUD_PROBE_FIXTURES=$fixtures
$test=Join-Path $root 'probe-wrapper-tests.exe'
$wrapper=Join-Path $root 'sccache.exe'
$source=Join-Path $PSScriptRoot 'locked-rust-probe-wrapper.rs'
& $rust --edition=2021 -D warnings --test $source -o $test
if ($LASTEXITCODE -ne 0) { throw 'Wrapper unit test compile failed' }
& $test
if ($LASTEXITCODE -ne 0) { throw 'Wrapper exact classification tests failed' }
& $rust --edition=2021 -D warnings -C opt-level=2 $source -o $wrapper
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wrapper -PathType Leaf)) { throw 'Wrapper native compile failed' }
$env:BURNCLOUD_REAL_SCCACHE=$Sccache
$env:BURNCLOUD_PROBE_RUSTC=$rust
$env:BURNCLOUD_PROBE_AUDIT=$audit
# The original sccache is still called for non-exact invocations.
$version=@(& $wrapper --version)
if ($LASTEXITCODE -ne 0 -or $version.Count -ne 1 -or $version[0] -cne 'sccache 0.23.0') { throw 'Forwarded real sccache version failed' }
Write-Output $wrapper
