# Runs on Windows PowerShell 5.1; no GPU or Rust build.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) { throw 'Expected Windows PowerShell 5.1' }
$pilot=Join-Path $PSScriptRoot 'test-native-official-cuda-pilot.ps1'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($pilot,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw ('Pilot parse error: '+($errors | Out-String)) }
$def=@($ast.FindAll({param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Read-StartupLog'},$true))
if ($def.Count -ne 1) { throw 'Missing unique production helper' }
. ([scriptblock]::Create($def[0].Extent.Text))
# Verify exact production classifiers on real native PowerShell, including
# path aliases, unknown children, and legitimate console infrastructure.
foreach ($name in @('Canonical-ChildPath','Classify-Child')) {
    $match=@($ast.FindAll({param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $name},$true))
    if ($match.Count -ne 1) { throw "Missing classifier $name" }
    . ([scriptblock]::Create($match[0].Extent.Text))
}
$parent=[DateTime]::UtcNow
$engine='C:\test\engine\llama-server.exe'
$system=$env:SystemRoot
$smi=Join-Path $system 'System32\nvidia-smi.exe'
function Check-Class([string]$Name,[string]$Path,[datetime]$Born,[string]$Expected) {
    $row=[pscustomobject]@{Name=$Name;ExecutablePath=$Path;CreationDate=$Born;ProcessId=12345}
    $x=Classify-Child $row $parent $engine $system $smi
    if ($x.classification -ne $Expected) { throw "Incorrect process classification: $Name / $Expected / $($x.classification)" }
    if ($x.Keys -contains 'path' -or $x.Keys -contains 'CommandLine') { throw 'Sensitive process identity leaked' }
}
Check-Class 'llama-server.exe' $engine $parent 'verified-engine-path'
Check-Class 'llama-server.exe' ('\\?\'+$engine) $parent 'verified-engine-path'
Check-Class 'llama-server.exe' 'C:\other\llama-server.exe' $parent 'unknown'
Check-Class 'llama-server.exe' '' $parent 'unknown'
Check-Class 'conhost.exe' (Join-Path $system 'System32\conhost.exe') $parent 'windows-console-host'
Check-Class 'conhost.exe' 'C:\other\conhost.exe' $parent 'unknown'
Check-Class 'conhost.exe' '' $parent 'unknown'
Check-Class 'nvidia-smi.exe' $smi $parent 'nvidia-hardware-probe'
Check-Class 'nvidia-smi.exe' 'C:\other\nvidia-smi.exe' $parent 'unknown'
Check-Class 'unknown.exe' 'C:\other\unknown.exe' $parent 'unknown'
Check-Class 'llama-server.exe' $engine ($parent.AddSeconds(-20)) 'older-than-node'
Check-Class 'unknown.exe' 'C:\other\unknown.exe' ($parent.AddSeconds(-20)) 'older-than-node'
Write-Output 'PASS: production child path classifier, console host, stale parent, and fail-closed controls.'

$work=Join-Path ([IO.Path]::GetTempPath()) ('burncloud-live-log-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($work) | Out-Null
$p=$null; $writer=$null
try {
    # Deterministic regression: a live write handle makes ReadAllText fail.
    $file=Join-Path $work 'live.txt'
    $writer=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
    $raw=[Text.Encoding]::UTF8.GetBytes('known-live-data')
    $writer.Write($raw,0,$raw.Length); $writer.Flush()
    $legacyFailed=$false
    try { $null=[IO.File]::ReadAllText($file) } catch {
        $cause=$_.Exception; while ($null -ne $cause.InnerException) { $cause=$cause.InnerException }
        if ($cause -is [IO.IOException] -and (($cause.HResult -band 0xffff) -eq 32)) { $legacyFailed=$true } else { throw }
    }
    if (-not $legacyFailed) { throw 'Did not reproduce old sharing violation' }
    if ((Read-StartupLog $file) -ne 'known-live-data') { throw 'Shared live writer data missing' }
    $writer.Dispose(); $writer=$null
    if ((Read-StartupLog (Join-Path $work 'missing.log')) -ne '') { throw 'Missing startup log must be retried' }
    # Exercise the actual Start-Process redirection path, both live streams.
    $fixture=Join-Path $work 'child.ps1'
    [IO.File]::WriteAllText($fixture,"[Console]::Out.WriteLine('stdout-marker'); [Console]::Out.Flush(); [Console]::Error.WriteLine('http://127.0.0.1:43210/ui'); [Console]::Error.Flush(); Start-Sleep -Seconds 30")
    $stdout=Join-Path $work 'stdout.log';$stderr=Join-Path $work 'stderr.log'
    $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList ('-NoProfile -NonInteractive -File "'+$fixture+'"') -WorkingDirectory $work -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $deadline=[DateTime]::UtcNow.AddSeconds(15)
    $ready=$false
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($p.HasExited) { throw 'Fixture child exited before readiness' }
        if ((Read-StartupLog $stdout) -match 'stdout-marker' -and (Read-StartupLog $stderr) -match 'http://127\.0\.0\.1:43210/ui') { $ready=$true; break }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready -or $p.HasExited) { throw 'Live redirected stdout/stderr were not readable while child active' }
    Write-Output 'PASS: Windows PowerShell 5.1 legacy sharing violation reproduced; live read of stdout and stderr verified.'
} finally {
    if ($null -ne $writer) { $writer.Dispose() }
    if ($null -ne $p) {
        if (-not $p.HasExited) { $p.Kill(); $null=$p.WaitForExit(10000) }
        $p.Dispose()
    }
    Remove-Item -LiteralPath $work -Force -Recurse
}
