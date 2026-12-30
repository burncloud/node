# Exact Windows EXE combined sealed synthetic input proof; no actual grant.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Binary,
      [Parameter(Mandatory=$true)][string]$FirstOpaque,
      [Parameter(Mandatory=$true)][string]$SecondOpaque,
      [Parameter(Mandatory=$true)][ValidateSet('wrong-pin','wrong-table','same-pin')][string]$Case)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Import-Functions([string]$Path,[string[]]$Names) {
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    if ($errors.Count -gt 0) {throw 'Synthetic helper parser failed'}
    $defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $Names})
    if ($defs.Count -ne $Names.Count) {throw 'Missing helper functions'}
    return [ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n")
}
$recipient=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$pilot=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
. (Import-Functions $recipient @('Require','Quote-NativeArg','Invoke-OpenSsl','Local-RegularFile','Find-OpenSsl','Get-PublicHash'))
. (Import-Functions $pilot @('Check-TicketEnvelope','Start-NoBomTicketChild'))
Require ($env:OS -eq 'Windows_NT') 'Native Windows fixture required'
Require ((Get-PublicHash $Binary) -ceq '701c0ac2da8c8e0e54511932ee315ec59cca1447a92d31147b8cc6768e2eab3a') 'Exact native binary pin mismatch'
Require ($env:BURNCLOUD_HOST -cmatch '^http://127\.0\.0\.1:[0-9]+$' -and $env:BURNCLOUD_P2P -ceq 'receive-direct') 'Not isolated local receiver'
$ssl=Find-OpenSsl ''
$work=Join-Path ([IO.Path]::GetTempPath()) ('bc-multicms-exact-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
$dir=$null;$proc=$null;$oldEncoding=[Console]::InputEncoding;$stage='prepare'
try {
    $prepare=@(& $recipient -Mode Prepare -OpenSsl $ssl)
    $dirLine=@($prepare|Where-Object {$_ -like 'Keep private recipient directory on this machine: *'})
    Require ($dirLine.Count -eq 1) 'Synthetic recipient creation absent'
    $dir=$dirLine[0].Substring('Keep private recipient directory on this machine: '.Length)
    $pem=Join-Path $dir 'recipient-public.pem'
    $stage='encrypt'
    $files=@();$pins=@()
    foreach ($inputPath in @($FirstOpaque,$SecondOpaque)) {
        $cipher=Join-Path $work ('fixture-'+[Guid]::NewGuid().ToString('N')+'.cms')
        $rc=Invoke-OpenSsl $ssl @('cms','-encrypt','-binary','-aes-256-gcm','-outform','DER','-recip',$pem,'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-in',$inputPath,'-out',$cipher)
        Require ($rc -eq 0) 'Synthetic envelope encryption failed'
        $files+=$cipher;$pins+=(Get-PublicHash $cipher)
    }
    $stage='combine'
    $dec=@(& $recipient -Mode DecryptMany -OpenSsl $ssl -RecipientDirectory $dir -CipherFiles $files -CipherSha256s $pins)
    $lines=@($dec|Where-Object {$_ -like 'Local private ticket file: *'})
    Require ($lines.Count -eq 1 -and $dec -contains 'Opaque ticket line count: 2') 'Combined synthetic output absent'
    $ticket=$lines[0].Substring('Local private ticket file: '.Length)
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$Binary;$info.WorkingDirectory=$work
    $info.Arguments=('p2p fetch synthetic-multicms:latest --sha256 '+('1'*64)+' --bytes 24 -')
    $info.UseShellExecute=$false;$info.RedirectStandardInput=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $reader=[IO.File]::Open($ticket,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $stage='framing'
        Check-TicketEnvelope $reader
        [Console]::InputEncoding=(New-Object Text.UTF8Encoding($true))
        $proc=New-Object Diagnostics.Process
        $proc.StartInfo=$info
        $stage='child-launch'
        Start-NoBomTicketChild $proc
        Require ([Console]::InputEncoding.GetPreamble().Length -eq 3) 'Forced BOM console encoding was not restored'
        $stdout=$proc.StandardOutput.ReadToEndAsync();$stderr=$proc.StandardError.ReadToEndAsync()
        $stage='child-transfer'
        $reader.CopyTo($proc.StandardInput.BaseStream)
        $proc.StandardInput.Close()
        Require ($proc.WaitForExit(40000) -and $proc.ExitCode -ne 0) 'Expected bounded refusal of inert source'
        $out=$stdout.GetAwaiter().GetResult();$err=$stderr.GetAwaiter().GetResult()
        $expected=if ($Case -eq 'wrong-pin') {'peer ticket does not match independent GGUF pin'} elseif ($Case -eq 'wrong-table') {'all tickets must pin the same model and piece table'} else {'no reachable peer provided the pinned piece table'}
        $pattern=[Regex]::Escape($expected)
        Require (($out+' '+$err) -cmatch $pattern -and ($out+' '+$err) -cnotmatch 'invalid peer ticket prefix') 'Exact native parser did not reach expected local invariant'
    } finally {$reader.Dispose()}
    Write-Output ('SYNTHETIC_COMBINED_EXACT_PASS '+$Case)
} catch {
    Write-Output ('Synthetic exact phase: '+$stage)
    throw 'Exact combined synthetic fixture failed'
} finally {
    [Console]::InputEncoding=$oldEncoding
    if ($null -ne $proc) {
        try {if (-not $proc.HasExited) {$proc.Kill()}} catch {}
        $proc.Dispose()
    }
    if ($null -ne $dir -and $dir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-P2P-Recipient-*')) {Remove-Item -LiteralPath $dir -Recurse -Force}
    Remove-Item -LiteralPath $work -Recurse -Force
}
