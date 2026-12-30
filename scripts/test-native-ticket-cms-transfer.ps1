# Native Windows sealed inert synthetic ticket parser proof, no actual grant or network fetch.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Binary,
      [Parameter(Mandatory=$true)][string]$OpaqueTicket,
      [Parameter(Mandatory=$true)][ValidatePattern('^synthetic-cms-pilot:latest$')][string]$Model,
      [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Pin,
      [Parameter(Mandatory=$true)][long]$Bytes)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Import-Functions([string]$Path,[string[]]$Names) {
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    if ($errors.Count -gt 0) {throw 'Synthetic helper parser failed'}
    $defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $Names})
    if ($defs.Count -ne $Names.Count) {throw 'Missing exact helper functions'}
    return [ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n")
}
$recipient=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$pilot=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
. (Import-Functions $recipient @('Require','Quote-NativeArg','Invoke-OpenSsl'))
. (Import-Functions $pilot @('Check-TicketEnvelope','Start-NoBomTicketChild'))
Require ($env:OS -eq 'Windows_NT' -and $Bytes -gt 0 -and $Bytes -le 10000000) 'Invalid synthetic native fixture'
Require ((Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '7bf98eb00bf94b8df64cdd3d41f1f6037c42ed46fa070644fc9d7dec75b89ab7') 'Exact native pilot binary mismatch'
Require ($env:BURNCLOUD_HOST -cmatch '^http://127\.0\.0\.1:[0-9]+$' -and $env:BURNCLOUD_P2P -ceq 'receive-direct') 'Not isolated local receiver'
$openssl=Get-Command openssl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $openssl) {$ssl=$openssl.Source} else {$ssl=Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'}
Require (Test-Path -LiteralPath $ssl -PathType Leaf) 'OpenSSL fixture unavailable'
$dir=$null;$proc=$null;$oldEncoding=[Console]::InputEncoding
$work=Join-Path ([IO.Path]::GetTempPath()) ('bc-native-cms-synthetic-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
$stage='prepare'
try {
    # Only fixture-owned grant minted by the test runner, never user input.
    $prepare=@(& $recipient -Mode Prepare -OpenSsl $ssl)
    $dirLine=@($prepare|Where-Object {$_ -like 'Keep private recipient directory on this machine: *'})
    Require ($dirLine.Count -eq 1) 'Synthetic recipient creation absent'
    $dir=$dirLine[0].Substring('Keep private recipient directory on this machine: '.Length)
    $pem=Join-Path $dir 'recipient-public.pem'
    $stage='encrypt'
    $cipher=Join-Path $work 'fixture.cms'
    $rc=Invoke-OpenSsl $ssl @('cms','-encrypt','-binary','-aes-256-gcm','-outform','DER','-recip',$pem,'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-in',$OpaqueTicket,'-out',$cipher)
    Require ($rc -eq 0) 'Synthetic CLI envelope encryption failed'
    $digest=(Get-FileHash -LiteralPath $cipher -Algorithm SHA256).Hash.ToLowerInvariant()
    $stage='decrypt'
    $dec=@(& $recipient -Mode Decrypt -OpenSsl $ssl -RecipientDirectory $dir -CipherFile $cipher -CipherSha256 $digest)
    $lines=@($dec|Where-Object {$_ -like 'Local private ticket file: *'})
    Require ($lines.Count -eq 1) 'Synthetic decrypt output absent'
    $ticket=$lines[0].Substring('Local private ticket file: '.Length)
    Require ((Get-FileHash -LiteralPath $ticket -Algorithm SHA256).Hash -ceq (Get-FileHash -LiteralPath $OpaqueTicket -Algorithm SHA256).Hash) 'Opened synthetic ciphertext changed ticket bytes'
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$Binary
    $info.WorkingDirectory=$work
    $info.Arguments="p2p fetch $Model --sha256 $Pin --bytes $Bytes -"
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $reader=[IO.File]::Open($ticket,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $stage='framing'
        Check-TicketEnvelope $reader
        [Console]::InputEncoding=(New-Object Text.UTF8Encoding($true))
        $proc=New-Object Diagnostics.Process
        $proc.StartInfo=$info
        $stage='child-launch'
        Start-NoBomTicketChild $proc
        Require ([Console]::InputEncoding.GetPreamble().Length -eq 3) 'Forced BOM encoding was not restored'
        $stdout=$proc.StandardOutput.ReadToEndAsync()
        $stderr=$proc.StandardError.ReadToEndAsync()
        $stage='child-transfer'
        $reader.CopyTo($proc.StandardInput.BaseStream)
        $proc.StandardInput.Close()
        Require ($proc.WaitForExit(10000) -and $proc.ExitCode -ne 0) 'Expected strict offline independent pin refusal'
        $out=$stdout.GetAwaiter().GetResult()
        $err=$stderr.GetAwaiter().GetResult()
        Require (($out+' '+$err) -cmatch 'peer ticket does not match independent GGUF pin' -and
                 ($out+' '+$err) -cnotmatch 'invalid peer ticket prefix') 'Exact native parser did not reach the independent pin guard'
    } finally {$reader.Dispose()}
    Write-Output 'SYNTHETIC_CMS_EXACT_PIN_REFUSAL_PASS'
} catch {
    Write-Output ('SYNTHETIC_CMS_FIXTURE_PHASE='+$stage)
    throw 'Synthetic exact native fixture stopped'
} finally {
    [Console]::InputEncoding=$oldEncoding
    if ($null -ne $proc) {
        try {if (-not $proc.HasExited) {$proc.Kill()}} catch {}
        $proc.Dispose()
    }
    if ($null -ne $dir -and $dir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-P2P-Recipient-*')) {Remove-Item -LiteralPath $dir -Recurse -Force}
    Remove-Item -LiteralPath $work -Recurse -Force
}
