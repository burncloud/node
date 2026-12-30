# Real local Windows encryption/decryption using synthetic fixture bytes only.
# No user certificate, ticket, or network; helper never prints plaintext.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$scriptPath=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$t=$null;$e=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$t,[ref]$e)
if ($e.Count -ne 0) {throw 'Recipient helper parser failed'}
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in @('Require','Quote-NativeArg','Invoke-OpenSsl')})
if ($defs.Count -ne 3) {throw 'Missing native subprocess controls'}
. ([ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n"))
Require ((Quote-NativeArg 'C:\folder with spaces\') -ceq '"C:\folder with spaces\\"') 'Trailing-backslash quoting failed'
Require ((Quote-NativeArg 'a"b') -ceq '"a\"b"') 'Quote escaping failed'
$dir=$null;$fixtureDir=Join-Path ([IO.Path]::GetTempPath()) ('bc-recipient-synthetic-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureDir | Out-Null
try {
    $openssl=Get-Command openssl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $openssl) {$ssl=$openssl.Source} else {$ssl=Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'}
    if (-not (Test-Path -LiteralPath $ssl -PathType Leaf)) {throw 'Existing OpenSSL test tool absent'}
    $prepare=@(& $scriptPath -Mode Prepare -OpenSsl $ssl)
    $dirLine=@($prepare | Where-Object {$_ -like 'Keep private recipient directory on this machine: *'})
    if ($dirLine.Count -ne 1) {throw 'Recipient preparation did not report private directory'}
    $dir=$dirLine[0].Substring('Keep private recipient directory on this machine: '.Length)
    $pem=Join-Path $dir 'recipient-public.pem'
    $key=Join-Path $dir 'recipient-private.pem'
    if (-not (Test-Path -LiteralPath $pem) -or -not (Test-Path -LiteralPath $key)) {throw 'Synthetic recipient files absent'}
    $plain=Join-Path $fixtureDir 'synthetic.bin'
    [IO.File]::WriteAllBytes($plain,[Text.Encoding]::ASCII.GetBytes('synthetic non-secret ticket envelope control'))
    $cipher=Join-Path $fixtureDir 'synthetic.cms'
    $rc=Invoke-OpenSsl $ssl @('cms','-encrypt','-binary','-aes-256-gcm','-outform','DER','-recip',$pem,'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-in',$plain,'-out',$cipher)
    if ($rc -ne 0) {throw 'Synthetic CMS encryption failed'}
    $hash=(Get-FileHash -LiteralPath $cipher -Algorithm SHA256).Hash.ToLowerInvariant()
    $before=@(Get-ChildItem -LiteralPath $dir -Filter '*.private').Count
    $failed=$false
    try {& $scriptPath -Mode Decrypt -OpenSsl $ssl -RecipientDirectory $dir -CipherFile $cipher -CipherSha256 ('0'*64) | Out-Null}
    catch {if ($_.Exception.Message -notlike '*Ciphertext SHA-256 mismatch*') {throw};$failed=$true}
    if (-not $failed -or @(Get-ChildItem -LiteralPath $dir -Filter '*.private').Count -ne $before) {throw 'Mismatched ciphertext digest was accepted'}
    $result=@(& $scriptPath -Mode Decrypt -OpenSsl $ssl -RecipientDirectory $dir -CipherFile $cipher -CipherSha256 $hash)
    $lines=@($result | Where-Object {$_ -like 'Local private ticket file: *'})
    if ($lines.Count -ne 1) {throw 'Local decrypt output not found'}
    $ticket=$lines[0].Substring('Local private ticket file: '.Length)
    if ((Get-FileHash -LiteralPath $ticket -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $plain -Algorithm SHA256).Hash) {throw 'Synthetic plaintext hash mismatch'}
    if (($prepare -join ' ') -match 'BEGIN (RSA |)PRIVATE KEY' -or ($result -join ' ') -match 'synthetic non-secret') {throw 'Helper leaked private content'}
    Write-Output 'Native recipient preparation, ciphertext digest refusal, and opaque CMS roundtrip PASS'
} finally {
    if ($null -ne $dir -and $dir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-P2P-Recipient-*')) {Remove-Item -LiteralPath $dir -Recurse -Force}
    Remove-Item -LiteralPath $fixtureDir -Recurse -Force
}
