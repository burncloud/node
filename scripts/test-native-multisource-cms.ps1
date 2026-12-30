# Synthetic-only Windows local recipient regression. No real tickets or network.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Report)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Need([bool]$Ok,[string]$Reason) {if (-not $Ok) {throw $Reason}}
function Import-Functions([string]$Path,[string[]]$Names) {
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    Need ($errors.Count -eq 0) 'helper parse failed'
    $defs=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $Names})
    Need ($defs.Count -eq $Names.Count) 'helper functions unavailable'
    return [ScriptBlock]::Create(($defs|ForEach-Object {$_.Extent.Text}) -join "`n")
}
$helper=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$pilot=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
. (Import-Functions $helper @('Require','Quote-NativeArg','Invoke-OpenSsl','Local-RegularFile','Find-OpenSsl','Get-PublicHash'))
. (Import-Functions $pilot @('Check-TicketEnvelope'))
Need ($env:OS -eq 'Windows_NT') 'native Windows fixture only'
$ssl=Find-OpenSsl ''
$root=Join-Path ([IO.Path]::GetTempPath()) ('bc-multicms-inert-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $root
$dir=$null;$stage='prepare'
function Encrypt-Fixture([string]$Name,[byte[]]$Bytes) {
    $plain=Join-Path $root ($Name+'.inert')
    $cipher=Join-Path $root ($Name+'.cms')
    [IO.File]::WriteAllBytes($plain,$Bytes)
    $rc=Invoke-OpenSsl $ssl @('cms','-encrypt','-binary','-aes-256-gcm','-outform','DER','-recip',$pem,'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-in',$plain,'-out',$cipher)
    Need ($rc -eq 0) 'fixture encryption failed'
    return [ordered]@{Path=$cipher;Hash=(Get-PublicHash $cipher)}
}
function Require-Refusal([string[]]$Files,[string[]]$Pins,[string]$Expected) {
    $before=@(Get-ChildItem -LiteralPath $dir -Force).Count
    $refused=$false
    try {$null=& $helper -Mode DecryptMany -OpenSsl $ssl -RecipientDirectory $dir -CipherFiles $Files -CipherSha256s $Pins}
    catch {Need ($_.Exception.Message -ceq $Expected) 'unexpected refusal reason';$refused=$true}
    Need $refused 'invalid ciphertexts accepted'
    Need (@(Get-ChildItem -LiteralPath $dir -Force).Count -eq $before) 'failed operation left new artifacts'
}
try {
    $prepared=@(& $helper -Mode Prepare -OpenSsl $ssl)
    $line=@($prepared|Where-Object {$_ -like 'Keep private recipient directory on this machine: *'})
    Need ($line.Count -eq 1) 'fixture recipient missing'
    $dir=$line[0].Substring('Keep private recipient directory on this machine: '.Length)
    $pem=Join-Path $dir 'recipient-public.pem'
    # No locally real or valid tickets: deliberately inert grammar fixtures.
    $stage='encrypt'
    $a=Encrypt-Fixture 'a' ([Text.Encoding]::ASCII.GetBytes("burncloud1_INERT_FIRST"))
    $b=Encrypt-Fixture 'b' ([Text.Encoding]::ASCII.GetBytes("burncloud1_INERT_SECOND`r`n"))
    $dup=Encrypt-Fixture 'dup' ([Text.Encoding]::ASCII.GetBytes("burncloud1_INERT_FIRST`n"))
    $badBytes=[byte[]](@(239,187,191)+[Text.Encoding]::ASCII.GetBytes('burncloud1_INERT_BAD'))
    $bad=Encrypt-Fixture 'bad' $badBytes
    $stage='combine'
    $before=@(Get-ChildItem -LiteralPath $dir -Force).Count
    $combined=@(& $helper -Mode DecryptMany -OpenSsl $ssl -RecipientDirectory $dir -CipherFiles @($a.Path,$b.Path) -CipherSha256s @($a.Hash,$b.Hash))
    $result=@($combined|Where-Object {$_ -like 'Local private ticket file: *'})
    Need ($result.Count -eq 1 -and $combined -contains 'Opaque ticket line count: 2') 'missing combined result'
    $path=$result[0].Substring('Local private ticket file: '.Length)
    Need (@(Get-ChildItem -LiteralPath $dir -Force).Count -eq $before+1) 'temporary files remained'
    $expected=[Text.Encoding]::ASCII.GetBytes("burncloud1_INERT_FIRST`nburncloud1_INERT_SECOND`n")
    $expectedPath=Join-Path $root 'expected.inert'
    [IO.File]::WriteAllBytes($expectedPath,$expected)
    Need ((Get-PublicHash $path) -ceq (Get-PublicHash $expectedPath)) 'combined bytes differ'
    $reader=[IO.File]::OpenRead($path)
    try {Check-TicketEnvelope $reader} finally {$reader.Dispose()}
    $stage='negative'
    Require-Refusal @($a.Path,$dup.Path) @($a.Hash,$dup.Hash) 'Duplicate opaque ticket line'
    Require-Refusal @($a.Path,$bad.Path) @($a.Hash,$bad.Hash) 'Decrypted envelope is not ASCII without BOM'
    Require-Refusal @($a.Path,$b.Path) @($a.Hash,('0'*64)) 'Ciphertext SHA-256 mismatch'
    Require-Refusal @($a.Path,$a.Path) @($a.Hash,$a.Hash) 'Duplicate ciphertext path or pin'
    Need ((Get-PublicHash $path) -ceq (Get-PublicHash $expectedPath)) 'existing combined fixture was modified'
    $stage='single-legacy'
    $single=@(& $helper -Mode Decrypt -OpenSsl $ssl -RecipientDirectory $dir -CipherFile $a.Path -CipherSha256 $a.Hash)
    $singleLine=@($single|Where-Object {$_ -like 'Local private ticket file: *'})
    Need ($singleLine.Count -eq 1) 'legacy single result missing'
    $singlePath=$singleLine[0].Substring('Local private ticket file: '.Length)
    Need ((Get-PublicHash $singlePath) -ceq (Get-PublicHash (Join-Path $root 'a.inert'))) 'legacy exact bytes changed'
    $out=[ordered]@{result='pass';scope='native local synthetic opaque CMS combination; no live grant, node, network or route proof';
        ps_version=$PSVersionTable.PSVersion.ToString();combined_line_count=2;combined_exact_ascii_lf=$true;
        pilot_framing_accepted=$true;duplicate_line_refused=$true;bom_refused=$true;wrong_hash_refused=$true;
        duplicate_cipher_refused=$true;failed_outputs_cleaned=$true;prior_result_preserved=$true;legacy_single_exact=$true}
    $out|ConvertTo-Json|Set-Content -LiteralPath $Report -Encoding UTF8
    Write-Output 'Native synthetic multi-CMS exact framing and refusal controls: PASS'
} catch {
    Write-Output ('Synthetic multi-CMS phase: '+$stage)
    throw 'Synthetic multi-CMS invariant failed'
} finally {
    if ($null -ne $dir -and $dir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-P2P-Recipient-*')) {Remove-Item -LiteralPath $dir -Recurse -Force}
    Remove-Item -LiteralPath $root -Recurse -Force
}
