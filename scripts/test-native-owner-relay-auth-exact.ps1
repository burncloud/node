# Synthetic fixtures only; no owner credentials/tickets are read.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Binary,
      [Parameter(Mandatory=$true)][string]$Report)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$helper=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($helper,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) {throw 'Existing private-directory helper parser failure'}
$defs=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in @('Require','Quote-NativeArg','Invoke-OpenSsl','Local-RegularFile','Find-OpenSsl','Get-PublicHash','Check-PrivateDirectory','New-PrivateDirectory')},$false))
foreach ($name in @('Require','Quote-NativeArg','Invoke-OpenSsl','Local-RegularFile','Find-OpenSsl','Get-PublicHash','Check-PrivateDirectory','New-PrivateDirectory')) {
    $def=@($defs | Where-Object Name -eq $name)
    if ($def.Count -ne 1) {throw 'Missing unique existing private-directory helper'}
    . ([scriptblock]::Create($def[0].Extent.Text))
}
function Protect-SyntheticFile([string]$Path,[bool]$Broad) {
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($owner);$acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    if ($Broad) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $after=Get-Acl -LiteralPath $Path
    Require ($after.AreAccessRulesProtected -and $after.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $owner.Value) 'Fixture file not protected'
    $allow=@($after.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -eq Allow | ForEach-Object {$_.IdentityReference.Value})
    Require (($allow -contains 'S-1-1-0') -eq $Broad -and $allow.Count -eq $(if ($Broad) {2} else {1}) -and $allow -contains $owner.Value) 'Fixture exact owner ACE invariant mismatch'
}
function Protect-SyntheticDirectory([string]$Path) {
    # cigar_windows_ipc storage policy requires exactly one owner FullControl
    # inheritable ACE, not even an extra SYSTEM ACE. Tighten the newly made
    # fixture before any synthetic value is written; never alter owner files.
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm(('O:{0}D:P(A;OICI;FA;;;{0})' -f $owner.Value))
    Set-Acl -LiteralPath $Path -AclObject $acl
    $after=Get-Acl -LiteralPath $Path
    $rules=@($after.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Require ($after.AreAccessRulesProtected -and $after.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $owner.Value -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $owner.Value) 'Exact native owner-only fixture directory invariant mismatch'
}
$root=$null;$broadParent=$null;$recipientDir=$null;$authDir=$null
try {
    $root=New-PrivateDirectory
    $broadParent=New-PrivateDirectory
    Protect-SyntheticDirectory $root
    Protect-SyntheticDirectory $broadParent
    # This literal is deliberately synthetic and incapable of authorizing a real service.
    $marker='SYNTHETIC-ONLY-BURNCloud-LOCAL-00000000'
    $utf8=[Text.UTF8Encoding]::new($false)
    foreach ($item in @(@{name='good.json';url='http://127.0.0.1:1/';broad=$false},@{name='wrong.json';url='http://127.0.0.1:2/';broad=$false},@{name='broad.json';url='http://127.0.0.1:1/';broad=$true})) {
        $path=Join-Path $root $item.name
        $json='[{"url":"'+$item.url+'","token":"'+$marker+'"}]'
        [IO.File]::WriteAllText($path,$json,$utf8)
        Protect-SyntheticFile $path $item.broad
    }
    $parentFile=Join-Path $broadParent 'owner.json'
    [IO.File]::Copy((Join-Path $root 'good.json'),$parentFile)
    Protect-SyntheticFile $parentFile $false
    $acl=Get-Acl -LiteralPath $broadParent
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::ReadAndExecute,[Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $broadParent -AclObject $acl
    $badRules=@((Get-Acl -LiteralPath $broadParent).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.IdentityReference.Value -eq 'S-1-1-0' -and $_.AccessControlType -eq 'Allow'})
    Require ($badRules.Count -gt 0) 'Broad private fixture directory failed to acquire test ACL'
    # The official deployment helper receives only exact encrypted CMS and
    # uses the actual native credential-file policy. This is a synthetic
    # throwaway recipient and marker, never an owner ticket or token.
    $ssl=Find-OpenSsl ''
    $prepare=@(& $helper -Mode Prepare -OpenSsl $ssl)
    $recipientLine=@($prepare | Where-Object {$_ -like 'Keep private recipient directory on this machine: *'})
    Require ($recipientLine.Count -eq 1) 'Synthetic recipient setup missing'
    $recipientDir=$recipientLine[0].Substring('Keep private recipient directory on this machine: '.Length)
    $pem=Join-Path $recipientDir 'recipient-public.pem'
    $cipher=Join-Path $root 'fixture-auth.cms'
    $rc=Invoke-OpenSsl $ssl @('cms','-encrypt','-binary','-aes-256-gcm','-outform','DER','-recip',$pem,'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-in',(Join-Path $root 'good.json'),'-out',$cipher)
    Require ($rc -eq 0) 'Synthetic authorization sealing failed'
    $installer=Join-Path $PSScriptRoot 'prepare-native-owner-relay-auth.ps1'
    $rejected=$false
    try {$null=& $installer -RecipientDirectory $recipientDir -CipherFile $cipher -CipherSha256 ('0'*64) -OpenSsl $ssl} catch {$rejected=$true}
    Require $rejected 'Wrong encrypted authorization SHA was accepted'
    $installed=@(& $installer -RecipientDirectory $recipientDir -CipherFile $cipher -CipherSha256 (Get-PublicHash $cipher) -OpenSsl $ssl)
    $lines=@($installed|Where-Object {$_ -like 'Local owner relay authorization file: *'})
    Require ($lines.Count -eq 1 -and (($installed -join ' ') -cnotmatch [Regex]::Escape($marker))) 'Synthetic private installation output invalid'
    $installedFile=$lines[0].Substring('Local owner relay authorization file: '.Length)
    $authDir=(Get-Item -LiteralPath $installedFile).DirectoryName
    Require ($authDir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-Relay-Auth-*') -and @((Get-ChildItem -LiteralPath $authDir -Force)).Count -eq 1) 'Unexpected private installation directory contents'
    & python (Join-Path $PSScriptRoot 'test-native-owner-relay-auth-exact.py') --binary $Binary --fixture $root --broad-parent-file $parentFile --sealed-auth-file $installedFile --report $Report
    if ($LASTEXITCODE -ne 0) {throw 'Exact native relay authorization fixture failed'}
} finally {
    if ($null -ne $authDir -and $authDir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-Relay-Auth-*')) {Remove-Item -LiteralPath $authDir -Recurse -Force}
    if ($null -ne $recipientDir -and $recipientDir -like (Join-Path $env:LOCALAPPDATA 'BurnCloud-P2P-Recipient-*')) {Remove-Item -LiteralPath $recipientDir -Recurse -Force}
    if ($null -ne $broadParent -and (Test-Path -LiteralPath $broadParent)) {Remove-Item -LiteralPath $broadParent -Recurse -Force}
    if ($null -ne $root -and (Test-Path -LiteralPath $root)) {Remove-Item -LiteralPath $root -Recurse -Force}
}
