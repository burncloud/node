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
$defs=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in @('Require','Check-PrivateDirectory','New-PrivateDirectory')},$false))
foreach ($name in @('Require','Check-PrivateDirectory','New-PrivateDirectory')) {
    $def=@($defs | Where-Object Name -eq $name)
    if ($def.Count -ne 1) {throw 'Missing unique existing private-directory helper'}
    . ([scriptblock]::Create($def[0].Extent.Text))
}
function Protect-SyntheticFile([string]$Path,[bool]$Broad) {
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($owner);$acl.SetAccessRuleProtection($true,$false)
    foreach ($who in @($owner,$system)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    }
    if ($Broad) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $after=Get-Acl -LiteralPath $Path
    Require ($after.AreAccessRulesProtected -and $after.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $owner.Value) 'Fixture file not protected'
    $allow=@($after.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -eq Allow | ForEach-Object {$_.IdentityReference.Value})
    Require (($allow -contains 'S-1-1-0') -eq $Broad) 'Fixture broad ACL invariant mismatch'
}
$root=$null;$broadParent=$null
try {
    $root=New-PrivateDirectory
    $broadParent=New-PrivateDirectory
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
    & python (Join-Path $PSScriptRoot 'test-native-owner-relay-auth-exact.py') --binary $Binary --fixture $root --broad-parent-file $parentFile --report $Report
    if ($LASTEXITCODE -ne 0) {throw 'Exact native relay authorization fixture failed'}
} finally {
    if ($null -ne $broadParent -and (Test-Path -LiteralPath $broadParent)) {Remove-Item -LiteralPath $broadParent -Recurse -Force}
    if ($null -ne $root -and (Test-Path -LiteralPath $root)) {Remove-Item -LiteralPath $root -Recurse -Force}
}
