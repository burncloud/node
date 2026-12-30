# Opaque locally provisioned owner relay authorization; no raw credential output.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RecipientDirectory,
      [Parameter(Mandatory=$true)][string]$CipherFile,
      [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$CipherSha256,
      [string]$OpenSsl)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# Reuse checked, bounded native OpenSSL invocation and ciphertext copy.
$source=Join-Path $PSScriptRoot 'prepare-native-p2p-recipient.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
$wanted=@('Require','Quote-NativeArg','Invoke-OpenSsl','Local-RegularFile','Find-OpenSsl','Get-PublicHash','Check-PrivateDirectory','Copy-VerifiedCipher')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($errors.Count -ne 0 -or $defs.Count -ne $wanted.Count) {throw 'Required local recipient helper functions unavailable'}
. ([ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n"))
function Check-LocalAncestors([string]$Directory) {
    $dir=Get-Item -LiteralPath $Directory -Force
    Require ($dir.PSIsContainer -and $dir.FullName -cmatch '^[A-Za-z]:\\') 'Local fixed drive directory required'
    $drive=[IO.DriveInfo]::new($dir.Root.FullName)
    Require ($drive.DriveType -eq [IO.DriveType]::Fixed -and $drive.DriveFormat -ceq 'NTFS') 'Local fixed NTFS required'
    while ($null -ne $dir) {
        Require (-not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse directory refused'
        $dir=$dir.Parent
    }
}
function Check-ExactOwnerAcl([string]$Path,[bool]$Directory) {
    $item=Get-Item -LiteralPath $Path -Force
    Require ($item.PSIsContainer -eq $Directory -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected local auth file type'
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=Get-Acl -LiteralPath $Path
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Require ($acl.AreAccessRulesProtected -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $owner.Value -and $rules.Count -eq 1) 'Auth storage must use exact sole-owner protected DACL'
    $rule=$rules[0]
    $expected=if ($Directory) {[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit} else {[Security.AccessControl.InheritanceFlags]::None}
    Require ($rule.IdentityReference.Value -eq $owner.Value -and -not $rule.IsInherited -and $rule.AccessControlType -eq 'Allow' -and $rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl -and $rule.InheritanceFlags -eq $expected -and $rule.PropagationFlags -eq 'None') 'Auth storage ACE mismatch'
}
Require ($env:OS -eq 'Windows_NT') 'Native Windows required'
$ssl=Find-OpenSsl $OpenSsl
$recipient=Check-PrivateDirectory $RecipientDirectory
Check-LocalAncestors $recipient
$pem=Local-RegularFile (Join-Path $recipient 'recipient-public.pem')
$key=Local-RegularFile (Join-Path $recipient 'recipient-private.pem')
$cipher=Local-RegularFile $CipherFile
# New directory only: never change an existing user's filesystem ACL.
Check-LocalAncestors $env:LOCALAPPDATA
$root=Join-Path $env:LOCALAPPDATA ('BurnCloud-Relay-Auth-'+[Guid]::NewGuid().ToString('N'))
$created=$false;$complete=$false
try {
    Require (-not (Test-Path -LiteralPath $root)) 'Auth directory already exists'
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    $created=$true
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $dirAcl=[Security.AccessControl.DirectorySecurity]::new()
    $dirAcl.SetSecurityDescriptorSddlForm(('O:{0}D:P(A;OICI;FA;;;{0})' -f $owner.Value))
    Set-Acl -LiteralPath $root -AclObject $dirAcl
    Check-ExactOwnerAcl $root $true
    $sealed=Join-Path $root 'cipher.tmp'
    Copy-VerifiedCipher $cipher $CipherSha256 $sealed
    $auth=Join-Path $root 'relay-auth.json'
    # Before any plaintext is written, create a fresh empty file in the
    # protected directory and set the exact sole-owner file DACL. Neither
    # the wrapper nor the terminal reads or hashes the decrypted file.
    $file=[IO.File]::Open($auth,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $file.Dispose()
    $fileAcl=[Security.AccessControl.FileSecurity]::new()
    $fileAcl.SetSecurityDescriptorSddlForm(('O:{0}D:P(A;;FA;;;{0})' -f $owner.Value))
    Set-Acl -LiteralPath $auth -AclObject $fileAcl
    Check-ExactOwnerAcl $auth $false
    $rc=Invoke-OpenSsl $ssl @('cms','-decrypt','-binary','-inform','DER','-in',$sealed,'-recip',$pem,'-inkey',$key,'-out',$auth)
    Require ($rc -eq 0) 'Local encrypted owner relay authorization decryption failed'
    Check-ExactOwnerAcl $root $true
    Check-ExactOwnerAcl $auth $false
    $meta=Get-Item -LiteralPath $auth -Force
    Require ($meta.Length -gt 0 -and $meta.Length -le 16384) 'Invalid opaque owner relay authorization size'
    Remove-Item -LiteralPath $sealed -Force
    $complete=$true
    Write-Output ('Local owner relay authorization file: '+$auth)
    Write-Output 'Use this path locally with -OwnedRelayAuthFile. Do not upload, print, or hash the decrypted file.'
} finally {
    if ($created -and -not $complete -and (Test-Path -LiteralPath $root)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
