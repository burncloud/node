# Native Windows, local operations only. Public PEM is the only file to upload.
# Never send the private-key file or plaintext ticket to another person.
[CmdletBinding()]
param(
    [ValidateSet('Prepare','Decrypt')][string]$Mode='Prepare',
    [string]$RecipientDirectory,
    [string]$OpenSsl,
    [string]$CipherFile,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$CipherSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Require([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}
# Windows PowerShell 5.1 may turn normal native stderr progress into a
# terminating NativeCommandError. Use an owned process, no shell, drain both
# streams without exposing contents. Quote Windows argv including trailing
# backslashes rather than concatenating untrusted file paths into a command.
function Quote-NativeArg([string]$Arg) {
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') {return $Arg}
    $b=New-Object Text.StringBuilder
    $null=$b.Append('"');$slashes=0
    foreach ($c in $Arg.ToCharArray()) {
        if ($c -eq [char]92) {$slashes++;continue}
        if ($c -eq '"') {
            $null=$b.Append(('\'*(2*$slashes+1)));$null=$b.Append('"')
        } else {
            $null=$b.Append(('\'*$slashes));$null=$b.Append($c)
        }
        $slashes=0
    }
    $null=$b.Append(('\'*(2*$slashes)));$null=$b.Append('"')
    return $b.ToString()
}
function Invoke-OpenSsl([string]$Exe,[string[]]$Arguments,[int]$TimeoutSeconds=60) {
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$Exe
    $info.Arguments=($Arguments | ForEach-Object {Quote-NativeArg $_}) -join ' '
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $proc=New-Object Diagnostics.Process
    $proc.StartInfo=$info;$started=$false
    try {
        $started=$proc.Start();Require $started 'Owned OpenSSL process failed to start'
        $stdout=$proc.StandardOutput.ReadToEndAsync();$stderr=$proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutSeconds*1000)) {
            $proc.Kill();$null=$proc.WaitForExit(10000)
            throw 'Owned OpenSSL process timed out'
        }
        $proc.WaitForExit()
        # Drain and discard normal native diagnostics, never echo them.
        $null=$stdout.GetAwaiter().GetResult();$null=$stderr.GetAwaiter().GetResult()
        return $proc.ExitCode
    } finally {
        if ($started -and -not $proc.HasExited) {try {$proc.Kill()} catch {}}
        $proc.Dispose()
    }
}
function Local-RegularFile([string]$Path) {
    Require (-not [string]::IsNullOrWhiteSpace($Path)) 'Specify a local file'
    $item=Get-Item -LiteralPath $Path -Force
    Require (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Not an ordinary local file'
    Require ($item.FullName -cmatch '^[A-Za-z]:\\') 'File must be on a local Windows drive'
    return $item.FullName
}
function Find-OpenSsl([string]$Explicit) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {return (Local-RegularFile $Explicit)}
    $known=@()
    if ($env:ProgramFiles) {$known+= (Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe')}
    foreach ($p in $known) {if (Test-Path -LiteralPath $p -PathType Leaf) {return (Local-RegularFile $p)}}
    $cmd=Get-Command openssl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) {return (Local-RegularFile $cmd.Source)}
    throw 'No existing OpenSSL executable found; use a trusted existing OpenSSL installation, do not upload a private key'
}
function Get-PublicHash([string]$Path) {return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Check-PrivateDirectory([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    Require ($item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Not a regular private directory'
    Require ($item.FullName -cmatch '^[A-Za-z]:\\') 'Directory must be on a local Windows drive'
    $acl=Get-Acl -LiteralPath $item.FullName
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    Require ($acl.AreAccessRulesProtected -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $owner.Value) 'Recipient directory is not owner-private'
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) {
            Require ($rule.IdentityReference.Value -in @($owner.Value,$system.Value)) 'Recipient directory grants another account access'
        }
    }
    return $item.FullName
}
function New-PrivateDirectory {
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $dir=Join-Path $env:LOCALAPPDATA ('BurnCloud-P2P-Recipient-'+[Guid]::NewGuid().ToString('N'))
    Require (-not (Test-Path -LiteralPath $dir)) 'Recipient directory already exists'
    New-Item -ItemType Directory -Path $dir | Out-Null
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true,$false)
    $flags=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($who in @($owner,$system)) {
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($who,[Security.AccessControl.FileSystemRights]::FullControl,$flags,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $dir -AclObject $acl
    return (Check-PrivateDirectory $dir)
}
Require ($env:OS -eq 'Windows_NT') 'Native Windows required'
$ssl=Find-OpenSsl $OpenSsl
if ($Mode -ceq 'Prepare') {
    Require ([string]::IsNullOrWhiteSpace($RecipientDirectory)) 'Prepare always creates a new private directory; never overwrites a key'
    $dir=New-PrivateDirectory
    $pem=Join-Path $dir 'recipient-public.pem'
    $key=Join-Path $dir 'recipient-private.pem'
    $rc=Invoke-OpenSsl $ssl @('req','-x509','-newkey','rsa:3072','-nodes','-days','2','-sha256','-subj','/CN=BurnCloud-3060-Private-Pilot-Recipient','-keyout',$key,'-out',$pem)
    Require ($rc -eq 0 -and (Test-Path -LiteralPath $key) -and (Test-Path -LiteralPath $pem)) 'Local certificate generation failed'
    $rc=Invoke-OpenSsl $ssl @('x509','-in',$pem,'-checkend','7500','-noout')
    Require ($rc -eq 0) 'Public recipient certificate expires too soon'
    Write-Output ('Public PEM to send: '+$pem)
    Write-Output ('Public PEM SHA-256: '+(Get-PublicHash $pem))
    Write-Output ('Keep private recipient directory on this machine: '+$dir)
} else {
    Require (-not [string]::IsNullOrWhiteSpace($RecipientDirectory) -and -not [string]::IsNullOrWhiteSpace($CipherFile) -and -not [string]::IsNullOrWhiteSpace($CipherSha256)) 'Specify recipient directory, encrypted CMS file and exact SHA-256'
    $dir=Check-PrivateDirectory $RecipientDirectory
    $pem=Local-RegularFile (Join-Path $dir 'recipient-public.pem')
    $key=Local-RegularFile (Join-Path $dir 'recipient-private.pem')
    $cipher=Local-RegularFile $CipherFile
    Require ((Get-PublicHash $cipher) -ceq $CipherSha256) 'Ciphertext SHA-256 mismatch'
    $ticket=Join-Path $dir ('ticket-'+[Guid]::NewGuid().ToString('N')+'.private')
    Require (-not (Test-Path -LiteralPath $ticket)) 'Refuse to replace existing ticket'
    $rc=Invoke-OpenSsl $ssl @('cms','-decrypt','-binary','-inform','DER','-in',$cipher,'-recip',$pem,'-inkey',$key,'-out',$ticket)
    if ($rc -ne 0) {if (Test-Path -LiteralPath $ticket) {Remove-Item -LiteralPath $ticket -Force};throw 'Local encrypted ticket decryption failed'}
    $info=Get-Item -LiteralPath (Local-RegularFile $ticket)
    Require ($info.Length -gt 0 -and $info.Length -le 1048576) 'Unexpected opaque ticket length'
    Write-Output ('Local private ticket file: '+$ticket)
    Write-Output ('Local ticket SHA-256: '+(Get-PublicHash $ticket))
    Write-Output 'Use the file locally with -TicketFile; never upload or print it.'
}
