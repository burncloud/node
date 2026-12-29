# Test-only orchestration on a disposable official hosted VM.
# The actual installer, Node executable and manual rollback run as a separate
# standard Windows user, never the elevated runner setup token.
param(
    [Parameter(Mandatory=$true)][string]$Builds,
    [Parameter(Mandatory=$true)][string]$Fixture,
    [Parameter(Mandatory=$true)][string]$EngineArchive,
    [Parameter(Mandatory=$true)][string]$Report
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'burncloud/node') {
    throw 'Disposable official hosted Windows runner required'
}
if ((Test-Path -LiteralPath $Report) -or (Get-FileHash -LiteralPath $Fixture -Algorithm SHA256).Hash.ToLowerInvariant() -ne '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662') {
    throw 'Output already exists or wrong exact public fixture'
}
if ((Split-Path -Leaf $EngineArchive) -ne 'llama-b13799-bin-win-cpu-x64.zip' -or (Get-FileHash -LiteralPath $EngineArchive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5') { throw 'Wrong pinned external engine archive' }
$runnerIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($runnerIdentity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Separate standard-user fixture requires disposable elevated setup token'
}
$suffix = [Guid]::NewGuid().ToString('N')
$userName = 'bcs' + $suffix.Substring(0,12)
$root = Join-Path $env:SystemDrive ('BurnCloudSetupPilot-' + $suffix)
$user = $null
$scriptRoot = Split-Path -Parent $PSCommandPath
try {
    $password = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $userName -Password $password -Description 'Disposable BurnCloud setup test' -AccountNeverExpires
    $sid = $user.SID
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $usersGroup | Where-Object { $_.SID -eq $sid })) {
        Add-LocalGroupMember -Group $usersGroup -Member $user
    }
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $sid }) {
        throw 'Test user must not be an administrator'
    }
    if (Test-Path -LiteralPath $root) { throw 'Fixture already exists' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($identity in @($runnerIdentity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$prop,$allow))
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::Modify,$inherit,$prop,$allow))
    Set-Acl -LiteralPath $root -AclObject $acl
    if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Fixture ACL must be protected' }
    foreach ($sub in @('scripts','builds','work','inputs')) {
        New-Item -ItemType Directory -Path (Join-Path $root $sub) | Out-Null
    }
    foreach ($name in @('test-native-setup-pilot.py','test-runtime-resilience.py')) {
        Copy-Item -LiteralPath (Join-Path $scriptRoot $name) -Destination (Join-Path $root 'scripts')
    }
    foreach ($name in @('setup-build-report.json','burncloud-setup-pilot-eb09a7df97cb.exe','burncloud-setup-pilot-b5d601d1f5b3.exe')) {
        Copy-Item -LiteralPath (Join-Path $Builds $name) -Destination (Join-Path $root 'builds')
    }
    Copy-Item -LiteralPath $Fixture -Destination (Join-Path $root 'inputs/embed.gguf')
    Copy-Item -LiteralPath $EngineArchive -Destination (Join-Path $root 'inputs/llama-b13799-bin-win-cpu-x64.zip')
    $basePython = python -c "import sys; print(sys.base_prefix)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $basePython 'python.exe'))) {
        throw 'Pinned native Python unavailable'
    }
    Copy-Item -LiteralPath $basePython -Destination (Join-Path $root 'python') -Recurse
    $py = Join-Path $root 'python/python.exe'
    $child = Join-Path $root 'work/report.json'
    $argv = @((Join-Path $root 'scripts/test-native-setup-pilot.py'),'--builds',(Join-Path $root 'builds'),
        '--fixture',(Join-Path $root 'inputs/embed.gguf'),'--engine-archive',(Join-Path $root 'inputs/llama-b13799-bin-win-cpu-x64.zip'),'--work',(Join-Path $root 'work'),
        '--report',$child,'--expected-sid',$sid.Value)
    if ($argv | Where-Object { $_ -match '["\r\n]' }) { throw 'Unsupported fixed argument' }
    $line = ($argv | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $credential = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$password)
    $proc = Start-Process -FilePath $py -ArgumentList $line -WorkingDirectory (Join-Path $root 'work') -Credential $credential -LoadUserProfile -UseNewEnvironment -PassThru -Wait -RedirectStandardOutput (Join-Path $root 'stdout.log') -RedirectStandardError (Join-Path $root 'stderr.log')
    if ($proc.ExitCode -ne 0) {
        Get-Content -LiteralPath (Join-Path $root 'stderr.log') -Tail 20
        throw ('Historical setup pilot failed as standard user, exit ' + $proc.ExitCode)
    }
    $r = Get-Content -LiteralPath $child -Raw | ConvertFrom-Json
    if ($r.result -ne 'historical-unsigned-native-cpu-setup-side-by-side-pass' -or $r.actual_ordinary_user_sid -ne $sid.Value -or
        -not $r.same_model_bytes -or -not $r.same_engine_bytes -or -not $r.official_engine.verified -or -not $r.tampered_candidate_rejected_before_execution -or -not $r.override_target_rejected -or
        -not $r.same_candidate_refused -or -not $r.user_file_preserved -or -not $r.both_registrations_removed -or
        -not $r.preexisting_install_root_junction_rejected -or -not $r.preexisting_install_candidate_junction_rejected -or
        -not $r.preexisting_uninstall_root_junction_rejected -or -not $r.preexisting_uninstall_candidate_junction_rejected -or
        $r.actual_inference.Count -ne 3 -or @($r.actual_inference | Where-Object { $_.dimensions -ne 384 -or $_.input_tokens -le 0 }).Count -ne 0) {
        throw 'Ordinary user setup receipt incomplete'
    }
    Copy-Item -LiteralPath $child -Destination $Report
} finally {
    if ($user) { Remove-LocalUser -SID $user.SID }
    # Installed engines/model stores deliberately have owner-only ACLs. The
    # runner administrator must not take ownership or widen them merely to
    # clean a test. The entire guarded, disposable GitHub-hosted VM is retired
    # at job exit; retain only this VM-local isolated fixture for teardown.
    # Never let an administrator cleanup attempt mask an actual child failure.
    if ($root -eq (Join-Path $env:SystemDrive ('BurnCloudSetupPilot-' + $suffix)) -and (Test-Path -LiteralPath $root -PathType Container)) {
        Write-Host 'Isolated test-root teardown delegated to disposable hosted VM; protected contents not opened or modified.'
    }
}
