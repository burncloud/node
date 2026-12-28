# Test-only orchestration on a disposable GitHub-hosted native Windows VM.
# A genuine separate standard user runs the existing strict native harness.
# Never provision a user or change ACLs on a personal/self-hosted machine.
param(
    [Parameter(Mandatory=$true)][string]$InputRoot,
    [Parameter(Mandatory=$true)][string]$Fixture,
    [Parameter(Mandatory=$true)][string]$Browser,
    [Parameter(Mandatory=$true)][string]$Report,
    [Parameter(Mandatory=$true)][string]$Screenshot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'burncloud/node') {
    throw 'Disposable official hosted Windows runner required'
}
if ((Test-Path -LiteralPath $Report) -or (Test-Path -LiteralPath $Screenshot)) {
    throw 'Outputs already exist'
}
$scriptRoot = Split-Path -Parent $PSCommandPath
$runnerIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($runnerIdentity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This separate-user fixture requires a disposable elevated setup process; product must not run elevated'
}
$suffix = [Guid]::NewGuid().ToString('N')
$userName = 'bct' + $suffix.Substring(0,12)
$root = Join-Path $env:SystemDrive ('BurnCloudTransition-' + $suffix)
$user = $null
try {
    # Ephemeral credential: never print or invoke a shell with a password argument.
    $password = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $userName -Password $password -Description 'Disposable BurnCloud ordinary-user acceptance' -AccountNeverExpires
    $userSid = $user.SID
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $usersGroup | Where-Object { $_.SID -eq $userSid })) {
        Add-LocalGroupMember -Group $usersGroup -Member $user
    }
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $userSid }) {
        throw 'Synthetic account must not be an administrator'
    }

    if (Test-Path -LiteralPath $root) { throw 'Unexpected existing fixture directory' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in @($runnerIdentity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$prop,$allow))
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($userSid,[Security.AccessControl.FileSystemRights]::Modify,$inherit,$prop,$allow))
    Set-Acl -LiteralPath $root -AclObject $acl
    if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Fixture ACL not protected' }
    foreach ($sub in @('scripts','inputs','work')) {
        New-Item -ItemType Directory -Path (Join-Path $root $sub) | Out-Null
    }
    foreach ($name in @('test-native-windows-transition.py','test-runtime-resilience.py','windows-runtime-package.py','verify-continuity-journal.py','requirements-ui-windows-x86_64-py312.txt')) {
        Copy-Item -LiteralPath (Join-Path $scriptRoot $name) -Destination (Join-Path $root 'scripts')
    }
    foreach ($name in @('17982749669.zip','18026731234.zip','18025499543.zip')) {
        Copy-Item -LiteralPath (Join-Path $InputRoot $name) -Destination (Join-Path $root 'inputs')
    }
    Copy-Item -LiteralPath $Fixture -Destination (Join-Path $root 'inputs/embed.gguf')

    # Use the existing pinned Python setup; no machine-wide software installation.
    # Copy the base Python so the standard user has only this scoped runtime.
    $basePython = python -c "import sys; print(sys.base_prefix)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $basePython 'python.exe'))) {
        throw 'Pinned native Python unavailable'
    }
    Copy-Item -LiteralPath $basePython -Destination (Join-Path $root 'python') -Recurse
    $scopedPython = Join-Path $root 'python/python.exe'
    & $scopedPython -m venv (Join-Path $root 'venv')
    if ($LASTEXITCODE -ne 0) { throw 'Scoped test venv failed' }
    $py = Join-Path $root 'venv/Scripts/python.exe'
    & $py -m pip install --disable-pip-version-check --only-binary=:all: --require-hashes -r (Join-Path $root 'scripts/requirements-ui-windows-x86_64-py312.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Pinned test browser wheels failed' }

    $childScript = Join-Path $root 'scripts/test-native-windows-transition.py'
    $childReport = Join-Path $root 'work/report.json'
    $childShot = Join-Path $root 'work/rollback.png'
    # Windows argument quoting for only fixed path arguments; paths cannot contain quotes.
    $argv = @($childScript,'--old-pilot',(Join-Path $root 'inputs/17982749669.zip'),
        '--new-runtime',(Join-Path $root 'inputs/18026731234.zip'),
        '--new-pilot',(Join-Path $root 'inputs/18025499543.zip'),
        '--work-dir',(Join-Path $root 'work'),'--report',$childReport,
        '--embed',(Join-Path $root 'inputs/embed.gguf'),'--browser',$Browser,'--screenshot',$childShot,
        '--expected-user-sid',$userSid.Value)
    if ($argv | Where-Object { $_ -match '["\r\n]' }) { throw 'Unsupported argument' }
    $argsLine = ($argv | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $credential = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$password)
    $proc = Start-Process -FilePath $py -ArgumentList $argsLine -WorkingDirectory (Join-Path $root 'work') -Credential $credential -LoadUserProfile -UseNewEnvironment -PassThru -Wait -RedirectStandardOutput (Join-Path $root 'stdout.log') -RedirectStandardError (Join-Path $root 'stderr.log')
    if ($proc.ExitCode -ne 0) {
        # No credentials or original runner environment are included in child output.
        Get-Content -LiteralPath (Join-Path $root 'stderr.log') -Tail 20
        throw ('Ordinary-user transition failed with exit code ' + $proc.ExitCode)
    }
    $receipt = Get-Content -LiteralPath $childReport -Raw | ConvertFrom-Json
    if ($receipt.result -ne 'historical-native-cpu-cross-build-transition-pass' -or $receipt.actual_ordinary_user_sid -ne $userSid.Value -or -not $receipt.same_model_bytes -or -not $receipt.corrupt_candidate_rejected_before_execution -or -not $receipt.same_default_legacy_sentinels) {
        throw 'Ordinary-user receipt incomplete'
    }
    Copy-Item -LiteralPath $childReport -Destination $Report
    Copy-Item -LiteralPath $childShot -Destination $Screenshot
} finally {
    if ($user) { Remove-LocalUser -SID $user.SID }
    # Only our unique, explicitly scoped disposable fixture is removed.
    if ($root -eq (Join-Path $env:SystemDrive ('BurnCloudTransition-' + $suffix)) -and (Test-Path -LiteralPath $root -PathType Container)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
