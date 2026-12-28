# Disposable GitHub-hosted Windows only. MSI runs as an actual separate ordinary user.
param(
    [Parameter(Mandatory=$true)][string]$InputRoot,
    [Parameter(Mandatory=$true)][string]$Fixture,
    [Parameter(Mandatory=$true)][string]$Browser,
    [Parameter(Mandatory=$true)][string]$Report,
    [Parameter(Mandatory=$true)][string]$Screenshot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'burncloud/node' -or $env:GITHUB_REF -ne 'refs/heads/test/msi-policy-diagnostic-20261228') {
    throw 'Exact disposable hosted Windows test required'
}
if ((Test-Path -LiteralPath $Report) -or (Test-Path -LiteralPath $Screenshot)) { throw 'Outputs already exist' }
$scriptRoot = Split-Path -Parent $PSCommandPath
$parentScripts = Split-Path -Parent $scriptRoot
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Disposable setup user must be elevated' }
$suffix = [Guid]::NewGuid().ToString('N')
$userName = 'bcm' + $suffix.Substring(0,12)
$root = Join-Path $env:SystemDrive ('BurnCloudMSIPreview-' + $suffix)
$user = $null
try {
    $password = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $userName -Password $password -Description 'Disposable BurnCloud MSI test user' -AccountNeverExpires
    $sid = $user.SID
    $group = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $group | Where-Object { $_.SID -eq $sid })) { Add-LocalGroupMember -Group $group -Member $user }
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $sid }) { throw 'MSI test account is administrator' }
    if (Test-Path -LiteralPath $root) { throw 'Fixture already exists' }
    New-Item -ItemType Directory -Path $root | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($owner in @($id.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$prop,$allow))
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::Modify,$inherit,$prop,$allow))
    Set-Acl -LiteralPath $root -AclObject $acl
    if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Fixture ACL not protected' }
    foreach ($sub in @('scripts','inputs','work')) { New-Item -ItemType Directory -Path (Join-Path $root $sub) | Out-Null }
    foreach ($name in @('test-native-windows-transition.py','test-runtime-resilience.py','windows-runtime-package.py','verify-continuity-journal.py','requirements-ui-windows-x86_64-py312.txt')) {
        Copy-Item -LiteralPath (Join-Path $parentScripts $name) -Destination (Join-Path $root 'scripts')
    }
    Copy-Item -LiteralPath (Join-Path $scriptRoot 'test-native-preview-install.py') -Destination (Join-Path $root 'scripts')
    foreach ($name in @('A-preview.msi','B-preview.msi','B-preview-intentional-failure.msi','A-pin.json','B-pin.json','B-failed-pin.json')) {
        Copy-Item -LiteralPath (Join-Path $InputRoot $name) -Destination (Join-Path $root 'inputs')
    }
    Copy-Item -LiteralPath $Fixture -Destination (Join-Path $root 'inputs/embed.gguf')
    $base = python -c "import sys; print(sys.base_prefix)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $base 'python.exe'))) { throw 'Pinned native Python unavailable' }
    Copy-Item -LiteralPath $base -Destination (Join-Path $root 'python') -Recurse
    & (Join-Path $root 'python/python.exe') -m venv (Join-Path $root 'venv')
    if ($LASTEXITCODE -ne 0) { throw 'Scoped venv failed' }
    $py = Join-Path $root 'venv/Scripts/python.exe'
    & $py -m pip install --disable-pip-version-check --only-binary=:all: --require-hashes -r (Join-Path $root 'scripts/requirements-ui-windows-x86_64-py312.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Pinned test-only browser runtime failed' }
    $result = Join-Path $root 'report.json'
    # Start-Process -Credential uses a logon process API with a 1024-character
    # limit. Work only inside this owned fixture; use fixed relative paths.
    $args0 = @('scripts/test-native-preview-install.py','--helpers','scripts/test-native-windows-transition.py',
        '--work','work','--a','inputs/A-preview.msi','--b','inputs/B-preview.msi',
        '--failed','inputs/B-preview-intentional-failure.msi','--a-pin','inputs/A-pin.json',
        '--b-pin','inputs/B-pin.json','--failed-pin','inputs/B-failed-pin.json',
        '--embed','inputs/embed.gguf','--browser',$Browser,'--report','report.json','--sid',$sid.Value,
        '--synthetic-user',$userName,'--explicit-disposable-runner')
    if ($args0 | Where-Object { $_ -match '["\r\n]' }) { throw 'Unsupported argument' }
    $argsLine = ($args0 | ForEach-Object { '"' + $_ + '"' }) -join ' '
    if ($argsLine.Length + $py.Length + 4 -ge 1024) { throw 'Scoped Windows logon command exceeds supported length' }
    Write-Host ('Scoped test launch command length: ' + ($argsLine.Length + $py.Length + 4))
    $credential = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$password)
    $proc = Start-Process -FilePath $py -ArgumentList $argsLine -WorkingDirectory $root -Credential $credential -LoadUserProfile -UseNewEnvironment -PassThru -Wait -RedirectStandardOutput (Join-Path $root 'stdout.log') -RedirectStandardError (Join-Path $root 'stderr.log')
    if ($proc.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $result -PathType Leaf) { Copy-Item -LiteralPath $result -Destination $Report }
        Get-Content -LiteralPath (Join-Path $root 'stderr.log') -Tail 20
        throw ('MSI ordinary-user experiment failed with exit ' + $proc.ExitCode)
    }
    $receipt = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
    if ($receipt.result -ne 'native-ordinary-user-test-msi-transaction-pass' -or $receipt.ordinary_user_sid -ne $sid.Value -or -not $receipt.same_model_bytes -or -not $receipt.same_default_legacy_sentinels -or -not $receipt.preview_install_removed -or $receipt.actual_inference_stages.Count -ne 3) { throw 'Incomplete MSI receipt' }
    $shot = Join-Path $root 'work/rollback.png'
    if ((Get-FileHash -LiteralPath $shot -Algorithm SHA256).Hash.ToLowerInvariant() -ne $receipt.actual_inference_stages[1].restored_listing_screenshot.sha256) { throw 'Rollback screenshot mismatch' }
    Copy-Item -LiteralPath $result -Destination $Report
    Copy-Item -LiteralPath $shot -Destination $Screenshot
} finally {
    if ($user) { Remove-LocalUser -SID $user.SID }
    if ($root -eq (Join-Path $env:SystemDrive ('BurnCloudMSIPreview-' + $suffix)) -and (Test-Path -LiteralPath $root -PathType Container)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
