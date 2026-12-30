# Disposable hosted Windows only. Actual shortcut + browser run under standard user.
param(
    [Parameter(Mandatory=$true)][string]$Payload,
    [Parameter(Mandatory=$true)][string]$Archive,
    [Parameter(Mandatory=$true)][string]$Chat,
    [Parameter(Mandatory=$true)][string]$ReportDir,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true)][ValidatePattern('^[1-9][0-9]{0,19}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$BinarySha,
    [string]$SetupFile
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'burncloud/node') {throw 'Disposable official hosted Windows runner required'}
if (Test-Path -LiteralPath $ReportDir) {throw 'Report directory must not exist'}
if ((Get-FileHash -LiteralPath $Chat -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57') {throw 'Wrong pinned chat fixture'}
if ((Get-Item -LiteralPath $Archive).Length -ne 27821529 -or (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5') {throw 'Wrong pinned official CPU archive'}
if ((Get-FileHash -LiteralPath (Join-Path $Payload 'burncloud.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $BinarySha) {throw 'Wrong exact runtime EXE'}
$setupMode=-not [string]::IsNullOrEmpty($SetupFile)
if ($setupMode) {
    if ($BinarySha -ne 'c1dc92d6cf3cf2924ba03f6ce18b19316d8e872ff2ff85df206acd2916fe9d0c' -or
        (Get-Item -LiteralPath $SetupFile).Length -ne 8417463 -or
        (Get-FileHash -LiteralPath $SetupFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne '4da10cd4d19bdb8eb453855c9e637ae094dfa3149bf2b7b1c4637f7d017d5c08') {throw 'Wrong pinned unsigned Setup'}
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Disposable separate-account setup token required'}
$browser=@(
    "$env:ProgramFiles/Google/Chrome/Application/chrome.exe",
    "${env:ProgramFiles(x86)}/Google/Chrome/Application/chrome.exe",
    "$env:ProgramFiles/Microsoft/Edge/Application/msedge.exe",
    "${env:ProgramFiles(x86)}/Microsoft/Edge/Application/msedge.exe"
) | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
if (-not $browser) {throw 'Installed native browser unavailable'}
$suffix=[Guid]::NewGuid().ToString('N')
$userName='bcs'+$suffix.Substring(0,12)
$root=Join-Path $env:SystemDrive ('BCNS-'+$suffix)
$user=$null
$rootCreated=$false
$scriptRoot=Split-Path -Parent $PSCommandPath
try {
    $password=ConvertTo-SecureString ('Aa1!'+[Guid]::NewGuid().ToString('N')+[Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user=New-LocalUser -Name $userName -Password $password -Description 'Disposable BurnCloud next-start pilot' -AccountNeverExpires
    $sid=$user.SID
    $usersGroup=Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $usersGroup | Where-Object {$_.SID -eq $sid})) {Add-LocalGroupMember -Group $usersGroup -Member $user}
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object {$_.SID -eq $sid}) {throw 'Test user is administrator'}
    if (Test-Path -LiteralPath $root) {throw 'Fixture collision'}
    New-Item -ItemType Directory -Path $root | Out-Null
    $rootCreated=$true
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop=[Security.AccessControl.PropagationFlags]::None
    $allow=[Security.AccessControl.AccessControlType]::Allow
    foreach($who in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$prop,$allow))
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::Modify,$inherit,$prop,$allow))
    Set-Acl -LiteralPath $root -AclObject $acl
    if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) {throw 'Fixture ACL must be protected'}
    foreach($sub in @('scripts','runtime','inputs','work')) {New-Item -ItemType Directory -Path (Join-Path $root $sub) | Out-Null}
    foreach($name in @('burncloud.exe','README.txt','THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt','runtime-manifest.json','SHA256SUMS')) {
        Copy-Item -LiteralPath (Join-Path $Payload $name) -Destination (Join-Path $root 'runtime')
    }
    Copy-Item -LiteralPath (Join-Path $scriptRoot 'test-packaged-startup-selection.py') -Destination (Join-Path $root 'scripts')
    Copy-Item -LiteralPath $Chat -Destination (Join-Path $root 'inputs/chat.gguf')
    Copy-Item -LiteralPath $Archive -Destination (Join-Path $root 'inputs/llama-b13799-bin-win-cpu-x64.zip')
    if ($setupMode) {Copy-Item -LiteralPath $SetupFile -Destination (Join-Path $root 'inputs/setup.exe')}
    $basePython=python -c "import sys; print(sys.base_prefix)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $basePython 'python.exe'))) {throw 'Pinned native Python unavailable'}
    Copy-Item -LiteralPath $basePython -Destination (Join-Path $root 'python') -Recurse
    $py=Join-Path $root 'python/python.exe'
    $wheelRoot=Join-Path $root 'wheels'
    New-Item -ItemType Directory -Path $wheelRoot | Out-Null
    & $py -m pip install --target $wheelRoot --disable-pip-version-check --only-binary=:all: --require-hashes -r (Join-Path $scriptRoot 'requirements-ui-windows-x86_64-py312.txt')
    if ($LASTEXITCODE -ne 0) {throw 'Pinned browser test wheels failed'}
    # pip can move files from its private temporary directory on the same NTFS volume.
    # Inherit only the already-protected disposable fixture ACL, not the runner's temp ACL.
    & icacls.exe $wheelRoot /reset /T /Q
    if ($LASTEXITCODE -ne 0) {throw 'Could not inherit protected fixture ACL for pinned wheels'}
    if (-not (Test-Path -LiteralPath (Join-Path $wheelRoot 'playwright/sync_api/__init__.py') -PathType Leaf)) {throw 'Pinned Playwright module missing from dedicated wheel directory'}
    $child=Join-Path $root 'work/report.json'
    $argv=@('-I','-S',(Join-Path $root 'scripts/test-packaged-startup-selection.py'),'--binary',(Join-Path $root 'runtime/burncloud.exe'),
        '--runtime-manifest',(Join-Path $root 'runtime/runtime-manifest.json'),'--archive-dir',(Join-Path $root 'inputs'),
        '--chat',(Join-Path $root 'inputs/chat.gguf'),'--browser',$browser,'--work',(Join-Path $root 'work'),
        '--report',$child,'--source-sha',$SourceSha,'--run-id',$RunId,'--binary-sha',$BinarySha,'--expected-sid',$sid.Value)
    if ($setupMode) {$argv += '--installed-setup'}
    if ($argv | Where-Object {$_ -match '["\r\n]'}) {throw 'Unsupported argument'}
    $line=($argv | ForEach-Object {'"'+$_+'"'}) -join ' '
    # CreateProcessWithLogonW limits the entire command line, including the executable, to 1024 characters.
    $commandLineLength=('"'+$py+'" '+$line).Length
    Write-Host "Standard-user command line length (characters): $commandLineLength"
    if ($commandLineLength -ge 1000) {throw 'Standard-user command line exceeds safe length'}
    $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$password)
    $proc=Start-Process -FilePath $py -ArgumentList $line -WorkingDirectory (Join-Path $root 'work') -Credential $credential -LoadUserProfile -UseNewEnvironment -PassThru -Wait -RedirectStandardOutput (Join-Path $root 'stdout.log') -RedirectStandardError (Join-Path $root 'stderr.log')
    if ($proc.ExitCode -ne 0) {Get-Content -LiteralPath (Join-Path $root 'stderr.log') -Tail 20;throw 'Native ordinary-user shortcut pilot failed'}
    $r=Get-Content -LiteralPath $child -Raw | ConvertFrom-Json
    $expectedResult=if ($setupMode) {'installed-setup-actual-shell-next-start-pass'} else {'packed-runtime-actual-shell-next-start-pass'}
    if ($r.result -ne $expectedResult -or $r.actual_ordinary_user_sid -ne $sid.Value -or
        $r.source_sha -ne $SourceSha -or $r.ci_run_id -ne $RunId -or $r.binary_sha256 -ne $BinarySha -or
        -not $r.actual_shell_execution -or -not $r.real_gui_selection -or -not $r.missing_selected_refused -or
        -not $r.actual_first_answer_nonempty -or $r.runtime.engine.backend -ne 'cpu' -or -not $r.runtime.engine.bundle_verified -or $r.runtime.engine.gpu_device_enumerated -or
        $r.captures.Count -ne 2) {throw 'Incomplete native standard-user proof'}
    if ($setupMode) {
        if ($r.setup.setup_sha256 -ne '4da10cd4d19bdb8eb453855c9e637ae094dfa3149bf2b7b1c4637f7d017d5c08' -or
            $r.setup.setup_bytes -ne 8417463 -or $r.setup.uninstaller_sha256 -notmatch '^[a-f0-9]{64}$' -or
            -not $r.setup.installed_shortcut -or -not $r.setup.exact_installed_payload -or -not $r.setup.per_user_registration -or
            -not $r.setup.no_auto_start -or -not $r.setup.duplicate_install_refused -or -not $r.setup.per_user_uninstalled -or
            -not $r.setup.unknown_user_file_preserved -or -not $r.setup.model_engine_selection_preserved -or
            $r.setup.model_files -lt 1 -or $r.setup.engine_files -lt 1) {throw 'Incomplete exact installed Setup proof'}
    }
    New-Item -ItemType Directory -Path $ReportDir | Out-Null
    Copy-Item -LiteralPath $child -Destination (Join-Path $ReportDir 'report.json')
    foreach($capture in $r.captures) {
        if ($capture.name -notin @('next-start-choice.png','next-start-first-answer.png')) {throw 'Unknown capture'}
        $img=Join-Path $root ('work/'+$capture.name)
        if ((Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash.ToLowerInvariant() -ne $capture.sha256) {throw 'Capture digest mismatch'}
        Copy-Item -LiteralPath $img -Destination (Join-Path $ReportDir $capture.name)
    }
} finally {
    if ($user) {Remove-LocalUser -SID $user.SID}
    if ($rootCreated -and $root -eq (Join-Path $env:SystemDrive ('BCNS-'+$suffix)) -and (Test-Path -LiteralPath $root -PathType Container)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
