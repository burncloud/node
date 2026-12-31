# Actual existing Windows runtime + native receiver startup only. No ticket or model.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][string]$Report
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Need([bool]$Ok,[string]$Message) {if (-not $Ok) {throw $Message}}
Need ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:OS -eq 'Windows_NT') 'Disposable native hosted test only'
$sha='aa97bdffc3e3853d9b2a023be2f93b89296b10b75a84ea6477ec1841fe35c282'
$source='683e9cd97099dac858efed4362c9fc3849e60b2e'
$exe=(Get-Item -LiteralPath $Binary).FullName
Need ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $sha) 'Exact installed runtime pin differs'
Need (-not (Test-Path -LiteralPath $Report)) 'Evidence already exists'
$root=Join-Path $env:RUNNER_TEMP ('bc-direct-tuning-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $root
$pilot=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
$prior=[Environment]::GetEnvironmentVariable('BURNCLOUD_P2P_PARALLELISM','Process')
$before=@(Get-Process -Name burncloud -ErrorAction SilentlyContinue | ForEach-Object {$_.Id})
$cases=@()
try {
    # Deliberately nonmatching ambient value must be isolated/restored, not
    # silently change the actual explicit ceiling or an omitted policy.
    $env:BURNCLOUD_P2P_PARALLELISM='4'
    foreach ($width in @(0,1,2,6)) {
        $work=Join-Path $root ("case-"+$width)
        $null=New-Item -ItemType Directory -Path $work
        $args0=@{Binary=$exe;BinarySha256=$sha;SourceSha=$source;WorkParent=$work;TicketFile=(Join-Path $work 'intentionally-absent.ticket');MaxTransferSeconds=60}
        if ($width -gt 0) {$args0.ReceiverParallelism=$width}
        $caught=$false
        try { & $pilot @args0 | Out-Null } catch {
            if ($_.Exception.Message -notlike '*Pinned model acquisition or bounded probe did not pass*') {throw}
            $caught=$true
        }
        Need $caught 'Missing-ticket preflight did not fail closed'
        $files=@(Get-ChildItem -LiteralPath $work -Filter p2p-model-report.json -Recurse -File)
        Need ($files.Count -eq 1) 'Missing unique actual startup receipt'
        $r=Get-Content -LiteralPath $files[0].FullName -Raw | ConvertFrom-Json
        if ($r.result -cne 'fail' -or $r.failure_stage -cne 'ticket-path-preflight') {
            # Retain redacted startup diagnosis only, not console logs or paths.
            $diag=[ordered]@{result='fail';scope='native exact startup diagnosis only';width=$width;powershell=$PSVersionTable.PSVersion.ToString();failure_stage=$r.failure_stage;failure_type=$r.failure_type}
            foreach($field in @('receiver_startup_step','receiver_startup_failure_cause')) {if ($null -ne $r.PSObject.Properties[$field]) {$diag[$field]=$r.$field}}
            [IO.File]::WriteAllText($Report,($diag|ConvertTo-Json -Depth 3),(New-Object Text.UTF8Encoding($false)))
            Write-Output ($diag|ConvertTo-Json -Compress)
            throw 'Unexpected acquisition or earlier startup failure'
        }
        Need ($r.receiver_startup_step -ceq 'confirmed') 'Actual startup confirmation missing'
        Need ($r.binary_sha256 -ceq $sha -and $r.source_sha -ceq $source -and $r.confirmed_relay_policy -ceq 'disabled' -and -not $r.confirmed_relay_only) 'Actual direct receiver identity/policy differs'
        Need ($null -eq $r.PSObject.Properties['ticket_path_validated'] -and $null -eq $r.PSObject.Properties['transfer'] -and $null -eq $r.PSObject.Properties['acquisition']) 'Unexpected ticket or transfer operation'
        if ($width -gt 0) {
            Need ($r.requested_parallelism -eq $width -and $r.confirmed_parallelism -eq $width) 'Actual explicit receiver parallelism differs'
        } else {
            Need ($null -eq $r.PSObject.Properties['requested_parallelism'] -and $null -eq $r.PSObject.Properties['confirmed_parallelism']) 'Omitted policy was turned into an explicit override'
        }
        Need ($env:BURNCLOUD_P2P_PARALLELISM -ceq '4') 'Ambient environment was not restored'
        $left=@(Get-Process -Name burncloud -ErrorAction SilentlyContinue | Where-Object {$_.Id -notin $before})
        Need ($left.Count -eq 0) 'Owned test receiver process remained'
        $cases+= [ordered]@{requested=if ($width -gt 0) {$width} else {$null};confirmed=if ($width -gt 0) {$r.confirmed_parallelism} else {$null};direct_policy_confirmed=$true;failure_stage=$r.failure_stage;ticket_sent=$false;transfer_started=$false;ambient_restored=$true;owned_receiver_stopped=$true}
    }
    [IO.File]::WriteAllText($Report,([ordered]@{result='pass';scope='actual exact native Windows receiver startup and missing-ticket preflight only; no peer/model/GPU/WAN';binary_sha256=$sha;source_sha=$source;powershell=$PSVersionTable.PSVersion.ToString();cases=$cases}|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    Write-Output ('Actual exact native direct receiver ceiling controls passed: '+$cases.Count)
} finally {
    if ($null -eq $prior) {
        if (Test-Path -LiteralPath 'Env:BURNCLOUD_P2P_PARALLELISM') {Remove-Item -LiteralPath 'Env:BURNCLOUD_P2P_PARALLELISM'}
    } else {[Environment]::SetEnvironmentVariable('BURNCLOUD_P2P_PARALLELISM',$prior,'Process')}
    Remove-Item -LiteralPath $root -Recurse -Force
}
