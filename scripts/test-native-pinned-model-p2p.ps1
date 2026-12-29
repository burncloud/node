# Owner-authorized native Windows Qwen3-4B P2P acquisition only.
# No model origin HTTP, GPU process, firewall changes, or public sharing.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$BinarySha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true)][string]$WorkParent,
    [string]$TicketFile,
    [switch]$Relay,
    [ValidateRange(60,14400)][int]$MaxTransferSeconds=7200
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$model='qwen3-4b-pilot:q4_k_m'
$pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$bytes=[long]2497280256
function Require([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Count-Exact([object]$Value) {
    Require ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) 'Expected integer metric'
    Require ($Value -ge 0 -and $Value -le [long]::MaxValue) 'Invalid metric range'
    return [long]$Value
}
function Check-ReceiverStatus([object]$State,[bool]$AllowRelay) {
    Require ($State.enabled -is [bool] -and $State.enabled -and $State.receive_only -is [bool] -and $State.receive_only) 'Not receiver-only'
    Require ($State.relay -is [bool] -and $State.relay -eq $AllowRelay) 'Unexpected relay policy'
    Require ($State.source_file -is [bool] -and -not $State.source_file) 'Unexpected persisted source configuration'
    Require ((Count-Exact $State.uploaded) -eq 0 -and @($State.shares).Count -eq 0 -and @($State.peers).Count -eq 0) 'Receiver shared data or saved peers'
}
function Check-ModelProof([object]$Proof,[string]$Name,[string]$Hash,[long]$Length) {
    Require ($Proof.verified -is [bool] -and $Proof.verified -and $Proof.model -ceq $Name) 'Exact local model proof absent'
    Require ($Proof.digest -ceq ('sha256:'+$Hash) -and (Count-Exact $Proof.size) -eq $Length) 'Independent model identity mismatch'
}
function Transfer-Receipt([object]$Last,[string]$Name,[string]$Hash,[long]$Length) {
    Require ($Last.status -ceq 'success' -and $Last.model -ceq $Name -and $Last.digest -ceq ('sha256:'+$Hash)) 'Exact completed transfer absent'
    Require ((Count-Exact $Last.total) -eq $Length -and (Count-Exact $Last.completed) -eq $Length) 'Transfer length mismatch'
    $peer=Count-Exact $Last.peer_bytes
    $reused=Count-Exact $Last.reused_bytes
    $origin=Count-Exact $Last.origin_bytes
    Require ($origin -eq 0 -and $peer -le $Length -and $reused -le $Length -and $peer+$reused -eq $Length) 'Non-peer origin or incomplete byte accounting'
    $direct=0L; $relayBytes=0L; $unknown=0L
    foreach ($source in @($Last.sources)) {
        $d=Count-Exact $source.sampled_route_bytes.direct
        $r=Count-Exact $source.sampled_route_bytes.relay
        $u=Count-Exact $source.sampled_route_bytes.unknown
        Require ($d -le $Length -and $r -le $Length -and $u -le $Length) 'Invalid route contribution'
        Require ($d+$r+$u -eq (Count-Exact $source.bytes)) 'Route contribution mismatch'
        $direct+=$d; $relayBytes+=$r; $unknown+=$u
    }
    Require ($direct+$relayBytes+$unknown -eq $peer) 'Sampled route totals mismatch'
    Require ((Count-Exact $Last.peers) -eq @($Last.sources).Count) 'Peer count differs from receipt'
    # No node IDs, addresses, capabilities or local file paths enter the receipt.
    [ordered]@{peer_bytes=$peer;reused_bytes=$reused;origin_bytes=$origin;direct_bytes=$direct;relay_bytes=$relayBytes;unknown_bytes=$unknown;
        peers=(Count-Exact $Last.peers);elapsed_ms=(Count-Exact $Last.elapsed_ms);speed_bps=(Count-Exact $Last.speed_bps);
        retries=(Count-Exact $Last.retries);hedges=(Count-Exact $Last.hedges)}
}
function Local-Directory([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    Require ($item.PSIsContainer -and $item.FullName -match '^[A-Za-z]:\\') 'Expected a local absolute directory'
    for ($dir=$item; $null -ne $dir; $dir=$dir.Parent) {
        Require (-not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Reparse directory refused'
    }
    return $item.FullName
}
function Local-File([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    Require (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected regular file'
    $null=Local-Directory $item.DirectoryName
    return $item
}
function Read-StartupLog([string]$Path) {
    $stream=$null; $reader=$null
    try {
        $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true)
        Require ($stream.Length -le 65536) 'Unexpected startup log size'
        return $reader.ReadToEnd()
    } catch {
        $cause=$_.Exception
        while ($null -ne $cause.InnerException) { $cause=$cause.InnerException }
        if ($cause -is [IO.FileNotFoundException] -or ($cause -is [IO.IOException] -and (($cause.HResult -band 0xffff) -in @(32,33)))) { return '' }
        throw
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}
function Local-Json([string]$Path,[object]$Body=$null) {
    Require ($script:base -match '^http://127\.0\.0\.1:[1-9][0-9]{0,4}$' -and $Path -in @('/api/runtime','/api/p2p','/api/tags','/api/verify')) 'Unexpected loopback API'
    $response=$null;$content=$null
    try {
        if ($null -eq $Body) { $response=$script:http.GetAsync($script:base+$Path).GetAwaiter().GetResult() }
        else {
            $content=New-Object System.Net.Http.StringContent(($Body | ConvertTo-Json -Compress),[Text.Encoding]::UTF8,'application/json')
            $response=$script:http.PostAsync($script:base+$Path,$content).GetAwaiter().GetResult()
        }
        Require ([int]$response.StatusCode -eq 200) 'Local Node API request failed'
        $text=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        Require ($text.Length -le 2000000) 'Unexpected local Node response size'
        $text | ConvertFrom-Json
    } finally {
        if ($null -ne $content) { $content.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}
Require ($env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Native x64 Windows required'
$exe=(Local-File $Binary).FullName
Require ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $BinarySha256) 'Binary SHA mismatch'
$parent=Local-Directory $WorkParent
$cache=Join-Path $parent 'qwen3-4b-p2p-pilot-cache'
$marker=Join-Path $cache 'pilot-model.json'
if (-not (Test-Path -LiteralPath $cache)) {
    New-Item -ItemType Directory -Path $cache | Out-Null
    $record=[ordered]@{schema=1;model=$model;sha256=$pin;bytes=$bytes}
    $fs=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $data=[Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Compress))
        $fs.Write($data,0,$data.Length);$fs.Flush($true)
    } finally { $fs.Dispose() }
}
$null=Local-Directory $cache
$markerFile=Local-File $marker
Require ($markerFile.Length -le 4096) 'Unexpected cache marker size'
$saved=Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
Require ($saved.schema -eq 1 -and $saved.model -ceq $model -and $saved.sha256 -ceq $pin -and (Count-Exact $saved.bytes) -eq $bytes) 'Cache is not the exact pilot cache'
$modelRoot=Join-Path $cache 'models'
if (Test-Path -LiteralPath $modelRoot) { $null=Local-Directory $modelRoot }
$work=Join-Path $cache ('attempt-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$reportPath=Join-Path $work 'p2p-model-report.json'
$report=[ordered]@{result='fail';scope='native pinned Qwen3-4B model acquisition only; no GPU or production claim';binary_sha256=$BinarySha256;source_sha=$SourceSha;model=$model;sha256=$pin;bytes=$bytes;relay_allowed=[bool]$Relay;start_utc=[DateTime]::UtcNow.ToString('o')}
$stage='isolated-receiver'
$node=$null;$fetch=$null;$http=$null
$changed=@{}
try {
    # Do not inherit aliases, Worker credentials, prior sources or engine settings.
    foreach ($key in [Environment]::GetEnvironmentVariables('Process').Keys) {
        if ([string]$key -match '^(BURNCLOUD|OLAMA|OLLAMA)_') {
            $changed[[string]$key]=[Environment]::GetEnvironmentVariable([string]$key,'Process')
            [Environment]::SetEnvironmentVariable([string]$key,$null,'Process')
        }
    }
    $settings=@{BURNCLOUD_HOST='127.0.0.1:0';BURNCLOUD_MODELS=$modelRoot;BURNCLOUD_REGISTRY='off';BURNCLOUD_P2P=$(if ($Relay) {'receive-relay'} else {'receive-direct'});BURNCLOUD_LLAMA_ENGINE_DIR='off'}
    foreach ($key in $settings.Keys) {
        if (-not $changed.ContainsKey($key)) { $changed[$key]=$null }
        [Environment]::SetEnvironmentVariable($key,$settings[$key],'Process')
    }
    $stdout=Join-Path $work 'node-stdout.log';$stderr=Join-Path $work 'node-stderr.log'
    $node=Start-Process -FilePath $exe -ArgumentList 'serve' -WorkingDirectory $work -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $deadline=[DateTime]::UtcNow.AddSeconds(45)
    $base=''
    while ([DateTime]::UtcNow -lt $deadline) {
        Require (-not $node.HasExited) 'Owned Node exited before readiness'
        $log=(Read-StartupLog $stdout)+(Read-StartupLog $stderr)
        if ($log -match 'http://127\.0\.0\.1:[1-9][0-9]{0,4}') { $base=$Matches[0];break }
        Start-Sleep -Milliseconds 200
    }
    Require ($base.Length -gt 0 -and -not $node.HasExited) 'Owned Node not ready'
    $env:BURNCLOUD_HOST=$base
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $http=New-Object System.Net.Http.HttpClient($handler)
    $http.Timeout=[TimeSpan]::FromSeconds(180)
    $runtime=Local-Json '/api/runtime'
    Require ($runtime.runtime -ceq 'burncloud-node' -and -not $runtime.inference) 'Expected Node without inference engine'
    Check-ReceiverStatus (Local-Json '/api/p2p') ([bool]$Relay)
    $stage='model-acquisition'
    $tags=Local-Json '/api/tags'
    $existing=@($tags.models | Where-Object {$_.name -ceq $model})
    Require ($existing.Count -le 1) 'Ambiguous model name'
    if ($existing.Count -eq 0) {
        Require (-not [string]::IsNullOrWhiteSpace($TicketFile)) 'Approved small private ticket file is required for missing model'
        $ticket=Local-File $TicketFile
        Require ($ticket.Length -gt 0 -and $ticket.Length -le 1048576) 'Invalid ticket file length'
        $info=New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName=$exe;$info.WorkingDirectory=$work
        $info.Arguments="p2p fetch $model --sha256 $pin --bytes $bytes -"
        $info.UseShellExecute=$false;$info.RedirectStandardInput=$true
        $fetch=New-Object System.Diagnostics.Process
        $fetch.StartInfo=$info
        Require ($fetch.Start()) 'Cannot launch owned P2P CLI'
        # Exact credential bytes flow only through the child stdin, not argv,
        # shell history, report, or any copy to the model cache.
        $reader=[IO.File]::Open($ticket.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { $reader.CopyTo($fetch.StandardInput.BaseStream);$fetch.StandardInput.Close() } finally { $reader.Dispose() }
        Require ($fetch.WaitForExit($MaxTransferSeconds*1000)) 'P2P transfer timed out; rerun the same dedicated cache to resume'
        Require ($fetch.ExitCode -eq 0 -and -not $node.HasExited) 'P2P fetch failed; no origin fallback'
        $state=Local-Json '/api/p2p'
        Check-ReceiverStatus $state ([bool]$Relay)
        $report.transfer=Transfer-Receipt $state.last $model $pin $bytes
        $report.acquisition='p2p-transfer-or-verified-resume'
    } else {
        Require ($existing[0].digest -ceq $pin -and (Count-Exact $existing[0].size) -eq $bytes) 'Existing model differs; never replace'
        $report.acquisition='verified-local-model'
    }
    $stage='independent-verification'
    Check-ModelProof (Local-Json '/api/verify' @{model=$model}) $model $pin $bytes
    $blob=Local-File (Join-Path $modelRoot ('blobs\sha256-'+$pin))
    Require ($blob.Length -eq $bytes -and (Get-FileHash -LiteralPath $blob.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pin) 'Independent disk readback mismatch'
    $report.verified=$true
    $report.result='pass'
    Write-Output ("Verified GGUF path: "+$blob.FullName)
} catch {
    $report.failure_stage=$stage
    $report.failure_type=$_.Exception.GetType().Name
    [Console]::Error.WriteLine("Pinned model acquisition failed at $stage. Preserve the cache and check the approved seed.")
} finally {
    if ($null -ne $fetch) {
        try {
            if (-not $fetch.HasExited) { $fetch.Kill();Require ($fetch.WaitForExit(10000)) 'Owned CLI cleanup timed out' }
        } catch { $report.result='fail';$report.failure_stage='owned-cli-cleanup' }
        $fetch.Dispose()
    }
    if ($null -ne $http) { $http.Dispose() }
    if ($null -ne $node -and -not $node.HasExited) {
        try { $node.Kill();Require ($node.WaitForExit(10000)) 'Owned receiver cleanup timed out' } catch { $report.result='fail';$report.failure_stage='owned-receiver-cleanup' }
    }
    foreach ($key in $changed.Keys) {
        [Environment]::SetEnvironmentVariable($key,$changed[$key],'Process')
    }
    $report.end_utc=[DateTime]::UtcNow.ToString('o')
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    Write-Output "Pinned model report: $reportPath"
}
Require ($report.result -eq 'pass') 'Pinned model acquisition did not pass'
