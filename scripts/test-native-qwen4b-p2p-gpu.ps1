# Owner-triggered, native-only orchestration of the existing independently
# pinned acquisition and GPU pilots. No background start, HTTP fallback,
# network/driver changes, seed creation, or release approval.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$BinarySha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$P2PScriptSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$GpuScriptSha256,
    [Parameter(Mandatory=$true)][string]$WorkParent,
    [Parameter(Mandatory=$true)][ValidateRange(60,14400)][int]$MaxTransferSeconds,
    [Parameter(Mandatory=$true)][string]$Embed,
    [Parameter(Mandatory=$true)][string]$EngineDirectory,
    [string]$ArchiveDirectory,
    [string]$TicketFile,
    [string]$TicketSha256,
    [switch]$Relay,
    [switch]$RelayOnly,
    [string]$OwnedRelayConfig,
    [string]$OwnedRelaySha256,
    [string]$OwnedRelayAuthFile,
    [switch]$WanAcceptance,
    [ValidateRange(60,3600)][int]$SourceLeaseRemainingSeconds,
    [switch]$RequireNewPeerBytes,
    [string]$ExpectedGpuName='NVIDIA GeForce RTX 3060',
    [ValidateRange(60,86400)][int]$EnduranceSeconds=900
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$embedPin='797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'
$bytes=[long]2497280256
function Require([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Count-Exact([object]$Value) {
    Require ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) 'Expected integer metric'
    Require ($Value -ge 0 -and $Value -le [long]::MaxValue) 'Invalid metric range'
    return [long]$Value
}
function True-Flag([object]$Value) { return ($Value -is [bool] -and $Value) }
function False-Flag([object]$Value) { return ($Value -is [bool] -and -not $Value) }
function Positive-Number([object]$Value) {
    Require ($Value -is [double] -or $Value -is [decimal] -or $Value -is [int] -or $Value -is [long]) 'Expected numeric metric'
    $n=[double]$Value
    Require (-not [double]::IsNaN($n) -and -not [double]::IsInfinity($n) -and $n -gt 0) 'Invalid positive metric'
    return $n
}
function Local-Directory([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    Require ($item.PSIsContainer -and $item.FullName -match '^[A-Za-z]:\\') 'Expected a native local directory'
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
function Hold-VerifiedFile([string]$Path,[string]$Hash,[long]$MaxBytes) {
    $item=Local-File $Path
    Require ($Hash -cmatch '^[0-9a-f]{64}$') 'Expected independent SHA-256'
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Require ($stream.Length -gt 0 -and $stream.Length -le $MaxBytes) 'Unexpected file size'
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $actual=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
        Require ($actual -ceq $Hash) 'Independent file SHA mismatch'
        return $stream
    } catch { $stream.Dispose();throw }
}
function Assert-EngineProof([object]$Proof,[int]$ExitCode) {
    Require ($ExitCode -eq 0 -and $null -ne $Proof -and (True-Flag $Proof.verified) -and $Proof.tag -ceq 'b13799' -and $Proof.backend -ceq 'cuda13') 'Official existing CUDA engine verification failed'
}
function Preflight-Engine([string]$Exe,[string]$Engine,[string]$Archives) {
    Require ([IO.Path]::IsPathRooted($Engine)) 'Expected absolute engine path'
    if (Test-Path -LiteralPath $Engine) {
        $dir=Local-Directory $Engine
        # Read-only actual candidate verification before spending model transfer time.
        $out=& $Exe engine verify --backend cuda13 --directory $dir
        $exitCode=$LASTEXITCODE
        Require ($exitCode -eq 0) 'Official existing CUDA engine verification failed'
        $proof=($out -join [Environment]::NewLine) | ConvertFrom-Json
        Assert-EngineProof $proof $exitCode
        return 'verified-existing-official-engine'
    }
    Require (-not [string]::IsNullOrWhiteSpace($Archives)) 'Existing engine or offline archives required before acquiring the 4B model'
    $dir=Local-Directory $Archives
    # Missing engine: independently bind both original offline archives to
    # the same b13799 CUDA13 catalog, without extracting/installing or downloading.
    $assets=@(
        @{name='llama-b13799-bin-win-cuda-13.5-x64.zip';bytes=230873930L;sha256='571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08'},
        @{name='cudart-llama-bin-win-cuda-13.5-x64.zip';bytes=426314199L;sha256='c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba'}
    )
    foreach ($asset in $assets) {
        $path=Join-Path $dir $asset.name
        Require (Test-Path -LiteralPath $path -PathType Leaf) 'Pinned offline engine archive missing'
        $file=Local-File $path
        Require ($file.Length -eq $asset.bytes) 'Pinned offline engine archive size mismatch'
        $handle=Hold-VerifiedFile $file.FullName $asset.sha256 $asset.bytes
        try { Require ($handle.Length -eq $asset.bytes) 'Pinned offline engine archive size mismatch' }
        finally { $handle.Dispose() }
    }
    return 'verified-offline-archive-pins'
}
function Read-Receipt([string]$Path) {
    $item=Local-File $Path
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Require ($stream.Length -gt 0 -and $stream.Length -le 2000000) 'Unexpected report size'
        $raw=[byte[]]::new([int]$stream.Length)
        $offset=0
        while ($offset -lt $raw.Length) {
            $n=$stream.Read($raw,$offset,$raw.Length-$offset)
            Require ($n -gt 0) 'Report truncated during read'
            $offset+=$n
        }
        Require ($stream.ReadByte() -eq -1) 'Report changed during read'
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $hash=([BitConverter]::ToString($sha.ComputeHash($raw))).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
        $json=[Text.UTF8Encoding]::new($false,$true).GetString($raw) | ConvertFrom-Json
        return [pscustomobject]@{record=$json;sha256=$hash}
    } finally { $stream.Dispose() }
}
function Child-Directories([string]$Parent,[string]$Pattern) {
    if (-not (Test-Path -LiteralPath $Parent)) { return }
    $safe=Local-Directory $Parent
    Get-ChildItem -LiteralPath $safe -Directory | Where-Object {$_.Name -cmatch $Pattern} | ForEach-Object {$_.Name}
}
function New-ReceiptPath([string]$Parent,[string]$Pattern,[string[]]$Before,[string]$Name) {
    $new=@(Child-Directories $Parent $Pattern | Where-Object {$_ -cnotin $Before})
    Require ($new.Count -eq 1) 'Expected exactly one new owned child report directory'
    $dir=Local-Directory (Join-Path $Parent $new[0])
    return (Local-File (Join-Path $dir $Name)).FullName
}
function Utc-Stamp([object]$Value) {
    # PowerShell 7 can deserialize ISO timestamps as DateTime, while
    # Windows PowerShell 5.1 can retain strings. Accept only explicit UTC.
    if ($Value -is [DateTime]) {
        Require ($Value.Kind -eq [DateTimeKind]::Utc) 'Expected UTC report timestamp'
        return $Value
    }
    Require ($Value -is [string] -and $Value.EndsWith('Z',[StringComparison]::Ordinal)) 'Expected UTC report timestamp'
    $date=[DateTime]::ParseExact($Value,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)
    Require ($date.Kind -eq [DateTimeKind]::Utc) 'Expected UTC report timestamp'
    return $date
}
function Assert-Binding([object]$Record,[string]$BinaryPin,[string]$SourcePin,[DateTime]$Started,[DateTime]$Finished) {
    Require ($Record.binary_sha256 -ceq $BinaryPin -and $Record.source_sha -ceq $SourcePin) 'Child report candidate mismatch'
    $s=Utc-Stamp $Record.start_utc
    $e=Utc-Stamp $Record.end_utc
    Require ($s.Kind -eq [DateTimeKind]::Utc -and $e.Kind -eq [DateTimeKind]::Utc -and $s -ge $Started.AddSeconds(-1) -and $e -ge $s -and $e -le $Finished.AddSeconds(1)) 'Child report is stale or has invalid time bounds'
}
function Assert-ModelReceipt([object]$Record,[string]$ModelPin,[long]$Length,[bool]$AllowRelay,[bool]$NewRequired) {
    Require ($Record.result -ceq 'pass' -and (True-Flag $Record.verified) -and $Record.model -ceq 'qwen3-4b-pilot:q4_k_m' -and $Record.sha256 -ceq $ModelPin -and (Count-Exact $Record.bytes) -eq $Length) 'Exact pinned acquisition absent'
    Require ($Record.relay_allowed -is [bool] -and $Record.relay_allowed -eq $AllowRelay) 'Relay policy mismatch'
    if ($Record.acquisition -ceq 'verified-local-model') {
        Require (-not $Record.PSObject.Properties['transfer']) 'Unexpected transfer on local-only receipt'
        Require (-not $NewRequired) 'Fresh verified peer bytes required'
        return [ordered]@{mode='verified-local-model';peer_bytes=0L;reused_bytes=$Length;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;new_peer_transfer=$false}
    }
    Require ($Record.acquisition -ceq 'p2p-transfer-or-verified-resume') 'Unknown acquisition mode'
    $t=$Record.transfer
    $peer=Count-Exact $t.peer_bytes;$reuse=Count-Exact $t.reused_bytes;$origin=Count-Exact $t.origin_bytes
    $direct=Count-Exact $t.direct_bytes;$relayed=Count-Exact $t.relay_bytes;$unknown=Count-Exact $t.unknown_bytes
    Require ($origin -eq 0 -and $peer -le $Length -and $reuse -le $Length -and $peer+$reuse -eq $Length -and $direct -le $Length -and $relayed -le $Length -and $unknown -le $Length -and $direct+$relayed+$unknown -eq $peer -and ($AllowRelay -or $relayed -eq 0)) 'Invalid verified-byte accounting'
    Require (-not $NewRequired -or $peer -gt 0) 'Fresh verified peer bytes required'
    return [ordered]@{mode=$Record.acquisition;peer_bytes=$peer;reused_bytes=$reuse;origin_bytes=$origin;direct_bytes=$direct;relay_bytes=$relayed;unknown_bytes=$unknown;new_peer_transfer=($peer -gt 0)}
}
function Check-WanOptions([bool]$Wan,[bool]$HasLease,[bool]$HasTicket,[bool]$AllowRelay,[bool]$ForceRelay,[bool]$HasConfig,[bool]$HasConfigPin,[bool]$HasAuth,[int]$GpuSeconds,[string]$GpuName) {
    Require ($HasConfig -eq $HasConfigPin) 'Owned relay config and SHA must be supplied together'
    Require (-not ($HasConfig -or $HasAuth -or $ForceRelay) -or $AllowRelay) 'Owned or forced relay requires explicit Relay'
    Require (-not ($HasAuth -or $ForceRelay) -or $HasConfig) 'Explicit custom relay configuration required'
    Require ($HasLease -eq $Wan) 'Source lease remaining is required only with WanAcceptance'
    if ($Wan) {
        Require ($HasTicket -and $GpuSeconds -ge 900 -and $GpuName -ceq 'NVIDIA GeForce RTX 3060') 'WAN acceptance requires a fresh approved ticket and RTX 3060 endurance of at least 900 seconds'
        Require (-not $AllowRelay -or ($HasConfig -and $HasConfigPin -and $HasAuth)) 'WAN acceptance permits only explicitly authorized owner relays'
    }
}
function Assert-RelayReceipt([object]$Record,[bool]$AllowRelay,[bool]$ForceRelay,[string]$Policy,[string]$ConfigPin,[bool]$HasAuth,[bool]$StrictWan=$false) {
    Require ($Record.relay_allowed -is [bool] -and $Record.relay_allowed -eq $AllowRelay -and $Record.requested_relay_policy -ceq $Policy -and $Record.confirmed_relay_policy -ceq $Policy) 'Actual relay policy mismatch'
    Require ($Record.requested_relay_only -is [bool] -and $Record.requested_relay_only -eq $ForceRelay -and $Record.confirmed_relay_only -is [bool] -and $Record.confirmed_relay_only -eq $ForceRelay) 'Actual forced-relay policy mismatch'
    Require ($Record.requested_relay_auth_configured -is [bool] -and $Record.requested_relay_auth_configured -eq $HasAuth) 'Actual owned relay authorization mismatch'
    if ($StrictWan -or $HasAuth -or $null -ne $Record.confirmed_relay_auth_configured) {
        Require ($Record.confirmed_relay_auth_configured -is [bool] -and $Record.confirmed_relay_auth_configured -eq $HasAuth) 'Actual owned relay authorization mismatch'
    }
    if ($Policy -ceq 'custom') {Require ($Record.owned_relay_config_sha256 -ceq $ConfigPin) 'Owned relay pin mismatch'}
    if ($ForceRelay) {Require (True-Flag $Record.relay_only_route_proven) 'Forced relay route proof missing'}
}
function Assert-WanProbe([object]$Record,[string]$ModelPin,[long]$Length,[bool]$AllowRelay,[bool]$ForceRelay) {
    Require ($Record.result -ceq 'probe-pass' -and (False-Flag $Record.verified) -and $Record.model -ceq 'qwen3-4b-pilot:q4_k_m' -and $Record.sha256 -ceq $ModelPin -and (Count-Exact $Record.bytes) -eq $Length -and $Record.probe_profile -ceq 'Resume') 'Passing bounded warm-cache probe required before full acquisition'
    $p=$Record.probe
    Require ($p.result -ceq 'pass' -and $p.profile -ceq 'Resume' -and $p.network_result -ceq 'pass' -and $p.resume_result -ceq 'pass' -and $p.cache_profile_result -ceq 'pass') 'WAN probe did not pass warm-cache and speed gates'
    $samples=@($p.samples)
    Require ($samples.Count -ge 2 -and $samples.Count -le 40) 'Invalid bounded WAN samples'
    $priorTime=-1L;$peer=0L;$reuse=0L;$first=$null;$last=$null;$gap=0L
    $priorDirect=0L;$priorRelayed=0L;$priorUnknown=0L
    foreach ($s in $samples) {
        $ms=Count-Exact $s.elapsed_ms;$b=Count-Exact $s.peer_bytes;$r=Count-Exact $s.reused_bytes
        $direct=Count-Exact $s.direct_bytes;$relayed=Count-Exact $s.relay_bytes;$unknown=Count-Exact $s.unknown_bytes
        Require ($ms -gt $priorTime -and $b -ge $peer -and $r -ge $reuse -and (Count-Exact $s.origin_bytes) -eq 0L -and $direct -le $Length -and $relayed -le $Length -and $unknown -le $Length -and $direct+$relayed+$unknown -eq $b -and $b -le $Length -and $r -le $Length -and $b+$r -le $Length) 'Invalid bounded WAN sample accounting'
        Require ($direct -ge $priorDirect -and $relayed -ge $priorRelayed -and $unknown -ge $priorUnknown) 'WAN sampled routes regressed'
        $priorDirect=$direct;$priorRelayed=$relayed;$priorUnknown=$unknown
        Require ($AllowRelay -or $relayed -eq 0L) 'Direct-only probe used relay'
        Require (-not $ForceRelay -or ($direct -eq 0L -and $unknown -eq 0L -and $relayed -eq $b)) 'Forced relay sample used a direct or unknown route'
        if ($b -gt $peer) {
            if ($null -eq $first) {$first=$ms}
            if ($null -ne $last) {$gap=[Math]::Max($gap,$ms-$last)}
            $last=$ms
        }
        $priorTime=$ms;$peer=$b;$reuse=$r
    }
    Require ($priorTime -ge 300000L -and $priorTime -le 330000L -and $null -ne $first -and $null -ne $last) 'WAN probe must observe the full 300 seconds'
    $gap=[Math]::Max($gap,$priorTime-$last)
    $rate=[long][Math]::Floor($peer*1000.0/$priorTime)
    $baselines=@($samples | Where-Object {$_.elapsed_ms -le ($priorTime-120000L)})
    Require ($baselines.Count -gt 0) 'Missing recent WAN sample window'
    $baseline=$baselines[-1];$recentMs=$priorTime-(Count-Exact $baseline.elapsed_ms)
    Require ($recentMs -ge 120000L -and $recentMs -le 150000L) 'Missing recent WAN sample window'
    $recent=[long][Math]::Floor(($peer-(Count-Exact $baseline.peer_bytes))*1000.0/$recentMs)
    $remaining=$Length-$peer-$reuse
    Require ($rate -ge 524288L -and $recent -ge 524288L -and $reuse -ge 67108864L -and $first -le 60000L -and $gap -le 60000L -and $remaining -gt 0L) 'WAN throughput, resume, first-piece or stagnation gate failed'
    Require ((Count-Exact $p.elapsed_ms) -eq $priorTime -and (Count-Exact $p.peer_bytes) -eq $peer -and (Count-Exact $p.reused_bytes) -eq $reuse -and (Count-Exact $p.origin_bytes) -eq 0L -and (Count-Exact $p.verified_goodput_bps) -eq $rate -and (Count-Exact $p.recent_window_ms) -eq $recentMs -and (Count-Exact $p.recent_verified_goodput_bps) -eq $recent -and (Count-Exact $p.first_verified_progress_ms) -eq $first -and (Count-Exact $p.max_sampled_progress_gap_ms) -eq $gap -and (Count-Exact $p.remaining_bytes) -eq $remaining) 'WAN aggregate does not match sampled proof'
    return [ordered]@{network_result='pass';elapsed_ms=$priorTime;peer_bytes=$peer;reused_bytes=$reuse;origin_bytes=0L;direct_bytes=$priorDirect;relay_bytes=$priorRelayed;unknown_bytes=$priorUnknown;verified_goodput_bps=$rate;recent_verified_goodput_bps=$recent;first_verified_progress_ms=$first;max_sampled_progress_gap_ms=$gap;verified_cache_bytes=$peer+$reuse;remaining_bytes=$remaining}
}
function Plan-WanTransfer([object]$Probe,[int]$LeaseAtStart,[long]$ElapsedMs,[int]$RequestedMax) {
    # The independently owner-reported source window is a planning ceiling,
    # not a lease guarantee. Reserve two minutes for startup and verification.
    $remaining=Count-Exact $Probe.remaining_bytes
    $rate=[Math]::Min((Count-Exact $Probe.verified_goodput_bps),(Count-Exact $Probe.recent_verified_goodput_bps))
    Require ($remaining -gt 0L -and $rate -ge 524288L -and $LeaseAtStart -ge 60 -and $LeaseAtStart -le 3600 -and $ElapsedMs -ge 0L) 'Invalid bounded source lease plan'
    $left=$LeaseAtStart-[long][Math]::Ceiling($ElapsedMs/1000.0)-120L
    $cap=[Math]::Min([long]$RequestedMax,$left)
    $eta=[long][Math]::Ceiling($remaining/[double]$rate)
    Require ($cap -ge 60L -and $eta -le $cap) 'Authorized source lease too short for measured remaining model; preserve cache'
    return [ordered]@{transfer_timeout_seconds=$cap;estimated_remaining_seconds=$eta;lease_reserve_seconds=120L;scope='planning from owner-reported remaining lease, not a guarantee'}
}
function Assert-GpuReceipt([object]$Record,[string]$ModelPin,[string]$EmbeddingPin,[string]$GpuName,[int]$Seconds) {
    Require ($Record.result -ceq 'pass' -and $Record.chat_profile -ceq 'qwen3-4b-q4km' -and (True-Flag $Record.unload_proven)) 'Physical GPU or unload proof missing'
    Require ($Record.engine.kind -ceq 'official-llama.cpp' -and $Record.engine.tag -ceq 'b13799' -and $Record.engine.backend -ceq 'cuda13' -and $Record.device_before.name -ceq $GpuName) 'Official engine or physical GPU mismatch'
    Require ($Record.weights.chat -ceq $ModelPin -and $Record.weights.embed -ceq $EmbeddingPin) 'GPU weight identity mismatch'
    foreach ($model in @($Record.chat,$Record.embedding)) {
        Require ((Count-Exact $model.gpu_layers) -gt 0 -and $model.gpu_layers -eq (Count-Exact $model.total_layers) -and (Count-Exact $model.gpu_memory.dedicated_bytes) -gt 0 -and (Count-Exact $model.process_id) -gt 0) 'Full GPU layer or dedicated memory proof missing'
    }
    Require ($Record.chat.weight_sha256 -ceq $ModelPin -and $Record.embedding.weight_sha256 -ceq $EmbeddingPin -and $Record.chat.process_id -ne $Record.embedding.process_id -and (Count-Exact $Record.chat.output_tokens) -gt 0 -and (Count-Exact $Record.embedding.dimensions) -eq 384 -and (Count-Exact $Record.embedding.vectors) -eq 2) 'Actual chat or embedding proof mismatch'
    $speed=Positive-Number $Record.chat.tokens_per_second
    $e=$Record.endurance
    $cycles=Count-Exact $e.completed_cycles
    Require ($e.result -ceq 'pass' -and (True-Flag $e.unload_proven) -and (False-Flag $e.unload_pending) -and (Count-Exact $e.requested_seconds) -eq $Seconds -and (Positive-Number $e.elapsed_seconds) -ge $Seconds -and $cycles -gt 0 -and (Count-Exact $e.chat_requests) -eq $cycles -and (Count-Exact $e.embedding_requests) -eq $cycles -and (Count-Exact $e.embedding_vectors) -eq 2*$cycles -and (Count-Exact $e.output_tokens) -gt 0 -and (Count-Exact $e.embedding_tokens) -gt 0 -and (Count-Exact $e.gpu_samples) -gt 0 -and (Count-Exact $e.chat_min_dedicated_bytes) -gt 0 -and (Count-Exact $e.embed_min_dedicated_bytes) -gt 0 -and (Positive-Number $e.chat_decode_tokens_per_second) -gt 0) 'Endurance proof missing or shorter than requested'
    return [ordered]@{gpu_name=$GpuName;chat_gpu_layers=[long]$Record.chat.gpu_layers;embedding_gpu_layers=[long]$Record.embedding.gpu_layers;smoke_tokens_per_second=$speed;endurance_seconds=[double]$e.elapsed_seconds;unload_proven=$true}
}
function Assert-ProductReceipt([object]$Record) {
    $p=$Record.product_answer
    Require ($p.result -ceq 'pass' -and (True-Flag $p.completed) -and (True-Flag $p.token_timings_present) -and (True-Flag $p.final_answer_correct) -and (True-Flag $p.raw_json_correct) -and (True-Flag $p.non_thinking_observed) -and (True-Flag $p.gpu_residency_proven) -and (False-Flag $p.thinking_marker_visible) -and (False-Flag $p.separate_thinking_present) -and (Count-Exact $p.output_tokens) -gt 0 -and (Positive-Number $p.decode_tokens_per_second) -gt 0) 'Visible JSON answer not proven; GPU evidence remains separate'
    return $true
}
Require ($env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Native x64 Windows required'
$leaseClock=[Diagnostics.Stopwatch]::StartNew()
$parent=Local-Directory $WorkParent
$p2pScript=(Local-File (Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1')).FullName
$gpuScript=(Local-File (Join-Path $PSScriptRoot 'test-native-official-cuda-pilot.ps1')).FullName
$exe=(Local-File $Binary).FullName
$p2pLock=$null;$gpuLock=$null;$ticketLock=$null
$work=Join-Path $parent ('qwen4b-e2e-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$reportPath=Join-Path $work 'qwen4b-e2e-report.json'
$summary=[ordered]@{result='fail';scope='owner-triggered native pinned 4B acquisition and GPU/answer acceptance; optional bounded receiver WAN observation, no physical path independence, reverse, production or release claim';wan_acceptance_requested=[bool]$WanAcceptance;source_sha=$SourceSha;binary_sha256=$BinarySha256;start_utc=[DateTime]::UtcNow.ToString('o');probe_receipt_sha256=$null;p2p_receipt_sha256=$null;gpu_receipt_sha256=$null;hardware_pass=$false;product_answer_pass=$false}
$stage='preflight'
try {
    $p2pLock=Hold-VerifiedFile $p2pScript $P2PScriptSha256 1000000
    $gpuLock=Hold-VerifiedFile $gpuScript $GpuScriptSha256 1000000
    Require ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $BinarySha256) 'Candidate SHA mismatch'
    $embeddingFile=Local-File $Embed
    Require ((Get-FileHash -LiteralPath $embeddingFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $embedPin) 'Embedding weight pin mismatch'
    Require ($PSBoundParameters.ContainsKey('TicketFile') -eq $PSBoundParameters.ContainsKey('TicketSha256')) 'Ticket file and independent SHA must be supplied together'
    $hasAuth=$PSBoundParameters.ContainsKey('OwnedRelayAuthFile')
    Check-WanOptions ([bool]$WanAcceptance) ($PSBoundParameters.ContainsKey('SourceLeaseRemainingSeconds')) ($PSBoundParameters.ContainsKey('TicketFile')) ([bool]$Relay) ([bool]$RelayOnly) ($PSBoundParameters.ContainsKey('OwnedRelayConfig')) ($PSBoundParameters.ContainsKey('OwnedRelaySha256')) $hasAuth $EnduranceSeconds $ExpectedGpuName
    if ($PSBoundParameters.ContainsKey('TicketFile')) { $ticketLock=Hold-VerifiedFile $TicketFile $TicketSha256 65536 }
    $summary.engine_preflight=Preflight-Engine $exe $EngineDirectory $ArchiveDirectory
    $cache=Join-Path $parent 'qwen3-4b-p2p-pilot-cache'
    $pattern='^attempt-[0-9a-f]{32}$'
    $prior=@(Child-Directories $cache $pattern)
    $argsP2P=@{Binary=$exe;BinarySha256=$BinarySha256;SourceSha=$SourceSha;WorkParent=$parent;MaxTransferSeconds=$MaxTransferSeconds}
    if ($Relay) { $argsP2P.Relay=$true }
    if ($RelayOnly) { $argsP2P.RelayOnly=$true }
    if ($null -ne $ticketLock) { $argsP2P.TicketFile=$TicketFile }
    if ($PSBoundParameters.ContainsKey('OwnedRelayConfig')) { $argsP2P.OwnedRelayConfig=$OwnedRelayConfig;$argsP2P.OwnedRelaySha256=$OwnedRelaySha256 }
    if ($hasAuth) { $argsP2P.OwnedRelayAuthFile=$OwnedRelayAuthFile }
    $expectedPolicy=if ($PSBoundParameters.ContainsKey('OwnedRelayConfig')) {'custom'} elseif ($Relay) {'public'} else {'disabled'}
    if ($WanAcceptance) {
        $stage='bounded-wan-probe'
        Require ($SourceLeaseRemainingSeconds-[long][Math]::Ceiling($leaseClock.ElapsedMilliseconds/1000.0) -ge 420L) 'Authorized source lease too short even for the 300-second probe'
        $probeArgs=$argsP2P.Clone();$probeArgs.ProbeOnly=$true;$probeArgs.ProbeProfile='Resume';$probeArgs.MaxTransferSeconds=300
        $probeStart=[DateTime]::UtcNow;$probeOk=$false
        try { & $p2pScript @probeArgs; $probeOk=$true } catch { }
        $probeEnd=[DateTime]::UtcNow
        $probeReceipt=Read-Receipt (New-ReceiptPath $cache $pattern $prior 'p2p-model-report.json')
        $summary.probe_receipt_sha256=$probeReceipt.sha256
        Require $probeOk 'Bounded WAN probe failed; keep original cache and do not start full acquisition'
        Assert-Binding $probeReceipt.record $BinarySha256 $SourceSha $probeStart $probeEnd
        Assert-RelayReceipt $probeReceipt.record ([bool]$Relay) ([bool]$RelayOnly) $expectedPolicy $OwnedRelaySha256 $hasAuth $true
        $summary.wan_probe=Assert-WanProbe $probeReceipt.record $pin $bytes ([bool]$Relay) ([bool]$RelayOnly)
        $stage='source-lease-preflight'
        $summary.source_lease_plan=Plan-WanTransfer $summary.wan_probe $SourceLeaseRemainingSeconds $leaseClock.ElapsedMilliseconds $MaxTransferSeconds
        $argsP2P.MaxTransferSeconds=[int]$summary.source_lease_plan.transfer_timeout_seconds
        $prior=@(Child-Directories $cache $pattern)
    }
    $stage='pinned-acquisition'
    $start=[DateTime]::UtcNow
    $childOk=$false
    try { & $p2pScript @argsP2P; $childOk=$true } catch { }
    $end=[DateTime]::UtcNow
    $receipt=Read-Receipt (New-ReceiptPath $cache $pattern $prior 'p2p-model-report.json')
    $summary.p2p_receipt_sha256=$receipt.sha256
    Require $childOk 'Pinned acquisition failed; keep original cache'
    Assert-Binding $receipt.record $BinarySha256 $SourceSha $start $end
    Assert-RelayReceipt $receipt.record ([bool]$Relay) ([bool]$RelayOnly) $expectedPolicy $OwnedRelaySha256 $hasAuth ([bool]$WanAcceptance)
    $summary.acquisition=Assert-ModelReceipt $receipt.record $pin $bytes ([bool]$Relay) ([bool]($RequireNewPeerBytes -or $WanAcceptance))
    if ($WanAcceptance) {
        Require ($summary.acquisition.reused_bytes -ge $summary.wan_probe.verified_cache_bytes) 'Full acquisition did not preserve the verified probe cache'
    }
    $blob=Local-File (Join-Path $cache ('models\blobs\sha256-'+$pin))
    Require ($blob.Length -eq $bytes) 'Exact model file length mismatch'
    # GPU child independently hashes this same path before local model import.
    $stage='native-gpu'
    $argsGPU=@{Binary=$exe;BinarySha256=$BinarySha256;SourceSha=$SourceSha;Chat=$blob.FullName;Embed=$Embed;EngineDirectory=$EngineDirectory;WorkParent=$work;ExpectedGpuName=$ExpectedGpuName;Backend='cuda13';ChatProfile='qwen3-4b-q4km';EnduranceSeconds=$EnduranceSeconds}
    if ($PSBoundParameters.ContainsKey('ArchiveDirectory')) { $argsGPU.ArchiveDirectory=$ArchiveDirectory }
    $start=[DateTime]::UtcNow;$childOk=$false
    try { & $gpuScript @argsGPU; $childOk=$true } catch { }
    $end=[DateTime]::UtcNow
    $receipt=Read-Receipt (New-ReceiptPath $work '^official-cuda-pilot-[0-9]{8}-[0-9]{6}-[0-9a-f]{32}$' @() 'gpu-pilot-report.json')
    $summary.gpu_receipt_sha256=$receipt.sha256
    Require $childOk 'Physical GPU pilot did not pass'
    Assert-Binding $receipt.record $BinarySha256 $SourceSha $start $end
    $summary.gpu=Assert-GpuReceipt $receipt.record $pin $embedPin $ExpectedGpuName $EnduranceSeconds
    $summary.hardware_pass=$true
    $stage='visible-answer'
    $summary.product_answer_pass=Assert-ProductReceipt $receipt.record
    $summary.result='pass'
} catch {
    $summary.failure_stage=$stage
    $summary.failure_type=$_.Exception.GetType().Name
    [Console]::Error.WriteLine("Combined native pilot failed at $stage; preserve child reports and original cache.")
} finally {
    foreach ($stream in @($ticketLock,$gpuLock,$p2pLock)) { if ($null -ne $stream) {$stream.Dispose()} }
    $summary.end_utc=[DateTime]::UtcNow.ToString('o')
    $data=[Text.UTF8Encoding]::new($false).GetBytes(($summary | ConvertTo-Json -Depth 8))
    $writer=[IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $writer.Write($data,0,$data.Length);$writer.Flush($true) } finally {$writer.Dispose()}
    Write-Output "Combined native pilot report: $reportPath"
}
Require ($summary.result -ceq 'pass') 'Combined native pilot did not pass'
