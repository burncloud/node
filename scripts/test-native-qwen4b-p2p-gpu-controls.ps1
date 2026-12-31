# Synthetic parser/receipt controls; no Node process, network, model, GPU.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$scriptPath=Join-Path $PSScriptRoot 'test-native-qwen4b-p2p-gpu.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) {throw ($errors | Out-String)}
$wanted=@('Require','Count-Exact','True-Flag','False-Flag','Positive-Number','Local-Directory','Local-File','Hold-VerifiedFile','Assert-EngineProof','Preflight-Engine','Read-Receipt','Child-Directories','New-ReceiptPath','Utc-Stamp','Assert-Binding','Assert-ModelReceipt','Check-WanOptions','Assert-RelayReceipt','Assert-WanProbe','Plan-WanTransfer','Assert-GpuReceipt','Assert-ProductReceipt')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) {throw 'Missing wrapper controls'}
. ([ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n"))
$passed=0
function Expect-Failure([scriptblock]$Action,[string]$Message) {
    $failed=$false
    try { & $Action | Out-Null } catch {
        if ($_.Exception.Message -notlike "*$Message*") {throw}
        $failed=$true
    }
    Require $failed "Expected refusal: $Message"
    $script:passed++
}
$proof=[pscustomobject]@{verified=$true;tag='b13799';backend='cuda13'}
Assert-EngineProof $proof 0;$passed++
Expect-Failure {Assert-EngineProof $proof 1} 'Official existing CUDA engine verification failed'
$proof.tag='old'
Expect-Failure {Assert-EngineProof $proof 0} 'Official existing CUDA engine verification failed'
$proof.tag='b13799';$proof.backend='cpu'
Expect-Failure {Assert-EngineProof $proof 0} 'Official existing CUDA engine verification failed'
$proof.backend='cuda13';$proof.verified='true'
Expect-Failure {Assert-EngineProof $proof 0} 'Official existing CUDA engine verification failed'
$pin='a'*64;$embed='b'*64;$exe='c'*64;$src='d'*40
$start=[DateTime]::UtcNow;$end=$start.AddSeconds(20)
$bound=[pscustomobject]@{binary_sha256=$exe;source_sha=$src;start_utc=$start.AddSeconds(1).ToString('o');end_utc=$end.AddSeconds(-1).ToString('o')}
Assert-Binding $bound $exe $src $start $end;$passed++
$bound.start_utc=$start.AddSeconds(1);$bound.end_utc=$end.AddSeconds(-1)
Assert-Binding $bound $exe $src $start $end;$passed++
$bound.source_sha='e'*40
Expect-Failure {Assert-Binding $bound $exe $src $start $end} 'candidate mismatch'
$bound.source_sha=$src;$bound.start_utc=$start.AddMinutes(-2)
Expect-Failure {Assert-Binding $bound $exe $src $start $end} 'stale or has invalid time bounds'
$bound.start_utc='2026-01-01T00:00:00.0000000'
Expect-Failure {Assert-Binding $bound $exe $src $start $end} 'Expected UTC report timestamp'
$transfer=[pscustomobject]@{peer_bytes=700L;reused_bytes=300L;origin_bytes=0L;direct_bytes=700L;relay_bytes=0L;unknown_bytes=0L}
$model=[pscustomobject]@{result='pass';verified=$true;model='qwen3-4b-pilot:q4_k_m';sha256=$pin;bytes=1000L;relay_allowed=$false;acquisition='p2p-transfer-or-verified-resume';transfer=$transfer}
$m=Assert-ModelReceipt $model $pin 1000 $false $true
Require ($m.new_peer_transfer -and $m.peer_bytes -eq 700 -and $m.reused_bytes -eq 300) 'Expected real peer bytes';$passed++
$model.verified='true'
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $false $true} 'Exact pinned acquisition absent'
$model.verified=$true;$transfer.origin_bytes=1L
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $false $true} 'Invalid verified-byte accounting'
$transfer.origin_bytes=0L;$transfer.direct_bytes=0L;$transfer.relay_bytes=700L
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $false $true} 'Invalid verified-byte accounting'
$model.relay_allowed=$true
Require ((Assert-ModelReceipt $model $pin 1000 $true $true).new_peer_transfer) 'Authorized relay receipt should bind';$passed++
$transfer.relay_bytes=699L
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $true $true} 'Invalid verified-byte accounting'
$transfer.relay_bytes=0L;$transfer.peer_bytes=0L;$transfer.reused_bytes=1000L
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $true $true} 'Fresh verified peer bytes required'
Require (-not (Assert-ModelReceipt $model $pin 1000 $true $false).new_peer_transfer) 'Resume alone is not new peer bytes';$passed++
$model.acquisition='verified-local-model'
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $true $false} 'Unexpected transfer on local-only receipt'
$model.PSObject.Properties.Remove('transfer')
$m=Assert-ModelReceipt $model $pin 1000 $true $false
Require (-not $m.new_peer_transfer -and $m.reused_bytes -eq 1000) 'Local-only receipt must not claim new transfer';$passed++
Expect-Failure {Assert-ModelReceipt $model $pin 1000 $true $true} 'Fresh verified peer bytes required'
# A WAN branch requires an explicitly approved remaining lease and gates both
# the full acquisition and GPU; these are synthetic receipts, not WAN evidence.
Check-WanOptions $true $true $true $false $false $false $false $false 900 'NVIDIA GeForce RTX 3060';$passed++
Check-WanOptions $true $true $true $true $true $true $true $true 900 'NVIDIA GeForce RTX 3060';$passed++
Check-WanOptions $false $false $false $false $false $false $false $false 60 'fixture';$passed++
Expect-Failure {Check-WanOptions $true $false $true $false $false $false $false $false 900 'NVIDIA GeForce RTX 3060'} 'Source lease remaining'
Expect-Failure {Check-WanOptions $false $true $false $false $false $false $false $false 60 'fixture'} 'Source lease remaining'
Expect-Failure {Check-WanOptions $true $true $false $false $false $false $false $false 900 'NVIDIA GeForce RTX 3060'} 'fresh approved ticket'
Expect-Failure {Check-WanOptions $true $true $true $false $false $false $false $false 899 'NVIDIA GeForce RTX 3060'} 'RTX 3060 endurance'
Expect-Failure {Check-WanOptions $true $true $true $false $false $false $false $false 900 'different GPU'} 'RTX 3060 endurance'
Expect-Failure {Check-WanOptions $true $true $true $true $false $false $false $false 900 'NVIDIA GeForce RTX 3060'} 'only explicitly authorized owner relays'
Expect-Failure {Check-WanOptions $true $true $true $true $true $true $true $false 900 'NVIDIA GeForce RTX 3060'} 'only explicitly authorized owner relays'
Expect-Failure {Check-WanOptions $false $false $true $false $true $true $true $true 900 'fixture'} 'requires explicit Relay'
$relay=[pscustomobject]@{relay_allowed=$false;requested_relay_policy='disabled';confirmed_relay_policy='disabled';requested_relay_only=$false;confirmed_relay_only=$false;requested_relay_auth_configured=$false;confirmed_relay_auth_configured=$false;relay_only_route_proven=$false;owned_relay_config_sha256=$pin}
Assert-RelayReceipt $relay $false $false 'disabled' '' $false $true;$passed++
$relay.confirmed_relay_policy='public'
Expect-Failure {Assert-RelayReceipt $relay $false $false 'disabled' '' $false $true} 'Actual relay policy mismatch'
$relay.confirmed_relay_policy='disabled';$relay.confirmed_relay_auth_configured=$null
Assert-RelayReceipt $relay $false $false 'disabled' '' $false $false;$passed++
Expect-Failure {Assert-RelayReceipt $relay $false $false 'disabled' '' $false $true} 'Actual owned relay authorization mismatch'
$relay.relay_allowed=$true;$relay.requested_relay_policy='custom';$relay.confirmed_relay_policy='custom';$relay.requested_relay_only=$true;$relay.confirmed_relay_only=$true;$relay.requested_relay_auth_configured=$true;$relay.confirmed_relay_auth_configured=$true
Expect-Failure {Assert-RelayReceipt $relay $true $true 'custom' $pin $true $true} 'Forced relay route proof missing'
$relay.relay_only_route_proven=$true
Assert-RelayReceipt $relay $true $true 'custom' $pin $true $true;$passed++
Expect-Failure {Assert-RelayReceipt $relay $true $true 'custom' ('f'*64) $true $true} 'Owned relay pin mismatch'
$length=2497280256L;$samples=@()
for ($i=0;$i -le 20;$i++) {
    $received=[long]$i*33554432L
    $samples+=,[pscustomobject]@{elapsed_ms=[long]$i*15000L;peer_bytes=$received;reused_bytes=79691776L;origin_bytes=0L;direct_bytes=$received;relay_bytes=0L;unknown_bytes=0L}
}
$peer=$samples[-1].peer_bytes;$reuse=$samples[-1].reused_bytes
$rate=[long][Math]::Floor($peer*1000.0/300000L);$recent=[long][Math]::Floor(($peer-$samples[12].peer_bytes)*1000.0/120000L)
$probe=[pscustomobject]@{result='pass';profile='Resume';network_result='pass';resume_result='pass';cache_profile_result='pass';elapsed_ms=300000L;peer_bytes=$peer;reused_bytes=$reuse;origin_bytes=0L;verified_goodput_bps=$rate;recent_window_ms=120000L;recent_verified_goodput_bps=$recent;first_verified_progress_ms=15000L;max_sampled_progress_gap_ms=15000L;remaining_bytes=$length-$peer-$reuse;samples=$samples}
$wan=[pscustomobject]@{result='probe-pass';verified=$false;model='qwen3-4b-pilot:q4_k_m';sha256=$pin;bytes=$length;probe_profile='Resume';probe=$probe}
$passedProbe=Assert-WanProbe $wan $pin $length $false $false
Require ($passedProbe.network_result -ceq 'pass' -and $passedProbe.verified_cache_bytes -eq ($peer+$reuse) -and $passedProbe.origin_bytes -eq 0L -and $passedProbe.direct_bytes -eq $peer -and $passedProbe.relay_bytes -eq 0L) 'Expected independently bound sample gate';$passed++
$plan=Plan-WanTransfer $passedProbe 1800 320000L 7200
Require ($plan.transfer_timeout_seconds -eq 1360L -and $plan.estimated_remaining_seconds -lt $plan.transfer_timeout_seconds) 'Measured remaining lease cap mismatch';$passed++
Expect-Failure {Plan-WanTransfer $passedProbe 600 320000L 7200} 'Authorized source lease too short'
Expect-Failure {Plan-WanTransfer $passedProbe 1800 320000L 300} 'Authorized source lease too short'
$slowPlan=[pscustomobject]@{remaining_bytes=$passedProbe.remaining_bytes;verified_goodput_bps=$rate;recent_verified_goodput_bps=524288L}
Expect-Failure {Plan-WanTransfer $slowPlan 3600 320000L 7200} 'Authorized source lease too short'
$longPlan=Plan-WanTransfer $slowPlan 7200 320000L 7200
Require ($longPlan.transfer_timeout_seconds -eq 6760L -and $longPlan.estimated_remaining_seconds -lt $longPlan.transfer_timeout_seconds) 'Explicit two-hour lease was not honored';$passed++
Expect-Failure {Plan-WanTransfer $slowPlan 7201 320000L 7200} 'Invalid bounded source lease plan'

$wan.result='probe-fail'
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'Passing bounded warm-cache probe'
$wan.result='probe-pass';$wan.verified=$true
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'Passing bounded warm-cache probe'
$wan.verified=$false;$samples[4].origin_bytes=1L
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'Invalid bounded WAN sample accounting'
$samples[4].origin_bytes=0L;$probe.recent_verified_goodput_bps=$recent+1
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'WAN aggregate does not match sampled proof'
$probe.recent_verified_goodput_bps=$recent;$probe.elapsed_ms=299000L
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'WAN aggregate does not match sampled proof'
$probe.elapsed_ms=300000L;$samples[20].elapsed_ms=299999L
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'full 300 seconds'
$samples[20].elapsed_ms=300000L
Expect-Failure {Assert-WanProbe $wan $pin $length $true $true} 'Forced relay sample used a direct or unknown route'
foreach ($sample in $samples) {$sample.relay_bytes=$sample.peer_bytes;$sample.direct_bytes=0L}
$null=Assert-WanProbe $wan $pin $length $true $true;$passed++
Expect-Failure {Assert-WanProbe $wan $pin $length $false $false} 'Direct-only probe used relay'
foreach ($sample in $samples) {$sample.reused_bytes=0L}
Expect-Failure {Assert-WanProbe $wan $pin $length $true $true} 'WAN throughput, resume, first-piece or stagnation gate failed'
for ($i=0;$i -lt $samples.Count;$i++) {
    $samples[$i].reused_bytes=$reuse
    $samples[$i].peer_bytes=[long]$i*4194304L
    $samples[$i].relay_bytes=$samples[$i].peer_bytes
}
Expect-Failure {Assert-WanProbe $wan $pin $length $true $true} 'WAN throughput, resume, first-piece or stagnation gate failed'
for ($i=0;$i -lt $samples.Count;$i++) {
    $samples[$i].peer_bytes=if ($i -lt 5) {0L} else {[long]$i*33554432L}
    $samples[$i].relay_bytes=$samples[$i].peer_bytes
}
Expect-Failure {Assert-WanProbe $wan $pin $length $true $true} 'WAN throughput, resume, first-piece or stagnation gate failed'
$chat=[pscustomobject]@{weight_sha256=$pin;gpu_layers=36;total_layers=36;process_id=101;gpu_memory=[pscustomobject]@{dedicated_bytes=3000000000L};output_tokens=16;tokens_per_second=41.5}
$vector=[pscustomobject]@{weight_sha256=$embed;gpu_layers=7;total_layers=7;process_id=102;gpu_memory=[pscustomobject]@{dedicated_bytes=100000000L};dimensions=384;vectors=2}
$endurance=[pscustomobject]@{result='pass';unload_pending=$false;unload_proven=$true;requested_seconds=900;elapsed_seconds=900.5;completed_cycles=80;chat_requests=80;embedding_requests=80;embedding_vectors=160;output_tokens=5120;embedding_tokens=800;chat_decode_tokens_per_second=41.5;gpu_samples=60;chat_min_dedicated_bytes=3000000000L;embed_min_dedicated_bytes=100000000L}
$product=[pscustomobject]@{result='pass';completed=$true;token_timings_present=$true;final_answer_correct=$true;raw_json_correct=$true;non_thinking_observed=$true;gpu_residency_proven=$true;thinking_marker_visible=$false;separate_thinking_present=$false;output_tokens=9;decode_tokens_per_second=45.0}
$gpu=[pscustomobject]@{result='pass';chat_profile='qwen3-4b-q4km';unload_proven=$true;engine=[pscustomobject]@{kind='official-llama.cpp';tag='b13799';backend='cuda13'};device_before=[pscustomobject]@{name='RTX 3060 fixture'};weights=[pscustomobject]@{chat=$pin;embed=$embed};chat=$chat;embedding=$vector;endurance=$endurance;product_answer=$product}
$g=Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900
Require ($g.chat_gpu_layers -eq 36 -and $g.embedding_gpu_layers -eq 7 -and $g.unload_proven -and (Assert-ProductReceipt $gpu)) 'Exact hardware and answer proof expected';$passed++
$chat.gpu_layers=0
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Full GPU layer'
$chat.gpu_layers=36;$vector.dimensions=383
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Actual chat or embedding proof mismatch'
$vector.dimensions=384;$endurance.elapsed_seconds=899.9
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Endurance proof missing'
$endurance.elapsed_seconds=900.5;$endurance.requested_seconds=60
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Endurance proof missing'
$endurance.requested_seconds=900;$endurance.embedding_requests=79
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Endurance proof missing'
$endurance.embedding_requests=80;$endurance.unload_pending=$true
Expect-Failure {Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900} 'Endurance proof missing'
$endurance.unload_pending=$false;$product.raw_json_correct=$false
Require ((Assert-GpuReceipt $gpu $pin $embed 'RTX 3060 fixture' 900).unload_proven) 'Semantic failure must not masquerade as hardware failure';$passed++
Expect-Failure {Assert-ProductReceipt $gpu} 'Visible JSON answer not proven'
$product.raw_json_correct=$true;$product.thinking_marker_visible=$true
Expect-Failure {Assert-ProductReceipt $gpu} 'Visible JSON answer not proven'
if ($env:OS -eq 'Windows_NT') {
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('burncloud-combined-controls-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Expect-Failure {Preflight-Engine 'not-invoked' (Join-Path $tmp 'absent-engine') $tmp} 'Pinned offline engine archive missing'
        # Reject a correctly named but incomplete archive before any execution.
        [IO.File]::WriteAllText((Join-Path $tmp 'llama-b13799-bin-win-cuda-13.5-x64.zip'),'bad')
        Expect-Failure {Preflight-Engine 'not-invoked' (Join-Path $tmp 'absent-engine') $tmp} 'Pinned offline engine archive size mismatch'
        $old='attempt-'+('a'*32);$new='attempt-'+('b'*32);$other='attempt-'+('c'*32)
        New-Item -ItemType Directory -Path (Join-Path $tmp $old) | Out-Null
        $prior=@(Child-Directories $tmp '^attempt-[0-9a-f]{32}$')
        New-Item -ItemType Directory -Path (Join-Path $tmp $new) | Out-Null
        $report=Join-Path (Join-Path $tmp $new) 'report.json'
        [IO.File]::WriteAllText($report,'{"result":"pass"}',[Text.UTF8Encoding]::new($false))
        $chosen=New-ReceiptPath $tmp '^attempt-[0-9a-f]{32}$' $prior 'report.json'
        $r=Read-Receipt $chosen
        Require ($r.record.result -ceq 'pass' -and $r.sha256 -ceq (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant()) 'Exact newly-owned receipt required';$passed++
        $stream=Hold-VerifiedFile $report $r.sha256 100000
        try {
            $blocked=$false
            try { [IO.File]::WriteAllText($report,'altered') } catch {$blocked=$true}
            Require $blocked 'Held verified file was mutable';$passed++
        } finally { $stream.Dispose() }
        New-Item -ItemType Directory -Path (Join-Path $tmp $other) | Out-Null
        Expect-Failure {New-ReceiptPath $tmp '^attempt-[0-9a-f]{32}$' $prior 'report.json'} 'exactly one new'
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force }
}
Write-Output "Combined native P2P/GPU pilot controls: $passed passed; no inference, network, model or physical GPU."
