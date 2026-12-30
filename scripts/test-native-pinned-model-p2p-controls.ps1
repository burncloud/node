# Synthetic parser/receipt controls only: no network, model, or physical GPU.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
$wanted=@('Require','Count-Exact','Check-ReceiverStatus','Check-ModelProof','Transfer-Totals','Transfer-Receipt','Partial-Observation')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) { throw 'Missing receipt functions' }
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
$pin='a'*64;$name='qwen3-4b-pilot:q4_k_m';$len=[long]1000
$state=[pscustomobject]@{enabled=$true;receive_only=$true;relay=$false;source_file=$false;uploaded=0L;shares=@();peers=@()}
Check-ReceiverStatus $state $false;$passed++
Expect-Failure {Check-ReceiverStatus $state $true} 'Unexpected relay policy'
$state.receive_only=$false
Expect-Failure {Check-ReceiverStatus $state $false} 'Not receiver-only'
$state.receive_only=$true;$state.uploaded=1
Expect-Failure {Check-ReceiverStatus $state $false} 'Receiver shared data'
$state.uploaded=0;$state.peers=@('private-sample')
Expect-Failure {Check-ReceiverStatus $state $false} 'Receiver shared data'
$state.peers=@();$state.source_file=$true
Expect-Failure {Check-ReceiverStatus $state $false} 'Unexpected persisted source'
$proof=[pscustomobject]@{verified=$true;model=$name;digest=('sha256:'+$pin);size=$len}
Check-ModelProof $proof $name $pin $len;$passed++
$proof.digest='sha256:'+('b'*64)
Expect-Failure {Check-ModelProof $proof $name $pin $len} 'Independent model identity mismatch'
$proof.digest='sha256:'+$pin;$proof.size=999
Expect-Failure {Check-ModelProof $proof $name $pin $len} 'Independent model identity mismatch'
$proof.size='1000'
Expect-Failure {Check-ModelProof $proof $name $pin $len} 'Expected integer'
$sourceA=[pscustomobject]@{node_id='private-node-id';bytes=400L;sampled_route_bytes=[pscustomobject]@{direct=300L;relay=100L;unknown=0L}}
$sourceB=[pscustomobject]@{node_id='second-private-node';bytes=200L;sampled_route_bytes=[pscustomobject]@{direct=100L;relay=0L;unknown=100L}}
$last=[pscustomobject]@{status='success';model=$name;digest=('sha256:'+$pin);total=$len;completed=$len;peer_bytes=600L;reused_bytes=400L;origin_bytes=0L;peers=2;elapsed_ms=1000L;speed_bps=600L;retries=0;hedges=0;sources=@($sourceA,$sourceB)}
$receipt=Transfer-Receipt $last $name $pin $len
Require ($receipt.direct_bytes -eq 400 -and $receipt.relay_bytes -eq 100 -and $receipt.unknown_bytes -eq 100) 'Expected mixed sampled route'
Require (($receipt | ConvertTo-Json -Compress) -notmatch 'private-node') 'Private node identity leaked'
$passed++
$last.origin_bytes=1
Expect-Failure {Transfer-Receipt $last $name $pin $len} 'Non-peer origin'
$last.origin_bytes=0;$last.reused_bytes=399
Expect-Failure {Transfer-Receipt $last $name $pin $len} 'Non-peer origin'
$last.reused_bytes=400;$sourceA.sampled_route_bytes.direct=299
Expect-Failure {Transfer-Receipt $last $name $pin $len} 'Route contribution mismatch'
$sourceA.sampled_route_bytes.direct=300;$last.peers=1
Expect-Failure {Transfer-Receipt $last $name $pin $len} 'Peer count differs'
$last.peers=2;$last.status='interrupted'
Expect-Failure {Transfer-Receipt $last $name $pin $len} 'Exact completed transfer absent'
$last.status='success';$last.peer_bytes=0L;$last.reused_bytes=$len;$last.sources=@();$last.peers=0
$receipt=Transfer-Receipt $last $name $pin $len
Require ($receipt.peer_bytes -eq 0 -and $receipt.reused_bytes -eq $len) 'Verified resume-only accounting mismatch'
$passed++
# An interrupted/timed probe has useful verified-piece accounting but is
# never a completed-model PASS. Use only redacted numeric route samples.
$state.source_file=$false;$state.relay=$true
$partial=[pscustomobject]@{status='retrying interrupted peer stream serially';model=$name;digest=('sha256:'+$pin);total=$len;completed=700L;peer_bytes=600L;reused_bytes=100L;origin_bytes=0L;peers=2;elapsed_ms=2000L;speed_bps=300L;retries=2;hedges=0;sources=@($sourceA,$sourceB)}
$state | Add-Member -NotePropertyName active -NotePropertyValue @($partial)
$state | Add-Member -NotePropertyName last -NotePropertyValue $null
$observation=Partial-Observation $state $name $pin $len $true
Require ($observation.snapshot -ceq 'active' -and $observation.completed_bytes -eq 700 -and $observation.relay_bytes -eq 100 -and $observation.sample_speed_bps -eq 300) 'Expected partial verified-piece accounting'
Require (($observation | ConvertTo-Json -Compress) -notmatch 'private-node') 'Private node identity leaked'
$passed++
Expect-Failure {Transfer-Receipt $partial $name $pin $len} 'Exact completed transfer absent'
$state.active=@();$state.last=$partial;$partial.status='interrupted'
$observation=Partial-Observation $state $name $pin $len $true
Require ($observation.snapshot -ceq 'last' -and $observation.status -ceq 'interrupted') 'Expected interrupted snapshot'
$passed++
$partial.origin_bytes=1L
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Non-peer origin'
$partial.origin_bytes=0L;$partial.completed=701L
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'incomplete byte accounting'
$partial.completed=700L;$sourceA.sampled_route_bytes.direct=299L
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Route contribution mismatch'
$sourceA.sampled_route_bytes.direct=300L;$partial.digest='sha256:'+('b'*64)
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Transfer model identity mismatch'
$partial.digest='sha256:'+$pin;$partial.status='private-token-not-an-enum'
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Unknown transfer snapshot status'
$partial.status='interrupted';$state.active=@($partial,$partial)
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Ambiguous isolated receiver'
$state.active=@();$state.relay=$false
Expect-Failure {Partial-Observation $state $name $pin $len $false} 'Unexpected relay bytes'
$state.relay=$true;$state.last=$null
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'No transfer observation'
$state.active=@($partial);$state.last=$partial;$partial.peer_bytes='600'
Expect-Failure {Partial-Observation $state $name $pin $len $true} 'Expected integer'
$partial.peer_bytes=600L
Write-Output "Native pinned model receipt parser and synthetic controls: $passed passed; no model/network/GPU."
