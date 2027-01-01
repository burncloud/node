# Synthetic parser/receipt controls only: no network, model, or physical GPU.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'test-native-pinned-model-p2p.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
$wanted=@('Require','Set-PilotProcessEnvironment','Check-FollowOnOptIn','Check-TicketEnvelope','Start-NoBomTicketChild','Count-Exact','Expected-RelayPolicy','Decode-OwnedRelayConfig','Requested-DirectParallelism','Check-ReceiverStatus','Local-Directory','Local-File','Resolve-PrivateTicketFile','Resolve-OwnerRelayAuthPath','Read-OwnedRelayConfig','Check-ModelProof','Phase-Observation','Network-Observation','Transport-Observation','Recovery-Observation','Check-LongDirectProbe','Long-Direct-Window','Probe-Receipt','Transfer-Totals','Transfer-Receipt','Partial-Observation','Full-Transfer-Sample','Finish-Full-Transfer-Trace','Full-Trace-Performance','Next-SampleWait','Post300-ObservationGap','Check-ForcedRoute')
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
# PS7/.NET can retain a zero-length entry when a null is converted to string.
# The pilot must truly remove inherited settings and restore a prior value.
$synthetic='BURNCLOUD_SYNTHETIC_ENV_'+[Guid]::NewGuid().ToString('N')
try {
    Set-PilotProcessEnvironment $synthetic '4'
    Require ([Environment]::GetEnvironmentVariable($synthetic,'Process') -ceq '4') 'Synthetic environment value missing';$passed++
    Set-PilotProcessEnvironment $synthetic $null
    Require (-not [Environment]::GetEnvironmentVariables('Process').Contains($synthetic)) 'Null setting left an empty environment entry';$passed++
    Set-PilotProcessEnvironment $synthetic '1'
    Require ([Environment]::GetEnvironmentVariable($synthetic,'Process') -ceq '1') 'Synthetic environment restore failed';$passed++
} finally {Set-PilotProcessEnvironment $synthetic $null}
# A probe cannot opt into serving, nor can unrelated flags start a source.
Check-FollowOnOptIn $false $true $false '' '' $false 900 420 $false;$passed++
Check-FollowOnOptIn $true $false $true 'C:\isolated\source' '127.0.0.1' $false 900 420 $false;$passed++
Expect-Failure {Check-FollowOnOptIn $true $true $true 'C:\isolated\source' '127.0.0.1' $false 900 420 $false} 'Bounded probe cannot start'
Expect-Failure {Check-FollowOnOptIn $false $false $true '' '127.0.0.1' $false 900 420 $false} 'explicit SeedOnceAfterVerified'
Expect-Failure {Check-FollowOnOptIn $true $false $true 'C:\isolated\source' '8.8.8.8' $false 900 420 $false} 'Public seed bind refused'
Expect-Failure {Check-FollowOnOptIn $true $false $true 'C:\isolated\source' '' $true 900 420 $false} 'explicit owner relay'
# Synthetic local ticket framing and real child-stdin bytes. No real token,
# network, private file or model is used by this regression.
function Test-EnvelopeBytes([byte[]]$Bytes) {
    $stream=[IO.MemoryStream]::new($Bytes)
    try {
        Check-TicketEnvelope $stream
        Require ($stream.Position -eq 0) 'Ticket handle position was not restored'
    } finally { $stream.Dispose() }
}
$raw=[Text.Encoding]::ASCII.GetBytes("burncloud1_Synthetic_Not_A_Real_Grant`n")
Test-EnvelopeBytes $raw;$passed++
Test-EnvelopeBytes ([Text.Encoding]::ASCII.GetBytes("burncloud1_AAAA`r`nolama1_BBBB`r`n"));$passed++
$bom=[byte[]](@(239,187,191)+$raw)
Expect-Failure {Test-EnvelopeBytes $bom} 'without a BOM'
Expect-Failure {Test-EnvelopeBytes ([Text.Encoding]::ASCII.GetBytes("not-a-ticket`n"))} 'prefix or encoding'
Expect-Failure {Test-EnvelopeBytes ([Text.Encoding]::ASCII.GetBytes("burncloud1_bad!`n"))} 'prefix or encoding'
Expect-Failure {Test-EnvelopeBytes ([Text.Encoding]::ASCII.GetBytes("burncloud1_test`nextra-output`n"))} 'prefix or encoding'
# Exact native path preflight: owner-only content is not read here. Use a
# synthetic private grant, a quoted path, and invalid path/metadata controls.
$pathDir=Join-Path ([IO.Path]::GetTempPath()) ('bc-synthetic-ticket-path-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $pathDir
try {
    $validPath=Join-Path $pathDir 'synthetic.ticket'
    [IO.File]::WriteAllBytes($validPath,$raw)
    Require ((Resolve-PrivateTicketFile $validPath).FullName -ceq $validPath) 'Local absolute path changed';$passed++
    Require ((Resolve-PrivateTicketFile (' "'+$validPath+'" ')).FullName -ceq $validPath) 'Quoted local path changed';$passed++
    Expect-Failure {Resolve-PrivateTicketFile ('"'+$validPath)} 'requires a local absolute path'
    Expect-Failure {Resolve-PrivateTicketFile 'relative.ticket'} 'requires a local absolute path'
    Expect-Failure {Resolve-PrivateTicketFile '\\localhost\share\synthetic.ticket'} 'requires a local absolute path'
    Expect-Failure {Resolve-PrivateTicketFile (Join-Path $pathDir 'missing.ticket')} 'unavailable or unsafe'
    Expect-Failure {Resolve-PrivateTicketFile $pathDir} 'unavailable or unsafe'
    $empty=Join-Path $pathDir 'empty.ticket';[IO.File]::WriteAllBytes($empty,[byte[]]@())
    Expect-Failure {Resolve-PrivateTicketFile $empty} 'Invalid ticket file length'
    $unused=@(65..90 | ForEach-Object {[string][char]$_} | Where-Object { -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue) } | Select-Object -First 1)
    Require ($unused.Count -eq 1) 'Synthetic missing-drive control requires an unused drive letter'
    Expect-Failure {Resolve-PrivateTicketFile ($unused[0]+':\synthetic.ticket')} 'unavailable or unsafe'
} finally {
    Remove-Item -LiteralPath $pathDir -Recurse -Force
}
$stdinDir=Join-Path ([IO.Path]::GetTempPath()) ('bc-synthetic-stdin-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $stdinDir
$child=Join-Path $stdinDir 'hash-input.ps1'
$oldEncoding=[Console]::InputEncoding
try {
    [IO.File]::WriteAllText($child,@'
$m=New-Object IO.MemoryStream
[Console]::OpenStandardInput().CopyTo($m)
$b=$m.ToArray()
$sha=[Security.Cryptography.SHA256]::Create()
try {
    [Console]::WriteLine(([ordered]@{bytes=$b.Length;sha=([BitConverter]::ToString($sha.ComputeHash($b))).Replace('-','').ToLowerInvariant();preamble=($b.Length -ge 3 -and $b[0] -eq 239 -and $b[1] -eq 187 -and $b[2] -eq 191)}|ConvertTo-Json -Compress))
} finally {$sha.Dispose();$m.Dispose()}
'@,(New-Object Text.UTF8Encoding($false)))
    $childExe=if ($PSVersionTable.PSVersion.Major -eq 5) {Join-Path $PSHOME 'powershell.exe'} else {Join-Path $PSHOME 'pwsh.exe'}
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$want=([BitConverter]::ToString($sha.ComputeHash($raw))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
    [Console]::InputEncoding=(New-Object Text.UTF8Encoding($true))
    foreach ($fixed in @($false,$true)) {
        $pi=New-Object Diagnostics.ProcessStartInfo
        $pi.FileName=$childExe;$pi.Arguments='-NoProfile -NonInteractive -File "'+$child+'"'
        $pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true;$pi.RedirectStandardOutput=$true
        $proc=New-Object Diagnostics.Process;$proc.StartInfo=$pi
        try {
            if ($fixed) {Start-NoBomTicketChild $proc} else {Require ($proc.Start()) 'Synthetic original child failed'}
            $ms=[IO.MemoryStream]::new($raw)
            try {$ms.CopyTo($proc.StandardInput.BaseStream);$proc.StandardInput.Close()} finally {$ms.Dispose()}
            Require ($proc.WaitForExit(10000) -and $proc.ExitCode -eq 0) 'Synthetic stdin child failed'
            $obs=$proc.StandardOutput.ReadToEnd()|ConvertFrom-Json
            if ($fixed) {
                Require ($obs.bytes -eq $raw.Length -and $obs.sha -ceq $want -and -not $obs.preamble) 'Fixed child changed exact stdin bytes'
                Require ([Console]::InputEncoding.GetPreamble().Length -eq 3) 'Parent encoding was not restored'
                Write-Output 'Fixed child exact synthetic stdin bytes verified.'
                $passed++
            } elseif ($PSVersionTable.PSVersion.Major -eq 5) {
                Require ($obs.bytes -eq ($raw.Length+3) -and $obs.preamble -and $obs.sha -cne $want) 'Expected .NET Framework BOM reproduction missing'
                Write-Output 'Original Windows PowerShell 5.1 child injected UTF-8 BOM under BOM-emitting console encoding.'
                $passed++
            }
        } finally {
            try {if (-not $proc.HasExited) {$proc.Kill()}} catch {}
            $proc.Dispose()
        }
    }
} finally {
    [Console]::InputEncoding=$oldEncoding
    Remove-Item -LiteralPath $stdinDir -Recurse -Force
}
$pin='a'*64;$name='qwen3-4b-pilot:q4_k_m';$len=[long]1000
$state=[pscustomobject]@{enabled=$true;receive_only=$true;relay=$false;relay_policy='disabled';source_file=$false;uploaded=0L;shares=@();peers=@()}
Check-ReceiverStatus $state $false 'disabled';$passed++
Expect-Failure {Check-ReceiverStatus $state $true 'public'} 'Unexpected relay policy'
$state.receive_only=$false
Expect-Failure {Check-ReceiverStatus $state $false 'disabled'} 'Not receiver-only'
$state.receive_only=$true;$state.uploaded=1
Expect-Failure {Check-ReceiverStatus $state $false 'disabled'} 'Receiver shared data'
$state.uploaded=0;$state.peers=@('private-sample')
Expect-Failure {Check-ReceiverStatus $state $false 'disabled'} 'Receiver shared data'
$state.peers=@();$state.source_file=$true
Expect-Failure {Check-ReceiverStatus $state $false 'disabled'} 'Unexpected persisted source'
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
$terminalState=[pscustomobject]@{enabled=$true;receive_only=$true;relay=$true;relay_policy='public';source_file=$false;uploaded=0L;shares=@();peers=@();active=@();last=$last}
$terminalSamples=New-Object 'System.Collections.Generic.List[object]'
$terminalTrace=[ordered]@{elapsed_ms=0L;available_samples=0L;unavailable_or_rejected_samples=0L;final_sample_proven=$false;samples=@()}
Finish-Full-Transfer-Trace $terminalTrace $terminalSamples $terminalState $name $pin $len $true 'public' $false $false 1000L $null $receipt
Require ($terminalTrace.final_sample_proven -and $terminalTrace.available_samples -eq 1L -and $terminalTrace.samples.Count -eq 1 -and $terminalTrace.samples[0].status -ceq 'success') 'Actual final receiver frame was not bound to completed receipt';$passed++
Finish-Full-Transfer-Trace $terminalTrace $terminalSamples $terminalState $name $pin $len $true 'public' $false $false 1000L $null $receipt
Require (-not $terminalTrace.final_sample_proven -and $terminalTrace.samples.Count -eq 1 -and $terminalTrace.elapsed_ms -eq 1000L) 'Duplicate elapsed time fabricated another final frame';$passed++
$wrongReceipt=[ordered]@{peer_bytes=599L;reused_bytes=400L}
Finish-Full-Transfer-Trace $terminalTrace $terminalSamples $terminalState $name $pin $len $true 'public' $false $false 2000L $null $wrongReceipt
Require (-not $terminalTrace.final_sample_proven -and $terminalTrace.unavailable_or_rejected_samples -eq 1L -and $terminalTrace.samples[-1].observation -ceq 'unavailable-or-rejected') 'Mismatched completed receipt incorrectly proved final frame';$passed++
Write-Output 'Completed final-frame binding controls.'

$sourceA.node_id='a'*64;$sourceB.node_id='b'*64
$probeSlots=[System.Collections.Generic.Dictionary[string,long]]::new()
$withSlots=Transfer-Totals $last $name $pin $len $probeSlots
Require ($withSlots.source_progress_available -and $withSlots.source_progress.Count -eq 2 -and
    $withSlots.source_progress[0].slot -eq 0L -and $withSlots.source_progress[0].verified_bytes -eq 400L -and
    $withSlots.source_progress[1].slot -eq 1L -and
    (($withSlots.source_progress | ConvertTo-Json -Compress -Depth 12) -notmatch ('a{64}|b{64}'))) 'Anonymous source slot mapping or redaction failed';$passed++
$last.sources=@($sourceB,$sourceA)
$reordered=Transfer-Totals $last $name $pin $len $probeSlots
Require ($reordered.source_progress[0].verified_bytes -eq 400L -and $reordered.source_progress[1].verified_bytes -eq 200L) 'Source slot changed with receipt order';$passed++
$last.sources=@($sourceA,$sourceB)
$sourceA.node_id='private-node-id';$sourceB.node_id='second-private-node'
Require ($receipt.contributing_sources -eq 2 -and $receipt.source_contributions.Count -eq 2 -and
    $receipt.source_contributions[0].verified_bytes -eq 400L -and $receipt.source_contributions[1].verified_bytes -eq 200L -and
    $receipt.source_contributions[0].relay_bytes -eq 100L -and $receipt.source_contributions[1].unknown_bytes -eq 100L) 'Redacted source distribution mismatch';$passed++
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
$state.source_file=$false;$state.relay=$true;$state.relay_policy='public'
$partial=[pscustomobject]@{status='retrying interrupted peer stream serially';model=$name;digest=('sha256:'+$pin);total=$len;completed=700L;peer_bytes=600L;reused_bytes=100L;origin_bytes=0L;peers=2;elapsed_ms=2000L;speed_bps=300L;retries=2;hedges=0;sources=@($sourceA,$sourceB)}
$state | Add-Member -NotePropertyName active -NotePropertyValue @($partial)
$state | Add-Member -NotePropertyName last -NotePropertyValue $null
$observation=Partial-Observation $state $name $pin $len $true 'public'
Require ($observation.snapshot -ceq 'active' -and $observation.completed_bytes -eq 700 -and $observation.relay_bytes -eq 100 -and $observation.sample_speed_bps -eq 300) 'Expected partial verified-piece accounting'
Require (($observation | ConvertTo-Json -Compress) -notmatch 'private-node') 'Private node identity leaked'
$passed++
Expect-Failure {Transfer-Receipt $partial $name $pin $len} 'Exact completed transfer absent'
$state.active=@();$state.last=$partial;$partial.status='interrupted'
$observation=Partial-Observation $state $name $pin $len $true 'public'
Require ($observation.snapshot -ceq 'last' -and $observation.status -ceq 'interrupted') 'Expected interrupted snapshot'
$passed++
$partial.origin_bytes=1L
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Non-peer origin'
$partial.origin_bytes=0L;$partial.completed=701L
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'incomplete byte accounting'
$partial.completed=700L;$sourceA.sampled_route_bytes.direct=299L
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Route contribution mismatch'
$sourceA.sampled_route_bytes.direct=300L;$partial.digest='sha256:'+('b'*64)
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Transfer model identity mismatch'
$partial.digest='sha256:'+$pin;$partial.status='private-token-not-an-enum'
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Unknown transfer snapshot status'
$partial.status='interrupted';$state.active=@($partial,$partial)
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Ambiguous isolated receiver'
$state.active=@();$state.relay=$false;$state.relay_policy='disabled'
Expect-Failure {Partial-Observation $state $name $pin $len $false 'disabled'} 'Unexpected relay bytes'
$state.relay=$true;$state.relay_policy='public';$state.last=$null
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'No transfer observation'
$state.active=@($partial);$state.last=$partial;$partial.peer_bytes='600'
Expect-Failure {Partial-Observation $state $name $pin $len $true 'public'} 'Expected integer'
$partial.peer_bytes=600L
# Full acquisition telemetry: distinguish wall-interval goodput, lifetime
# counters and unobserved samples. No route or identity checks are bypassed.
# Full-acquisition performance is independent from verified weights or a prior probe.
# Dense/known-route samples, sparse observations, and slow long-tail counterexamples.
function New-FullPerformanceRows([long[]]$Times,[bool]$Unknown=$false,[bool]$SlowTail=$false) {
    $rows=@()
    foreach ($ms in $Times) {
        $peer=if ($SlowTail -and $ms -gt 165000L) {165000L*2200L+($ms-165000L)*100L} else {$ms*2200L}
        $direct=if ($Unknown) {0L} else {$peer};$unknownBytes=if ($Unknown) {$peer} else {0L}
        $rows+=,[ordered]@{wall_elapsed_ms=$ms;observation='available';status='downloading verified pieces';completed_bytes=$peer;peer_bytes=$peer;reused_bytes=0L;origin_bytes=0L;direct_bytes=$direct;relay_bytes=0L;unknown_bytes=$unknownBytes}
    }
    $rows[-1].status='success'
    return ,$rows
}
$perfTimes=@(0..20 | ForEach-Object {[long]$_*15000L})
$perfGood=New-FullPerformanceRows $perfTimes
$performance=Full-Trace-Performance $perfGood 300000L $perfGood[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'pass' -and $performance.long_window_proven -and $performance.route_proven -and $performance.final_sample_proven -and $performance.max_observation_gap_ms -eq 15000L) 'Dense known-route full performance rejected';$passed++
Write-Output 'Dense full-performance gate checked; cross-version JSON readback next.'
# Windows PowerShell 5.1 can emit a top-level JSON array as one pipeline
# object; round-trip the real report's named samples member instead.
$readback=(([ordered]@{samples=$perfGood}|ConvertTo-Json -Depth 8 -Compress)|ConvertFrom-Json).samples
$recomputed=Full-Trace-Performance $readback 300000L $perfGood[-1].completed_bytes $false $false $true $true
Require (($recomputed|ConvertTo-Json -Compress) -ceq ($performance|ConvertTo-Json -Compress)) 'Durable JSON full performance does not recompute exactly';$passed++
Write-Output 'Durable JSON full-performance readback checked.'
Require ((Next-SampleWait 0L 900000L) -eq 10000 -and (Next-SampleWait 10250L 900000L) -eq 9750 -and (Next-SampleWait 899500L 900000L) -eq 500 -and (Next-SampleWait 900001L 900000L) -eq 0) 'Monotonic 10-second sampling schedule drifted';$passed++
$dense400=New-FullPerformanceRows @(0..40 | ForEach-Object {[long]$_*10000L})
$performance400=Full-Trace-Performance $dense400 400000L $dense400[-1].completed_bytes $false $false $true $true
Require ($performance400.result -ceq 'pass' -and $performance400.interval_target_ms -eq 10000L -and $performance400.post_300_coverage_proven -and $performance400.post_300_max_observation_gap_ms -eq 10000L) '10-second full acquisition cadence refused';$passed++
$historic400=New-FullPerformanceRows (@(0..26 | ForEach-Object {[long]$_*15000L})+@(400000L))
$old400=Full-Trace-Performance $historic400 400000L $historic400[-1].completed_bytes $false $false $true $true
Require ($old400.result -ceq 'fail' -and -not $old400.post_300_coverage_proven -and $old400.max_observation_gap_ms -eq 15000L -and $old400.minimum_rolling_verified_goodput_bps -ge 524288L) 'Legacy 15-second cadence falsely passed v1.5';$passed++
$short=New-FullPerformanceRows @(0L,15000L,30000L)
$performance=Full-Trace-Performance $short 30000L $short[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'pass' -and -not $performance.long_window_proven -and $null -eq $performance.minimum_rolling_verified_goodput_bps) 'Short completion falsely claims long performance';$passed++
$unknown=New-FullPerformanceRows $perfTimes $true
$performance=Full-Trace-Performance $unknown 300000L $unknown[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'fail' -and -not $performance.route_proven -and $performance.complete_verified_model) 'Unknown route falsely passes verified full acquisition';$passed++
$sparse=New-FullPerformanceRows @(0L,30000L,75000L,120000L,165000L,180000L,225000L,270000L,300000L)
$performance=Full-Trace-Performance $sparse 300000L $sparse[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'fail' -and $performance.max_observation_gap_ms -eq 45000L -and $performance.route_proven) 'Sparse sampling falsely passes full performance';$passed++
$slow=New-FullPerformanceRows $perfTimes $false $true
$performance=Full-Trace-Performance $slow 300000L $slow[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'fail' -and $performance.verified_goodput_bps -ge 524288L -and $performance.minimum_rolling_verified_goodput_bps -lt 524288L) 'Fast prefix hid slow complete-transfer tail';$passed++
$performance=Full-Trace-Performance $perfGood 300000L $perfGood[-1].completed_bytes $false $false $true $false
Require ($performance.result -ceq 'fail' -and -not $performance.final_sample_proven -and $performance.complete_verified_model) 'Missing final frame was accepted';$passed++
$performance=Full-Trace-Performance $perfGood 300000L $perfGood[-1].completed_bytes $false $false $false $false
Require ($performance.result -ceq 'incomplete' -and -not $performance.complete_verified_model) 'Incomplete data falsely reports full pass';$passed++
$relayRows=New-FullPerformanceRows $perfTimes
foreach ($row in $relayRows) {$row.relay_bytes=$row.direct_bytes;$row.direct_bytes=0L}
$performance=Full-Trace-Performance $relayRows 300000L $relayRows[-1].completed_bytes $true $true $true $true
Require ($performance.result -ceq 'pass' -and $performance.route_proven) 'Forced owned relay performance rejected';$passed++
$performance=Full-Trace-Performance $relayRows 300000L $relayRows[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'fail' -and -not $performance.route_proven) 'Unapproved relay classified as direct';$passed++
$missingFrames=New-FullPerformanceRows $perfTimes
$missingFrames[2]=[ordered]@{wall_elapsed_ms=30000L;observation='unavailable-or-rejected'}
$missingFrames[3]=[ordered]@{wall_elapsed_ms=45000L;observation='unavailable-or-rejected'}
$performance=Full-Trace-Performance $missingFrames 300000L $missingFrames[-1].completed_bytes $false $false $true $true
Require ($performance.result -ceq 'fail' -and $performance.unavailable_samples -eq 2L -and $performance.max_observation_gap_ms -eq 45000L) 'Missing observations were fabricated or treated as covered';$passed++
$perfBad=New-FullPerformanceRows $perfTimes
$perfBad[1].origin_bytes=1L
Expect-Failure {Full-Trace-Performance $perfBad 300000L $perfBad[-1].completed_bytes $false $false $true $true} 'Invalid full performance byte accounting'
$perfBad=New-FullPerformanceRows $perfTimes
$perfBad[2].wall_elapsed_ms=$perfBad[1].wall_elapsed_ms
Expect-Failure {Full-Trace-Performance $perfBad 300000L $perfBad[-1].completed_bytes $false $false $true $true} 'Full observation wall time regressed'
$perfBad=New-FullPerformanceRows $perfTimes
$perfBad[2].peer_bytes=0L
Expect-Failure {Full-Trace-Performance $perfBad 300000L $perfBad[-1].completed_bytes $false $false $true $true} 'Invalid or regressed full performance bytes'
$t0=Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 1000L $null
Require ($null -eq $t0.interval_goodput_bps -and $t0.peer_bytes -eq 600L -and $t0.sample_lifetime_speed_bps -eq 300L -and $null -eq $t0.raw_body_bytes) 'First full sample fabricated interval or raw data';$passed++
$t1=Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 31000L $t0
Require ($t1.interval_elapsed_ms -eq 30000L -and $t1.interval_peer_bytes -eq 0L -and $t1.interval_goodput_bps -eq 0L) 'Stalled interval was not zero goodput';$passed++
$partial.peer_bytes=900L;$partial.completed=1000L;$sourceA.bytes=700L;$sourceA.sampled_route_bytes.direct=600L
$t2=Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 91000L $t1
Require ($t2.interval_elapsed_ms -eq 60000L -and $t2.interval_peer_bytes -eq 300L -and $t2.interval_goodput_bps -eq 5L -and $t2.reused_bytes -eq 100L) 'Interval must use only fresh verified bytes and actual elapsed time';$passed++
Require (($t2 | ConvertTo-Json -Compress -Depth 8) -notmatch 'private-node|second-private|ticket|sha256:') 'Private full sample field leaked';$passed++
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 91000L $t2} 'Non-monotonic full-transfer wall time'
$partial.peer_bytes=600L;$partial.completed=700L;$sourceA.bytes=400L;$sourceA.sampled_route_bytes.direct=300L
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 121000L $t2} 'Non-monotonic full-transfer byte accounting'
$partial.origin_bytes=1L
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'public' $false $false 121000L $t0} 'Non-peer origin'
$partial.origin_bytes=0L
# The public/custom policy flag does not assert the observed route. It
# binds the runtime's actual allowlist selection to owner-supplied exact bytes.
Require ((Expected-RelayPolicy $false $false $false) -ceq 'disabled') 'Direct policy mismatch';$passed++
Require ((Expected-RelayPolicy $true $false $false) -ceq 'public') 'Public policy mismatch';$passed++
Require ((Expected-RelayPolicy $true $true $true) -ceq 'custom') 'Custom policy mismatch';$passed++
Expect-Failure {Expected-RelayPolicy $true $true $false} 'supplied together'
Expect-Failure {Expected-RelayPolicy $true $false $true} 'supplied together'
Expect-Failure {Expected-RelayPolicy $false $true $true} 'requires explicit Relay'
function Hash-Bytes([byte[]]$Raw) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Raw))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
$raw=[Text.Encoding]::ASCII.GetBytes('https://relay.example.test/,https://relay2.example.test/')
$configPin=Hash-Bytes $raw
Require ((Decode-OwnedRelayConfig $raw $configPin) -ceq [Text.Encoding]::ASCII.GetString($raw)) 'Exact config bytes differ';$passed++
Expect-Failure {Decode-OwnedRelayConfig $raw ('b'*64)} 'SHA-256 mismatch'
Expect-Failure {Decode-OwnedRelayConfig $raw 'bad'} 'Invalid owned relay SHA-256'
$bad=[Text.Encoding]::ASCII.GetBytes("https://relay.example.test/`n")
Expect-Failure {Decode-OwnedRelayConfig $bad (Hash-Bytes $bad)} 'printable ASCII'
$bad=[byte[]](0,65)
Expect-Failure {Decode-OwnedRelayConfig $bad (Hash-Bytes $bad)} 'printable ASCII'
$bad=[byte[]]::new(4097)
Expect-Failure {Decode-OwnedRelayConfig $bad $configPin} 'configuration length'
$bad=[byte[]]::new(0)
Expect-Failure {Decode-OwnedRelayConfig $bad $configPin} 'configuration length'
$state.relay=$true;$state.relay_policy='public'
Expect-Failure {Check-ReceiverStatus $state $true 'custom'} 'Actual receiver relay policy differs'
$state.relay_policy='custom'
Check-ReceiverStatus $state $true 'custom';$passed++
$observation=Partial-Observation $state $name $pin $len $true 'custom'
Require ($observation.relay_bytes -eq 100 -and $observation.snapshot -ceq 'active') 'Custom policy partial observation mismatch';$passed++
Expect-Failure {Check-ReceiverStatus $state $true 'public'} 'Actual receiver relay policy differs'
# Also exercise the actual local read and digest binding without network.
$temp=Join-Path ([IO.Path]::GetTempPath()) ('burncloud-config-controls-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $file=Join-Path $temp 'relay-config.txt'
    [IO.File]::WriteAllBytes($file,$raw)
    Require ((Read-OwnedRelayConfig $file $configPin) -ceq [Text.Encoding]::ASCII.GetString($raw)) 'File config bytes differ';$passed++
    [IO.File]::WriteAllBytes($file,[Text.Encoding]::ASCII.GetBytes('https://different.example.test/'))
    Expect-Failure {Read-OwnedRelayConfig $file $configPin} 'SHA-256 mismatch'
} finally { Remove-Item -LiteralPath $temp -Recurse -Force }
# Actual new-runtime phase metrics are optional for old clients but strictly
# typed and ordered when present. A first payload read is NOT verified bytes.
Require ($null -eq (Phase-Observation $partial 600 2)) 'Legacy runtime fabricated phase metrics';$passed++
$phases=[pscustomobject]@{observed_elapsed_ms=2000L;verified_table_sources=2L;first_handshake_ms=10L;
    first_verified_table_ms=20L;cache_scan_complete_ms=30L;first_peer_payload_ms=40L;first_verified_peer_piece_ms=100L;private_identity='private-phase-fixture'}
$partial | Add-Member -NotePropertyName phases -NotePropertyValue $phases
$rt=Phase-Observation $partial 600 2
Require ($rt.first_peer_payload_ms -eq 40 -and $rt.first_verified_peer_piece_ms -eq 100) 'Expected exact phase times'
Require (($rt | ConvertTo-Json -Compress) -notmatch 'private-phase-fixture') 'Private phase field leaked';$passed++
$phases.verified_table_sources=1L
Expect-Failure {Phase-Observation $partial 600 2} 'Invalid phase source accounting'
$phases.verified_table_sources=2L;$phases.first_handshake_ms=21L
Expect-Failure {Phase-Observation $partial 600 2} 'Phase timing sequence mismatch'
$phases.first_handshake_ms=10L;$phases.first_peer_payload_ms=3000L
Expect-Failure {Phase-Observation $partial 600 2} 'Phase time exceeds sampled elapsed'
$phases.first_peer_payload_ms=40L;$phases.first_verified_peer_piece_ms=$null
Expect-Failure {Phase-Observation $partial 600 2} 'Verified piece phase/byte mismatch'
$rt=Phase-Observation $partial 0 0
Require ($rt.first_peer_payload_ms -eq 40 -and $null -eq $rt.first_verified_peer_piece_ms) 'Unverified payload misclassified';$passed++
$phases.first_verified_peer_piece_ms=100L
Expect-Failure {Phase-Observation $partial 0 0} 'Verified piece phase/byte mismatch'
$phases.first_verified_peer_piece_ms=$null
$rawObservation=[pscustomobject]@{raw_body_bytes=200L;last_payload_ms=1800L;active_piece_requests=1L;peak_piece_requests=2L;peak_piece_requests_per_source=1L;body_deadlines=1L;private_identity='private-raw-fixture'}
$phases | Add-Member -NotePropertyName peer_payload_observation -NotePropertyValue $rawObservation
$rt=Phase-Observation $partial 0 0
Require ($rt.peer_payload_observation.raw_body_bytes -eq 200 -and $rt.peer_payload_observation.body_deadlines -eq 1) 'Raw bytes with zero verified bytes must remain distinct'
Require (($rt | ConvertTo-Json -Depth 4 -Compress) -notmatch 'private-raw-fixture') 'Raw private field leaked';$passed++
$rawObservation.last_payload_ms=3000L
Expect-Failure {Phase-Observation $partial 0 0} 'Raw payload timing mismatch'
$rawObservation.last_payload_ms=1800L;$rawObservation.peak_piece_requests_per_source=3L
Expect-Failure {Phase-Observation $partial 0 0} 'Invalid peer payload observation accounting'
$rawObservation.peak_piece_requests_per_source=1L;$rawObservation.raw_body_bytes=0L
Expect-Failure {Phase-Observation $partial 0 0} 'Raw payload timing mismatch'
$rawObservation.raw_body_bytes=200L;$phases.first_verified_peer_piece_ms=100L
Expect-Failure {Phase-Observation $partial 600 2} 'Invalid peer payload observation accounting'
# Anonymized scheduler recovery is separate from raw body or verified bytes.
$recoverTransport=[ordered]@{peers=@([ordered]@{attempt=3L},[ordered]@{attempt=7L})}
$recoveryRow=[pscustomobject]@{attempt=3L;failures=7L;recoverable_failures=6L;body_deadlines=2L;nonrecoverable_failures=1L;
    consecutive_interruptions=3L;lifetime_interruptions=5L;last_disposition='already_retired';
    retired_reason='retired_consecutive_budget';private_identity='private-recovery-fixture'}
$recoveryRaw=[pscustomobject]@{schema=1L;sources=@($recoveryRow);private_raw_error='private-recovery-fixture'}
$rr=Recovery-Observation $recoveryRaw $recoverTransport 9L
Require ($rr.sources.Count -eq 1 -and $rr.sources[0].retired_reason -ceq 'retired_consecutive_budget' -and
    $rr.sources[0].body_deadlines -eq 2 -and ($rr|ConvertTo-Json -Compress -Depth 6) -notmatch 'private-recovery-fixture') 'Peer recovery evidence incorrect or sensitive field leaked';$passed++
$recoveryRow.attempt=8L
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Invalid peer recovery ordinal'
$recoveryRow.attempt=3L;$recoveryRaw.sources=@($recoveryRow,$recoveryRow)
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 14L} 'Invalid peer recovery ordinal'
$recoveryRaw.sources=@($recoveryRow);$recoveryRow.body_deadlines=7L
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Peer recovery counters do not reconcile'
$recoveryRow.body_deadlines=2L;$recoveryRow.last_disposition='private-recovery-fixture'
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Invalid peer recovery disposition'
$recoveryRow.last_disposition='already_retired';$recoveryRow.retired_reason=$null
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Retired peer lacks first retirement reason'
$recoveryRow.retired_reason='retired_consecutive_budget';$recoveryRow.consecutive_interruptions=2L
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Consecutive retry budget not exhausted'
$recoveryRow.consecutive_interruptions=3L
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 6L} 'Peer recovery failures exceed scheduler retry count'
$recoveryRow.retired_reason='retired_lifetime_budget';$recoveryRow.last_disposition='retired_lifetime_budget'
Expect-Failure {Recovery-Observation $recoveryRaw $recoverTransport 9L} 'Lifetime retry budget not exhausted'
$recoveryRaw.sources=@()
$rr=Recovery-Observation $recoveryRaw $recoverTransport 0L
Require ($rr.sources.Count -eq 0) 'Empty recovery observation failed';$passed++
Write-Output "Native pinned model receipt parser and synthetic controls: $passed passed; no model/network/GPU."

# Redacted live WAN observation controls: no measurement becomes verified bytes.
$state | Add-Member -NotePropertyName network_observation -NotePropertyValue ([pscustomobject]@{report_status='available';bound_ipv4=$true;bound_ipv6=$true;udp_ipv4_roundtrip=$false;udp_ipv6_roundtrip=$true;global_ipv4_observed=$false;global_ipv6_observed=$true;preferred_relay_observed=$true;mapping_varies_ipv4=$null;mapping_varies_ipv6=$false;https_relay_min_ms=200L;qad_ipv4_min_ms=$null;qad_ipv6_min_ms=180L;relay_url='private-example'})
$net=Network-Observation $state
Require ($net.report_status -ceq 'available' -and $net.udp_ipv6_roundtrip -and -not $net.Contains('relay_url')) 'Network observation redaction failed';$passed++
$state.network_observation.udp_ipv4_roundtrip='private-value'
Expect-Failure {Network-Observation $state} 'Invalid network observation boolean'
$state.network_observation.udp_ipv4_roundtrip=$false
$selected=[pscustomobject]@{kind='relay';rtt_ms=210L;cwnd_bytes=100000L;mtu_bytes=1200L;congestion_events=5L;sent_packets=100L;lost_packets=4L;quic_rx_bytes=2000L;quic_tx_bytes=100L;bandwidth_estimate_bps=$null;address='private-example'}
$sample=[pscustomobject]@{direct_ipv4_paths=0L;direct_ipv6_paths=0L;relay_paths=1L;connection_quic_rx_bytes=2000L;connection_quic_tx_bytes=100L;connection_sent_packets=100L;connection_lost_packets=4L;selected=$selected}
$transport=[pscustomobject]@{dial_attempts=2L;dial_failures=1L;table_failures=0L;peers=@([pscustomobject]@{attempt=0L;fresh=$true;sample_elapsed_ms=500L;observation=$sample;secret='private-example'})}
$t=Transport-Observation $transport 1000L
Require ($t.peers[0].observation.selected.kind -ceq 'relay' -and -not $t.peers[0].Contains('secret') -and -not $t.peers[0].observation.selected.Contains('address')) 'Transport observation redaction failed';$passed++
Require (-not $t.peers[0].observation.selected.Contains('relay_endpoint_slot')) 'Legacy observation invented a slot';$passed++
Require (-not $t.peers[0].observation.Contains('reconnect')) 'Legacy observation invented redial metrics';$passed++
Require (-not $t.Contains('table_retries')) 'Legacy observation invented table retries';$passed++
$transport.table_failures=2L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid discovery accounting'
$transport | Add-Member -NotePropertyName table_retries -NotePropertyValue 1L
$t=Transport-Observation $transport 1000L
Require ($t.table_retries -eq 1L -and $t.table_failures -eq 2L -and $t.dial_attempts -eq 2L) 'Table retry observation was lost';$passed++
$transport.table_retries=2L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid discovery accounting'
$transport.table_retries=1L;$transport.table_failures=0L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid discovery accounting'
$transport.table_failures=3L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid discovery accounting'
$transport.table_failures=2L;$transport.table_retries='1'
Expect-Failure {Transport-Observation $transport 1000L} 'Expected integer metric'
$transport.table_failures=0L;$transport.PSObject.Properties.Remove('table_retries')
$sample | Add-Member -NotePropertyName reconnect -NotePropertyValue ([pscustomobject]@{connection_generation=1L;attempts=3L;successes=1L;failures=1L;incomplete=1L;closed=$false;private_error='private-example'})
$t=Transport-Observation $transport 1000L
Require ($t.peers[0].observation.reconnect.connection_generation -eq 1L -and $t.peers[0].observation.reconnect.attempts -eq 3L -and
    -not $t.peers[0].observation.reconnect.Contains('private_error')) 'Reconnect observation leaked or lost counters';$passed++
$sample.reconnect.incomplete=2L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid reconnect accounting'
$sample.reconnect.incomplete=1L;$sample.reconnect.connection_generation=2L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid reconnect accounting'
$sample.reconnect.connection_generation=1L;$sample.reconnect.closed='private-example'
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid reconnect observation'
$sample.reconnect.closed=$false
$selected | Add-Member -NotePropertyName relay_endpoint_slot -NotePropertyValue 3L
$t=Transport-Observation $transport 1000L
Require ($t.peers[0].observation.selected.relay_endpoint_slot -eq 3L -and -not $t.peers[0].observation.selected.Contains('address')) 'Anonymous relay slot mismatch';$passed++
$selected.relay_endpoint_slot=64L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid anonymous relay endpoint slot'
$selected.relay_endpoint_slot='private-example'
Expect-Failure {Transport-Observation $transport 1000L} 'Expected integer metric'
$selected.relay_endpoint_slot=3L;$selected.kind='direct_ipv4'
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid anonymous relay endpoint slot'
$selected.kind='relay';$selected.relay_endpoint_slot=$null
$t=Transport-Observation $transport 1000L
Require (-not $t.peers[0].observation.selected.Contains('relay_endpoint_slot')) 'Unknown slot was invented';$passed++
$selected.kind='private-example'
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid sampled path kind'
$selected.kind='relay'
$transport.peers[0].sample_elapsed_ms=1001L
Expect-Failure {Transport-Observation $transport 1000L} 'Invalid transport sample time'
# Verify full samples retain raw and receiver-side counters without copying
# private transport fields, and never present a stale path as current.
$transport.peers[0].sample_elapsed_ms=500L
$rawObservation.raw_body_bytes=700L
$phases | Add-Member -NotePropertyName transport_observation -NotePropertyValue $transport
# New recovery rows bind to the same published retry-count frame and the
# transport's anonymous attempt ordinal; no verified-byte change.
$previousRetries=$partial.retries
$partial.retries=1L
$phases | Add-Member -NotePropertyName peer_recovery_observation -NotePropertyValue ([pscustomobject]@{
    schema=1L;sources=@([pscustomobject]@{attempt=0L;failures=1L;recoverable_failures=1L;body_deadlines=1L;
        nonrecoverable_failures=0L;consecutive_interruptions=0L;lifetime_interruptions=1L;
        last_disposition='serial_recovery_started';retired_reason=$null;ticket='private-recovery-fixture'})})
$transport.table_failures=1L
$transport | Add-Member -NotePropertyName table_retries -NotePropertyValue 1L
$transport.dial_failures=0L
$partial.retries=0L
Expect-Failure {Phase-Observation $partial 600 2} 'Table retries exceed transfer retry count'
$partial.retries=1L
Expect-Failure {Phase-Observation $partial 600 2} 'Peer recovery failures exceed scheduler retry count'
$partial.retries=2L
$transport.table_failures=2L
Expect-Failure {Phase-Observation $partial 600 2} 'Invalid verified table accounting'
$transport.table_failures=1L
$phaseWithTableRetry=Phase-Observation $partial 600 2
Require ($phaseWithTableRetry.transport_observation.table_retries -eq 1L -and
    $phaseWithTableRetry.peer_recovery_observation.sources[0].failures -eq 1L) 'Separate table and piece recovery accounting failed';$passed++
$transport.table_failures=0L;$transport.PSObject.Properties.Remove('table_retries');$transport.dial_failures=1L;$partial.retries=1L
$phaseWithRecovery=Phase-Observation $partial 600 2
Require ($phaseWithRecovery.peer_recovery_observation.sources[0].lifetime_interruptions -eq 1L -and
    $phaseWithRecovery.peer_payload_observation.raw_body_bytes -eq 700L -and
    ($phaseWithRecovery|ConvertTo-Json -Depth 8 -Compress) -notmatch 'private-recovery-fixture') 'Phase recovery propagation failed';$passed++
$recoveryTrace=Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 2000L $null
Require ($recoveryTrace.receiver_recovery.sources[0].lifetime_interruptions -eq 1L -and
    $recoveryTrace.receiver_recovery.sources[0].recoverable_failures -eq 1L -and
    ($recoveryTrace|ConvertTo-Json -Depth 8 -Compress) -notmatch 'private-recovery-fixture') 'Full trace lost or leaked recovery diagnostics';$passed++
$partial.retries=$previousRetries
$phases.PSObject.Properties.Remove('peer_recovery_observation')
$traced=Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 2000L $null
Require ($traced.raw_body_bytes -eq 700L -and $traced.peer_bytes -eq 600L -and $traced.active_piece_requests -eq 1L -and
    $traced.receiver_transport.Count -eq 1 -and $traced.receiver_transport[0].receiver_cwnd_bytes -eq 100000L -and
    $traced.receiver_reconnect.Count -eq 1 -and $traced.receiver_reconnect[0].reconnect.attempts -eq 3L -and
    (($traced | ConvertTo-Json -Compress -Depth 8) -notmatch 'private-example|private-phase-fixture|private-raw-fixture')) 'Full transport trace leaked or misclassified diagnostics';$passed++
$transport.peers[0].fresh=$false
$stale=Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 32000L $traced
Require ($stale.receiver_transport.Count -eq 0 -and $stale.receiver_reconnect.Count -eq 0 -and $stale.interval_goodput_bps -eq 0L) 'Stale receiver path treated as current';$passed++
# The contribution row order is unrelated to dial order. Anonymous dial
# ordinals must match known transport observations and stay cumulative.
Require (-not $traced.source_attempts_available -and $traced.source_attempts.Count -eq 0) 'Legacy source invented transport attribution';$passed++
$transport.peers[0].fresh=$true;$transport.dial_failures=0L
$oldPeers=$transport.peers
$transport.peers=@($oldPeers[0], [pscustomobject]@{attempt=1L;fresh=$true;sample_elapsed_ms=500L;observation=$sample;private='private-example'})
$sourceA | Add-Member -NotePropertyName attempt -NotePropertyValue 1L
$sourceB | Add-Member -NotePropertyName attempt -NotePropertyValue 0L
$linked=Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 4000L $null
Require ($linked.source_attempts_available -and $linked.source_attempts.Count -eq 2 -and
    $linked.source_attempts[0].attempt -eq 0L -and $linked.source_attempts[0].verified_bytes -eq 200L -and
    $linked.source_attempts[1].attempt -eq 1L -and $linked.source_attempts[1].verified_bytes -eq 400L -and
    (($linked.source_attempts | ConvertTo-Json -Compress) -notmatch 'private|node_id')) 'Source transport ordinal linkage or redaction failed';$passed++
$sourceB.attempt=1L
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 5000L $linked} 'Invalid verified source attempt'
$sourceB.attempt=0L;$sourceA.attempt=2L
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 5000L $linked} 'Verified source attempt lacks transport observation'
$sourceA.attempt=1L;$sourceB.PSObject.Properties.Remove('attempt')
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 5000L $linked} 'Incomplete verified source attempt attribution'
$sourceB | Add-Member -NotePropertyName attempt -NotePropertyValue 0L
$sourceA.bytes=399L;$sourceA.sampled_route_bytes.direct=299L
$sourceB.bytes=201L;$sourceB.sampled_route_bytes.direct=101L
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 5000L $linked} 'Verified source attempt bytes regressed'
$sourceA.bytes=400L;$sourceA.sampled_route_bytes.direct=300L;$sourceB.bytes=200L;$sourceB.sampled_route_bytes.direct=100L
$sourceA.PSObject.Properties.Remove('attempt');$sourceB.PSObject.Properties.Remove('attempt')
Expect-Failure {Full-Transfer-Sample $state $name $pin $len $true 'custom' $false $false 5000L $linked} 'Verified source attempts disappeared'
$transport.peers=$oldPeers;$transport.dial_failures=1L;$transport.peers[0].fresh=$false
Write-Output "Redacted WAN telemetry synthetic controls including legacy cases: $passed PASS"

$probe=@()
for ($i=0;$i -le 20;$i++) {
    $probe+= [ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=[long]($i*8388608);reused_bytes=67108864L;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@("relay")}
    $probe[-1].relay_bytes=$probe[-1].peer_bytes
}
$good=Probe-Receipt $probe 300
Require ($good.profile -ceq 'Resume' -and $good.network_result -ceq 'pass' -and $good.resume_result -ceq 'pass' -and $good.cache_profile_result -ceq 'pass' -and $good.minimum_reused_bytes -eq 67108864L) 'Warm default strict gate changed';$passed++
$cold=@()
for ($i=0;$i -le 75;$i++) {
    $new=[long]($i*4194304L)
    $cold+= [ordered]@{elapsed_ms=[long]($i*4000);peer_bytes=$new;reused_bytes=0L;origin_bytes=0L;direct_bytes=0L;relay_bytes=$new;unknown_bytes=0L;selected_path_kinds=@('relay')}
}
$clean=Probe-Receipt $cold 300 'Cold'
Require ($clean.result -ceq 'pass' -and $clean.profile -ceq 'Cold' -and $clean.network_result -ceq 'pass' -and $clean.resume_result -ceq 'not-applicable' -and $clean.cache_profile_result -ceq 'pass' -and $clean.verified_goodput_bps -eq 1048576L -and $clean.recent_verified_goodput_bps -eq 1048576L -and $null -eq $clean.minimum_reused_bytes -and $clean.required_cold_reused_bytes -eq 0L) 'Cold fast correct verdict missing';$passed++
$warmMissing=Probe-Receipt $cold 300
Require ($warmMissing.result -ceq 'fail' -and $warmMissing.network_result -ceq 'pass' -and $warmMissing.resume_result -ceq 'fail') 'Warm insufficient cache incorrectly passed';$passed++
$contaminated=Probe-Receipt $probe 300 'Cold'
Require ($contaminated.result -ceq 'fail' -and $contaminated.network_result -ceq 'pass' -and $contaminated.cache_profile_result -ceq 'fail' -and $contaminated.resume_result -ceq 'not-applicable') 'Cold contaminated cache was accepted';$passed++
Expect-Failure {Probe-Receipt $cold 300 'Unknown'} 'Invalid probe profile'
Require ($good.result -ceq 'pass' -and $good.verified_goodput_bps -ge 524288L) 'Useful verified speed must pass';$passed++
Require ($null -eq $good.max_sampled_distinct_relay_endpoints) 'Legacy probe invented endpoint diversity';$passed++
foreach ($sampleRow in $probe) {
    $sampleRow.selected_path_kinds=@('relay','relay')
    $sampleRow['selected_relay_endpoint_slots']=@(3L,3L)
}
$shared=Probe-Receipt $probe 300
Require ($shared.max_sampled_distinct_relay_endpoints -eq 1 -and $shared.result -ceq 'pass') 'Two peers on one observed relay must not count as two endpoints';$passed++
$probe[-1].selected_relay_endpoint_slots=@(3L,7L)
$distinct=Probe-Receipt $probe 300
Require ($distinct.max_sampled_distinct_relay_endpoints -eq 2 -and $distinct.result -ceq 'pass') 'Distinct selected relay endpoint groups not recorded';$passed++
$probe[-1].selected_relay_endpoint_slots=@(3L,64L)
Expect-Failure {Probe-Receipt $probe 300} 'Invalid anonymous relay endpoint slot'
$probe[-1].selected_relay_endpoint_slots=@(3L,7L,8L)
Expect-Failure {Probe-Receipt $probe 300} 'Invalid relay endpoint sample count'
$probe[-1].selected_relay_endpoint_slots=@(3L,7L)
$missing=Probe-Receipt $probe 300 'Resume' $true
Require ($missing.result -ceq 'fail' -and $missing.network_result -ceq 'pass' -and $missing.dual_relay_observation_result -ceq 'fail') 'Legacy missing contribution count falsely proved dual paths';$passed++
foreach ($row in $probe) {$row['contributing_sources']=if ($row.peer_bytes -gt 0L) {2L} else {0L}}
$dual=Probe-Receipt $probe 300 'Resume' $true
Require ($dual.result -ceq 'pass' -and $dual.dual_relay_observation_result -ceq 'pass' -and $dual.final_contributing_sources -eq 2L -and $dual.required_distinct_relay_endpoints -eq 2L) 'Explicit dual endpoint diagnosis failed';$passed++
$probe[-1].selected_relay_endpoint_slots=@(3L,3L)
$oneEndpoint=Probe-Receipt $probe 300 'Resume' $true
Require ($oneEndpoint.result -ceq 'fail' -and $oneEndpoint.network_result -ceq 'pass' -and $oneEndpoint.dual_relay_observation_result -ceq 'fail') 'Shared endpoint incorrectly passed explicit dual gate';$passed++
$probe[-1].selected_relay_endpoint_slots=@(3L,7L)
foreach ($row in $probe) {$row['contributing_sources']=if ($row.peer_bytes -gt 0L) {1L} else {0L}}
$oneSource=Probe-Receipt $probe 300 'Resume' $true
Require ($oneSource.result -ceq 'fail' -and $oneSource.network_result -ceq 'pass' -and $oneSource.dual_relay_observation_result -ceq 'fail') 'One contributing source incorrectly passed explicit dual gate';$passed++
$probe[-1].contributing_sources=33L
Expect-Failure {Probe-Receipt $probe 300 'Resume' $true} 'Invalid sampled contributor count'
foreach ($row in $probe) {$row.Remove('contributing_sources')}
$recentProbe=@()
for ($i=0;$i -le 20;$i++) {
    $v=[long]($i*8388608L)
    $rows=@();$paths=@();$slots=@()
    if ($i -gt 0) {
        $half=[long]($v/2)
        $rows=@([ordered]@{slot=0L;verified_bytes=$half},[ordered]@{slot=1L;verified_bytes=$half})
        $paths=@('relay','relay');$slots=@(3L,7L)
    }
    $recentProbe+=,[ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=$v;reused_bytes=67108864L;origin_bytes=0L;direct_bytes=0L;relay_bytes=$v;unknown_bytes=0L;selected_path_kinds=@($paths);selected_relay_endpoint_slots=@($slots);contributing_sources=$(if ($i -gt 0) {2L} else {0L});source_progress=@($rows)}
}
$recent=Probe-Receipt $recentProbe 300 'Resume' $true
Require ($recent.result -ceq 'pass' -and $recent.recent_dual_progress_observation_result -ceq 'pass' -and
    $recent.recent_source_progress.Count -eq 2 -and $recent.recent_first_window_max_endpoint_groups -eq 2L -and
    $recent.recent_second_window_max_endpoint_groups -eq 2L) 'Sustained recent synthetic source observation failed';$passed++
for ($i=1;$i -le 20;$i++) {
    $r=$recentProbe[$i];$v=$r.peer_bytes
    $r.source_progress=@([ordered]@{slot=0L;verified_bytes=($v-4194304L)},[ordered]@{slot=1L;verified_bytes=4194304L})
    if ($i -gt 1) {$r.selected_path_kinds=@('relay');$r.selected_relay_endpoint_slots=@(3L)}
}
$early=Probe-Receipt $recentProbe 300 'Resume' $true
Require ($early.result -ceq 'pass' -and $early.dual_relay_observation_result -ceq 'pass' -and
    $early.recent_dual_progress_observation_result -ceq 'fail') 'Early-only contributor falsely proved recent dual progress';$passed++
$recentProbe[-1].source_progress[1].verified_bytes=4194303L
Expect-Failure {Probe-Receipt $recentProbe 300 'Resume' $true} 'Anonymous source progress regressed'
$recentProbe[-1].source_progress[1].verified_bytes=4194304L
$recentProbe[-1].source_progress[1].slot=0L
Expect-Failure {Probe-Receipt $recentProbe 300 'Resume' $true} 'Invalid anonymous source progress row'
$recentProbe[-1].source_progress[1].slot=1L
$legacyRecent=Probe-Receipt $probe 300 'Resume'
Require ($legacyRecent.recent_dual_progress_observation_result -ceq 'unavailable') 'Legacy sample invented recent dual progress';$passed++
$slow=@()
for ($i=0;$i -le 20;$i++) {
    $slow+= [ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=[long]($i*700000);reused_bytes=67108864L;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@("relay")}
    $slow[-1].relay_bytes=$slow[-1].peer_bytes
}
$slowWarm=Probe-Receipt $slow 300
Require ($slowWarm.result -ceq 'fail' -and $slowWarm.network_result -ceq 'fail' -and $slowWarm.resume_result -ceq 'pass') 'Warm low-rate condition mislabeled';$passed++
foreach ($sample in $slow) {$sample.reused_bytes=0L}
$slowCold=Probe-Receipt $slow 300 'Cold'
Require ($slowCold.result -ceq 'fail' -and $slowCold.network_result -ceq 'fail' -and $slowCold.resume_result -ceq 'not-applicable' -and $slowCold.cache_profile_result -ceq 'pass') 'Cold low rate condition mislabeled';$passed++
$stalled=@()
for ($i=0;$i -le 20;$i++) {
    $stalled+= [ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=[long]($(if ($i -lt 6) {0} else {$i*8388608}));reused_bytes=67108864L;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@("relay")}
    $stalled[-1].relay_bytes=$stalled[-1].peer_bytes
}
Require ((Probe-Receipt $stalled 300).result -ceq 'fail') 'Long initial stall must not pass even with average speed';$passed++
$front=@()
$pieceCounts=@(0,9,17,25,33,33,34,34,35,35,35,36,36,36,37,37,37,38,38,38,39)
for ($i=0;$i -le 20;$i++) {
    $v=[long]($pieceCounts[$i]*4194304L)
    $front+=[ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=$v;reused_bytes=67108864L;origin_bytes=0L;direct_bytes=0L;relay_bytes=$v;unknown_bytes=0L;selected_path_kinds=@("relay")}
}
$burst=Probe-Receipt $front 300
Require ($burst.verified_goodput_bps -ge 524288L -and $burst.recent_verified_goodput_bps -lt 524288L -and $burst.result -ceq 'fail') 'Front loaded speed must not pass after sustained slowdown';$passed++
$probe[-1].origin_bytes=1L
Expect-Failure {Probe-Receipt $probe 300} 'Invalid monotonic probe accounting'
# Explicit cold long direct mode: no silent long probe, no relay/follow-on,
# and the same 0.5 MiB/s gate for every observed two-minute window.
Check-LongDirectProbe $false $true 'Cold' 300 $false $false 1;$passed++
Check-LongDirectProbe $true $true 'Cold' 900 $false $true 1;$passed++
Check-LongDirectProbe $true $true 'Cold' 900 $false $true 6;$passed++
Expect-Failure {Check-LongDirectProbe $false $true 'Cold' 900 $false $true 1} 'between 300 and 600'
Expect-Failure {Check-LongDirectProbe $true $false 'Cold' 900 $false $true 1} 'Long direct probe requires'
Expect-Failure {Check-LongDirectProbe $true $true 'Resume' 900 $false $true 1} 'Long direct probe requires'
Expect-Failure {Check-LongDirectProbe $true $true 'Cold' 900 $true $true 1} 'Long direct probe requires'
Expect-Failure {Check-LongDirectProbe $true $true 'Cold' 900 $false $false 1} 'Long direct probe requires'
Expect-Failure {Check-LongDirectProbe $true $true 'Cold' 600 $false $true 1} 'Long direct probe requires'
$long=@();$n=0L
for ($i=0;$i -le 90;$i++) {
    if ($i -gt 0) {$n+=8388608L}
    $long+=[ordered]@{elapsed_ms=[long]($i*10000);peer_bytes=$n;reused_bytes=0L;origin_bytes=0L;direct_bytes=$n;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@('direct_ipv4')}
}
$longGood=Probe-Receipt $long 900 'Cold' $false $true
Require ($longGood.result -ceq 'pass' -and $longGood.post_300_coverage_proven -and $longGood.interval_target_ms -eq 10000L -and $longGood.long_window.result -ceq 'pass' -and $longGood.long_window.rolling_windows -gt 40L -and $longGood.long_direct_path_result -ceq 'pass') 'Valid full-duration stable direct probe refused';$passed++
Expect-Failure {Probe-Receipt $long 900 'Cold'} 'Invalid bounded probe'
$oldLong=@();$n=0L
for ($i=0;$i -le 60;$i++) {
    if ($i -gt 0) {$n+=8388608L}
    $oldLong+=[ordered]@{elapsed_ms=[long]($i*15000);peer_bytes=$n;reused_bytes=0L;origin_bytes=0L;direct_bytes=$n;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@('direct_ipv4')}
}
$legacy=Probe-Receipt $oldLong 900 'Cold' $false $true
Require ($legacy.result -ceq 'fail' -and -not $legacy.post_300_coverage_proven -and $legacy.post_300_max_observation_gap_ms -eq 15000L) 'Legacy 15-second probe cadence falsely passed v1.5';$passed++
$badRoute=@($long|ForEach-Object { $x=[ordered]@{};foreach ($k in $_.Keys) {$x[$k]=$_[$k]};$x })
foreach ($row in $badRoute) {$row.relay_bytes=$row.peer_bytes;$row.direct_bytes=0L}
Require ((Probe-Receipt $badRoute 900 'Cold' $false $true).result -ceq 'fail') 'Relay credited as direct long proof';$passed++
$trough=@();$n=0L
for ($i=0;$i -le 90;$i++) {
    if ($i -gt 0) {$n+= $(if ($i -ge 31 -and $i -le 49) {4194304L} else {16777216L})}
    $trough+=[ordered]@{elapsed_ms=[long]($i*10000);peer_bytes=$n;reused_bytes=0L;origin_bytes=0L;direct_bytes=$n;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@('direct_ipv4')}
}
$troughResult=Probe-Receipt $trough 900 'Cold' $false $true
Require ($troughResult.network_result -ceq 'pass' -and $troughResult.long_window.result -ceq 'fail' -and $troughResult.result -ceq 'fail') 'Sustained mid-session trough falsely passed';$passed++
$gappy=@($long|Where-Object {$_.elapsed_ms -lt 450000L -or $_.elapsed_ms -gt 480000L})
$gappyResult=Probe-Receipt $gappy 900 'Cold' $false $true
Require ($gappyResult.result -ceq 'fail' -and -not $gappyResult.long_window.coverage_proven -and $gappyResult.long_window.maximum_observation_gap_ms -gt 30000L) 'Incomplete observation coverage falsely passed';$passed++

# Direct serial experiment is explicit and must be confirmed before any transfer.
Require ((Requested-DirectParallelism $false 1 $true $true $true) -eq 0) 'Omitted tuning changed existing policy';$passed++
foreach($width in @(1,2,6)) {
    Require ((Requested-DirectParallelism $true $width $false $false $false) -eq $width) 'Direct ceiling was altered';$passed++
}
Expect-Failure {Requested-DirectParallelism $true 1 $true $false $false} 'direct-only acquisition'
Expect-Failure {Requested-DirectParallelism $true 1 $false $true $false} 'direct-only acquisition'
Expect-Failure {Requested-DirectParallelism $true 1 $false $false $true} 'direct-only acquisition'
Expect-Failure {Requested-DirectParallelism $true 0 $false $false $false} 'Invalid explicit receiver parallelism'
Expect-Failure {Requested-DirectParallelism $true 7 $false $false $false} 'Invalid explicit receiver parallelism'
$directStatus=[pscustomobject]@{enabled=$true;receive_only=$true;relay=$false;relay_policy='disabled';source_file=$false;uploaded=0L;shares=@();peers=@();network_observation=$null}
Check-ReceiverStatus $directStatus $false 'disabled';$passed++
Expect-Failure {Check-ReceiverStatus $directStatus $false 'disabled' $false $false $false 1} 'Missing actual receiver parallelism'
$directStatus|Add-Member -NotePropertyName parallelism -NotePropertyValue 1L
Check-ReceiverStatus $directStatus $false 'disabled' $false $false $false 1;$passed++
Expect-Failure {Check-ReceiverStatus $directStatus $false 'disabled' $false $false $false 6} 'Actual receiver parallelism differs'
$directStatus.parallelism='1'
Expect-Failure {Check-ReceiverStatus $directStatus $false 'disabled' $false $false $false 1} 'Expected integer metric'
# Force-relay is opt-in and must bind both owner config and actual receiver policy.
Require ((Expected-RelayPolicy $true $true $true $true) -ceq 'custom') 'Force-relay custom policy mismatch';$passed++
Expect-Failure {Expected-RelayPolicy $true $false $false $true} 'RelayOnly requires'
Expect-Failure {Expected-RelayPolicy $false $true $true $true} 'requires explicit Relay'
$forced=[pscustomobject]@{enabled=$true;receive_only=$true;relay=$true;relay_policy='custom';source_file=$false;uploaded=0L;shares=@();peers=@();network_observation=$null}
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true} 'Explicit relay-only mode'
$forced|Add-Member -NotePropertyName relay_only -NotePropertyValue $true
Check-ReceiverStatus $forced $true 'custom' $true;$passed++
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true} 'Missing actual dual-stream limit observation'
$forced|Add-Member -NotePropertyName parallelism -NotePropertyValue 2L
$forced|Add-Member -NotePropertyName download_limit_bps -NotePropertyValue 2097152L
Check-ReceiverStatus $forced $true 'custom' $true $true;$passed++
$forced.parallelism=6L
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true} 'Actual dual-stream limits differ'
Check-ReceiverStatus $forced $true 'custom' $true;$passed++
$forced.parallelism=2L;$forced.download_limit_bps=0L
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true} 'Actual dual-stream limits differ'
$forced.download_limit_bps=2097152L
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true $true} 'authorization is not confirmed'
$forced|Add-Member -NotePropertyName relay_auth_configured -NotePropertyValue $false
Check-ReceiverStatus $forced $true 'custom' $true $true $false;$passed++
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true $true} 'authorization is not confirmed'
$forced.relay_auth_configured=$true
Check-ReceiverStatus $forced $true 'custom' $true $true $true;$passed++
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true $false} 'Unexpected owner relay authorization'
$forced.relay_auth_configured='true'
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true $true $true} 'authorization is not confirmed'
$forced.relay_auth_configured=$false
Expect-Failure {Resolve-OwnerRelayAuthPath 'relative.json' 'custom'} 'absolute local file'
Expect-Failure {Resolve-OwnerRelayAuthPath 'C:\synthetic.json' 'public'} 'explicit custom policy'

Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $false} 'Unexpected relay-only mode'
$goodRoute=[ordered]@{peer_bytes=600L;origin_bytes=0L;direct_bytes=0L;relay_bytes=600L;unknown_bytes=0L}
Expect-Failure {Check-ForcedRoute $goodRoute $forced $true} 'no direct IP socket observation'
$forced.network_observation=[pscustomobject]@{report_status='pending';bound_ipv4=$false;bound_ipv6=$false}
Check-ReceiverStatus $forced $true 'custom' $true;Check-ForcedRoute $goodRoute $forced $true;$passed++
$forced.network_observation.bound_ipv4=$true
Expect-Failure {Check-ReceiverStatus $forced $true 'custom' $true} 'bound a direct IP socket'
$forced.network_observation.bound_ipv4=$false
$goodRoute.direct_bytes=1L;$goodRoute.relay_bytes=599L
Expect-Failure {Check-ForcedRoute $goodRoute $forced $true} 'non-relay or unknown'
$goodRoute.direct_bytes=0L;$goodRoute.unknown_bytes=1L
Expect-Failure {Check-ForcedRoute $goodRoute $forced $true} 'non-relay or unknown'
$goodRoute.unknown_bytes=0L;$goodRoute.relay_bytes=600L;$goodRoute.origin_bytes=1L
Expect-Failure {Check-ForcedRoute $goodRoute $forced $true} 'non-relay or unknown'
Write-Output "Bounded cross-border probe controls: $passed PASS total"

