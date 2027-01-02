# Parser and synthetic negative tests only. This does not run GPU inference,
# touch a remote device, download engines or authorize a physical GPU result.
param([switch]$CrossCheckWithPython)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot 'test-native-official-cuda-pilot.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($pilot,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw ($errors | Out-String) }
# Load only the known top-level functions from our own test script; never run
# its Windows/physical entry point. Substitute read-only synthetic observations.
$wanted=@('Require','Requires-PinnedCudaMembers','Exact-File','Device','Format-NodeApiFailure','Json-Api','Canonical-ChildPath','Classify-Child','Children','GpuMemory','Model-Placement','Vulkan-Identity','Probe-CudaStartup','Check-EmbeddingResult','P95','Check-ContinuousWindow','Get-DurabilityRequestBudget','Initialize-DurabilityGuard','Parse-DurabilityThermal','New-D20BaselineThermalRecord','Write-DurabilityCheckpoint','Check-Resident','Check-DurabilityDevice','Run-GpuEndurance','New-FixedProductRequest','Check-FixedProductAnswer','Shared-Integer','Shared-Counters','Shared-Usage','Shared-ObservedTerminal','Shared-Delta','Shared-Same','Shared-FixedAnswer','Shared-NoReasoning','Shared-JsonTerminal','Shared-SseTerminal','Shared-Request','Shared-Catalog','Shared-Guard','Shared-CheckBinding','Shared-Hash','Shared-CheckHead','Shared-PhysicalChat','Remove-SharedFixture')
$defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) { throw 'Pilot control function missing' }
. ([ScriptBlock]::Create(($defs | ForEach-Object {$_.Extent.Text}) -join "`n"))
$passes=0
function Expect-Failure([scriptblock]$Block,[string]$Message) {
    $failed=$false
    try { & $Block | Out-Null } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        $failed=$true
    }
    if (-not $failed) {throw "Expected failure did not occur: $Message"}
    $script:passes++
}
$root=Join-Path ([IO.Path]::GetTempPath()) ('burncloud-cuda-controls-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root)|Out-Null
try {
    # Real hash pin checking of a synthetic local file, no model claims.
    $f=Join-Path $root 'synthetic.bin'
    [IO.File]::WriteAllText($f,'synthetic bytes')
    $hash=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
    Require ((Exact-File $f $hash) -eq $f) 'Correct synthetic SHA rejected'
    $passes++
    Expect-Failure { Exact-File $f ('0'*64) } 'SHA-256 mismatch'
    Expect-Failure { Exact-File $root $hash } 'regular'
    Require ((Requires-PinnedCudaMembers $false $false 900 'cuda13' 'qwen3-4b-q4km') -and
        (Requires-PinnedCudaMembers $true $false 0 'cuda13' 'qwen3-4b-q4km') -and
        (Requires-PinnedCudaMembers $false $true 86400 'cuda13' 'qwen3-4b-q4km')) 'Fixed CUDA endurance or prior specialist profile omitted member binding';$passes++
    Require (-not (Requires-PinnedCudaMembers $false $false 900 'vulkan' 'qwen3-4b-q4km') -and
        -not (Requires-PinnedCudaMembers $false $false 900 'cuda13' 'small-chat') -and
        -not (Requires-PinnedCudaMembers $false $false 0 'cuda13' 'qwen3-4b-q4km')) 'Unexpected CUDA binding change for unrelated pilot';$passes++
    $script:base='https://not-local.invalid';$script:http=$null
    Expect-Failure { Json-Api '/api/runtime' } 'loopback'
    $script:base='http://127.0.0.1:12345'
    Expect-Failure { Json-Api '/arbitrary' } 'API path'
    Require ((Get-DurabilityRequestBudget 12 0) -eq 10000 -and (Get-DurabilityRequestBudget 23 0) -eq 2000) 'Thermal-bounded request budget mismatch';$passes++
    Expect-Failure {Get-DurabilityRequestBudget 25 0} 'thermal observation too old'
    Expect-Failure {Get-DurabilityRequestBudget 1 2} 'monotonic timing'
    Expect-Failure {Get-DurabilityRequestBudget ([double]::NaN) 0} 'monotonic timing'
    # A real .NET loopback HTTP operation that receives no response, without
    # launching a server/device or relying on the 180-second generic timeout.
    Add-Type -AssemblyName System.Net.Http
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start()
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $script:http=New-Object System.Net.Http.HttpClient($handler)
    $script:http.Timeout=[TimeSpan]::FromSeconds(180)
    $script:base='http://127.0.0.1:'+$listener.LocalEndpoint.Port
    try {
        foreach ($method in @('get','post')) {
            $watch=[Diagnostics.Stopwatch]::StartNew()
            if ($method -eq 'get') { Expect-Failure {Json-Api '/api/runtime' -DeadlineMilliseconds 250} 'bounded request deadline' }
            else { Expect-Failure {Json-Api '/api/generate' @{model='fixture'} -DeadlineMilliseconds 250} 'bounded request deadline' }
            $watch.Stop()
            Require ($watch.Elapsed.TotalMilliseconds -ge 100 -and $watch.Elapsed.TotalMilliseconds -lt 5000) 'Bounded HTTP cancellation was not observed';$passes++
        }
    } finally { $script:http.Dispose();$listener.Stop();$script:http=$null;$script:base='http://127.0.0.1:12345' }


    # Independent managed observer tests; no GPU, no real sensor invocation.
    Initialize-DurabilityGuard
    $stopFixture=Join-Path $root 'stop-marker';[IO.Directory]::CreateDirectory($stopFixture)|Out-Null
    $stopFile=Join-Path $stopFixture 'stop-durability.request'
    Require (-not [BurnCloudPilot.ThermalGuard]::HasStopMarker($stopFile)) 'Absent exact stop marker must not cancel';$passes++
    [IO.File]::WriteAllText($stopFile,'')
    Require ([BurnCloudPilot.ThermalGuard]::HasStopMarker($stopFile)) 'Explicit owner stop marker not observed';$passes++
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::HasStopMarker((Join-Path $root 'not-an-owner-marker'))} 'stop marker directory unavailable'
    foreach ($reason in @('thermal-limit','sensor-unavailable','owner-stop','sensor-gap')) {
        $control=[BurnCloudPilot.ThermalGuardControl]::new($null,50,350)
        try {
            Require ($control.Guard.WaitReady(1500)) 'Synthetic independent watchdog not ready'
            $watch=[Diagnostics.Stopwatch]::StartNew()
            switch ($reason) {
                'thermal-limit' {$control.Temperature=80}
                'sensor-unavailable' {$control.FailRead=$true}
                'owner-stop' {$control.OwnerStop=$true}
                'sensor-gap' {$control.DelayMs=1200}
            }
            Require ($control.Guard.Token.WaitHandle.WaitOne(2500)) 'Independent watchdog did not cancel'
            $watch.Stop()
            $observation=$control.Guard.Snapshot()
            Require ($observation.tripped -and $observation.reason -ceq $reason -and $observation.termination_succeeded -and $control.Stops -eq 1) 'Independent watchdog trip evidence mismatch'
            if ($reason -eq 'sensor-gap') {Require ($watch.ElapsedMilliseconds -lt 1100) 'Stale timer waited for blocked sensor call'}
            Require ($control.Guard.Finish(4000)) 'Synthetic independent monitor did not stop'
            $passes++
        } finally {$control.Dispose()}
    }
    $control=[BurnCloudPilot.ThermalGuardControl]::new($null,50,350)
    try {
        Require ($control.Guard.WaitReady(1500) -and $control.Guard.Finish(4000)) 'Normal observer did not finish'
        $watch=$control.Guard.Snapshot()
        Require ($watch.stopped -and -not $watch.tripped -and $watch.reason -ceq 'none' -and $watch.samples -gt 0 -and $control.Stops -eq 0) 'Normal observer incorrectly tripped';$passes++
    } finally {$control.Dispose()}
    # Actual loopback HTTP blocked while the independent sensor trips.
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start()
    $handler=New-Object System.Net.Http.HttpClientHandler;$handler.UseProxy=$false
    $script:http=New-Object System.Net.Http.HttpClient($handler)
    $script:http.Timeout=[TimeSpan]::FromSeconds(180)
    $script:base='http://127.0.0.1:'+$listener.LocalEndpoint.Port
    $control=[BurnCloudPilot.ThermalGuardControl]::new($null,250,1500)
    $script:durabilityWatchdog=$control.Guard
    try {
        Require ($control.Guard.WaitReady(1500)) 'Synthetic linked cancellation monitor not ready'
        $control.Temperature=81
        $clock=[Diagnostics.Stopwatch]::StartNew()
        Expect-Failure {Json-Api '/api/runtime'} 'Independent durability watchdog stopped the owned workload'
        $clock.Stop()
        Require ($clock.ElapsedMilliseconds -ge 100 -and $clock.ElapsedMilliseconds -lt 4000 -and $control.Stops -eq 1) 'Independent watchdog did not cancel blocked HTTP';$passes++
    } finally {
        $script:durabilityWatchdog=$null;$control.Dispose();$script:http.Dispose();$listener.Stop();$script:http=$null;$script:base='http://127.0.0.1:12345'
    }
    # Native-only real containment regression. Both processes are fresh
    # synthetic sleepers; no real device process is touched or identified.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $ownedRoot=Join-Path $root 'job-containment';[IO.Directory]::CreateDirectory($ownedRoot)|Out-Null
        $hostExe=(Get-Process -Id $PID -ErrorAction Stop).Path
        $other=$null;$owned=$null;$ownedChild=$null;$control=$null;$job=$null
        try {
            $other=Start-Process -FilePath $hostExe -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"' -PassThru -NoNewWindow
            $job=New-Object BurnCloudPilot.DurabilityJob
            $argsText='-NoProfile -NonInteractive -Command "$child=Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList ''-NoProfile -NonInteractive -Command Start-Sleep -Seconds 60'' -PassThru; Write-Output (''owned-child:''+$child.Id); Start-Sleep -Seconds 60"'
            $owned=$job.StartOwned($hostExe,$argsText,$ownedRoot,(Join-Path $ownedRoot 'stdout.log'),(Join-Path $ownedRoot 'stderr.log'))
            $deadline=[Diagnostics.Stopwatch]::StartNew()
            do {
                $stream=[IO.File]::Open((Join-Path $ownedRoot 'stdout.log'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                $reader=New-Object IO.StreamReader($stream)
                try { $line=$reader.ReadToEnd() } finally { $reader.Dispose();$stream.Dispose() }
                if ($line -match 'owned-child:([1-9][0-9]{0,9})') {
                    $ownedChild=Get-Process -Id ([int]$Matches[1]) -ErrorAction Stop
                    break
                }
                Start-Sleep -Milliseconds 100
            } while ($deadline.ElapsedMilliseconds -lt 10000)
            Require ($null -ne $ownedChild -and $job.ActiveProcesses -ge 2 -and $job.Contains($owned) -and $job.Contains($ownedChild) -and -not $job.Contains($other)) 'Private job did not contain exact root/child only'
            Require (-not $other.HasExited -and -not $owned.HasExited) 'Synthetic containment root/sentinel exited prematurely'
            Expect-Failure {$job.StartOwned($hostExe,'-NoProfile',$ownedRoot,(Join-Path $ownedRoot 'extra-out.log'),(Join-Path $ownedRoot 'extra-err.log'))} 'Job already has a root process'
            $control=[BurnCloudPilot.ThermalGuardControl]::new($job,50,350)
            Require ($control.Guard.WaitReady(1500)) 'Synthetic job watchdog not ready'
            $control.FailRead=$true
            Require ($control.Guard.Token.WaitHandle.WaitOne(2500)) 'Synthetic owned-job watchdog did not cancel'
            Require ($control.Guard.Snapshot().termination_succeeded -and $job.TerminateAndWait(5000) -and $owned.WaitForExit(5000) -and $ownedChild.WaitForExit(5000) -and $job.ActiveProcesses -eq 0 -and -not $other.HasExited) 'Owned job termination did not stop root/child or touched unrelated sentinel';$passes++
        } finally {
            if ($null -ne $control) {$control.Dispose()}
            if ($null -ne $job) {$job.Dispose()}
            if ($null -ne $owned) {$owned.Dispose()}
            if ($null -ne $ownedChild) {$ownedChild.Dispose()}
            if ($null -ne $other) {if (-not $other.HasExited) {$other.Kill();$null=$other.WaitForExit(5000)};$other.Dispose()}
        }
        $closeRoot=Join-Path $root 'job-close';[IO.Directory]::CreateDirectory($closeRoot)|Out-Null
        $job=New-Object BurnCloudPilot.DurabilityJob;$owned=$null
        try {
            $owned=$job.StartOwned($hostExe,'-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"',$closeRoot,(Join-Path $closeRoot 'stdout.log'),(Join-Path $closeRoot 'stderr.log'))
            Require ($job.Contains($owned)) 'Close-on-handle test membership failed'
        } finally {$job.Dispose()}
        try {Require ($null -ne $owned -and $owned.WaitForExit(5000)) 'Closing only the private job handle did not stop owned process';$passes++}
        finally {if ($null -ne $owned) {$owned.Dispose()}}
    }
    # Exact synthetic Worker terminal/owner evidence; no GPU or network.
    $alias='cuda-pilot-chat:latest'
    $usage='{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14,"prompt_tokens_details":{"cached_tokens":0,"audio_tokens":0},"completion_tokens_details":{"reasoning_tokens":0,"audio_tokens":0,"accepted_prediction_tokens":0,"rejected_prediction_tokens":0}}'
    $observation='{"schema":1,"contract":"fixed-qwen-visible-text-v1","sampled_output_tokens":4,"visible_output_tokens":3,"engine_stop_type":"eos"}'
    $consent='{"shared_usage_observation":{"schema":1,"available":true,"reset_on_restart":true,"scope":"process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment","chat":{"completed_jobs":0,"input_tokens":0,"output_tokens":0},"embedding":{"completed_jobs":0,"input_tokens":0}}}'
    $full=('{"model":"'+$alias+'","choices":[{"finish_reason":"stop","message":{"content":"synthetic text"}}],"usage":'+$usage+',"burncloud_token_observation":'+$observation+'}')|ConvertFrom-Json
    $u=Shared-JsonTerminal $full $alias
    Require ($u.input -eq 11 -and $u.output -eq 3 -and $u.total -eq 14 -and $u.sampled_output -eq 4 -and $u.engine_stop_type -ceq 'eos') 'Shared JSON terminal values not exact';$passes++
    $full.burncloud_token_observation.visible_output_tokens=4
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Fixed Qwen sampled/visible or stop'
    $full.burncloud_token_observation.visible_output_tokens=3;$full.burncloud_token_observation.engine_stop_type='limit'
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Fixed Qwen sampled/visible or stop'
    $full.burncloud_token_observation.engine_stop_type='eos';$full.burncloud_token_observation.sampled_output_tokens=0
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Fixed Qwen sampled/visible or stop'
    $full.burncloud_token_observation.sampled_output_tokens=4
    $full.usage.total_tokens=15
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Invalid real Worker terminal token totals'
    $full.usage.total_tokens=14;$full.usage.prompt_tokens='11'
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Invalid small-workload integer counter'
    $full.usage.prompt_tokens=11;$full.usage.prompt_tokens_details.cached_tokens=1
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Nonzero unsupported Worker prompt detail'
    $full.usage.prompt_tokens_details.cached_tokens=0;$full.choices[0].message.content=''
    Expect-Failure {Shared-JsonTerminal $full $alias} 'Missing real Worker JSON completion'
    $frame1='data: {"model":"'+$alias+'","choices":[{"finish_reason":null,"delta":{"role":"assistant","content":""}}]}'
    $frame2='data: {"model":"'+$alias+'","choices":[{"finish_reason":null,"delta":{"content":"synthetic text"}}],"usage":null}'
    $finish='data: {"model":"'+$alias+'","choices":[{"finish_reason":"stop","delta":{}}],"usage":null}'
    $meter='data: {"model":"'+$alias+'","choices":[],"usage":'+$usage+',"burncloud_token_observation":'+$observation+'}'
    $complete=($frame1,$frame2,$finish,$meter,'data: [DONE]' -join "`n`n")+"`n`n"
    $u=Shared-SseTerminal $complete $alias
    Require ($u.input -eq 11 -and $u.output -eq 3 -and $u.total -eq 14 -and $u.sampled_output -eq 4 -and $u.engine_stop_type -ceq 'eos') 'Shared SSE terminal values not exact';$passes++
    Expect-Failure {Shared-SseTerminal ($complete.Replace(',"burncloud_token_observation":'+$observation,'')) $alias} 'Missing or invalid fixed Qwen token observation'
    Expect-Failure {Shared-SseTerminal ($complete.Replace('"sampled_output_tokens":4','"sampled_output_tokens":65')) $alias} 'Fixed Qwen sampled/visible or stop observation mismatch'
    Expect-Failure {Shared-SseTerminal ($complete.Replace('data: [DONE]','')) $alias} 'Incomplete real Worker SSE completion'
    Expect-Failure {Shared-SseTerminal ($complete.Replace($meter,($meter+"`n`n"+$meter))) $alias} 'Duplicate or premature Worker SSE usage'
    Expect-Failure {Shared-SseTerminal ($complete.Replace($finish,'')) $alias} 'Duplicate or premature Worker SSE usage'
    Expect-Failure {Shared-SseTerminal ($complete.Replace($frame2,'')) $alias} 'Incomplete real Worker SSE completion'
    Expect-Failure {Shared-SseTerminal ($complete.Replace($alias,'other:latest')) $alias} 'Worker SSE model mismatch'
    $o=$consent|ConvertFrom-Json
    $before=Shared-Counters $o
    Shared-Same $before $before;$passes++
    $o.shared_usage_observation.chat.completed_jobs=1
    $o.shared_usage_observation.chat.input_tokens=11
    $o.shared_usage_observation.chat.output_tokens=4
    $after=Shared-Counters $o
    Shared-Delta $before $after $u;$passes++
    Expect-Failure {Shared-Same $before $after} 'Non-shared or refused work changed owner counters'
    $o.shared_usage_observation.chat.completed_jobs=2
    Expect-Failure {Shared-Delta $before (Shared-Counters $o) $u} 'Owner counters do not reconcile'
    $o.shared_usage_observation.available=$false
    Expect-Failure {Shared-Counters $o} 'Invalid owner shared usage observation'
    $script:workerBase='https://not-local.invalid'
    Expect-Failure {Shared-Request '/v1/models'} 'Invalid isolated Worker endpoint'
    $script:workerBase=$script:base
    Expect-Failure {Shared-Request '/v1/models'} 'Invalid isolated Worker endpoint'

    # Exercise the actual orchestration with isolated synthetic HTTP and
    # hardware observations. No physical or network result is inferred.
    & {
        $script:report=[ordered]@{}
        function New-SyntheticState { @{ready=$false;revision=0;jobs=0;input=0;output=0;wrong_count=$false;wrong_head=$false;wrong_answer=$false;wrong_gpu=$false;wrong_thermal=$false;calls=0;gpu_checks=0} }
        $state=New-SyntheticState
        $pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
        $profilePin='sha256:'+('b'*64)
        $instance='c'*32
        $wireExpected='cuda-pilot-chat:latest'
        function Json-Api($Path,$Body=$null) {
            if ($Path -ceq '/api/admission') { return [pscustomobject]@{state=[pscustomobject]@{accepted=$state.jobs}} }
            Require ($Path -ceq '/api/worker/consent') 'Unexpected synthetic owner path'
            if ($null -ne $Body) {
                if ($Body.accepting_shared_work) {
                    Require ($Body.expected_owner_guard.instance_id -ceq $instance -and $Body.expected_owner_guard.revision -ceq ([string]$state.revision) -and $Body.expected_owner_guard.model_sha256 -ceq ('sha256:'+$pinValue) -and $Body.cuda_thermal_limit_c -eq 75 -and $Body.lease_seconds -eq 900) 'Synthetic activation missing fresh guarded thermal approval'
                }
                $state.ready=$Body.accepting_shared_work;$state.revision++
            }
            $obj=@{ready=$state.ready;accepting_shared_work=$state.ready;owner_activation_in_progress=$false;model_pin_required=$true;gpu_required=$true;
                   owner_activation_guard=@{schema=1;instance_id=$instance;revision=[string]$state.revision;model_sha256=('sha256:'+$pinValue)};
                   cuda_thermal_admission=@{schema=2;ceiling_c=80;limit_c=if($state.wrong_thermal){76}else{75};state='safe';temperature_c=60};
                   verified_serving_profile=@{profile_sha256=$profilePin;profile=@{full_gpu_offload_observed=$true}};
                   shared_usage_observation=@{schema=1;available=$true;reset_on_restart=$true;scope='process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment';chat=@{completed_jobs=$state.jobs;input_tokens=$state.input;output_tokens=$state.output};embedding=@{completed_jobs=0;input_tokens=0}}}
            $obj|ConvertTo-Json -Depth 8|ConvertFrom-Json
        }
        function Shared-Request($Path,$Body=$null,$Authenticated=$true,$Pin='',$Trace='') {
            $state.calls++
            if ($Path -eq '/api/worker/consent') { return @{status=404;raw='{}'} }
            if (-not $Authenticated) { return @{status=401;raw='{}'} }
            if ($Path -eq '/v1/models') {
                $data=if ($state.ready) {@(@{id=$wireExpected;burncloud_model_sha256=('sha256:'+$pinValue)})} else {@()}
                $bind=if ($state.ready) {@{schema=1;instance_id=$instance;consent_epoch=[string]$state.revision;model_sha256=('sha256:'+$pinValue);serving_profile_sha256=$profilePin;gpu_required=$true;full_gpu_offload_observed=(-not $state.wrong_gpu)}} else {$null}
                $verified=if ($state.ready) {$profilePin}else{$null}
                return @{status=200;raw=(@{ready=$state.ready;burncloud_readiness_schema=1;burncloud_gpu_required=$true;burncloud_model_pin_required=$true;burncloud_readiness_observation=$bind;burncloud_verified_serving_profile_sha256=$verified;data=@($data)}|ConvertTo-Json -Depth 6 -Compress)}
            }
            Require ($Path -eq '/v1/chat/completions' -and $Body.model -eq $wireExpected -and $Body.max_tokens -eq 64 -and $Body.think -eq $false -and $Body.response_format.type -ceq 'json_object') 'Unexpected synthetic request'
            if (-not $state.ready) { return @{status=503;raw='{}'} }
            if ($Pin -cne $pinValue) { return @{status=409;raw='{"error":{"code":"worker_artifact_pin_mismatch"}}'} }
            Require ($Trace -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') 'Synthetic correlated request missing attempt ID'
            $state.jobs++;$state.input+=11;$state.output+=4
            if ($state.wrong_count) { $state.output++ }
            $binding=@{'x-client-request-id'=$Trace;'x-burncloud-model-sha256'=('sha256:'+$pinValue);'x-burncloud-serving-profile-sha256'=$profilePin;'x-burncloud-worker-instance'=$instance;'x-burncloud-worker-consent-epoch'=[string]$state.revision}
            if ($state.wrong_head) { $binding['x-burncloud-worker-consent-epoch']='999' }
            $answer=if($state.wrong_answer){'{"answer":55}'}else{'{"answer":56}'}
            $quoted=ConvertTo-Json -InputObject $answer -Compress
            if ($Body.stream) { return @{status=200;raw=$complete.Replace('"synthetic text"',$quoted);binding=$binding} }
            return @{status=200;raw=('{"model":"'+$wireExpected+'","choices":[{"finish_reason":"stop","message":{"content":'+$quoted+'}}] ,"usage":'+$usage+',"burncloud_token_observation":'+$observation+'}');binding=$binding}
        }
        function Model-Placement($wireExpected,$Pin,$Before) {
            Require ($wireExpected -eq 'cuda-pilot-chat' -and $Pin -ceq $pinValue -and @($Before).Count -eq 0) 'Unexpected synthetic placement'
            @{gpu_layers=37;total_layers=37;process_id=477;gpu_memory=@{source="windows-wddm-process-dedicated";dedicated_bytes=64000000}}
        }
        function Children { 477 }
        function Check-Resident($wireExpected,$Pin,$Layers) { Require ($wireExpected -eq 'cuda-pilot-chat' -and $Pin -ceq $pinValue -and $Layers -eq 37) 'Unexpected synthetic residency';$state.gpu_checks++ }
        function GpuMemory($ProcessId) { Require ($ProcessId -eq 477) 'Unexpected synthetic GPU pid';@{source='windows-wddm-process-dedicated';dedicated_bytes=64000000} }
        function Read-DurabilityThermal($Limit) { Require ($Limit -eq 75) 'Synthetic independent thermal limit mismatch';@{temperature_c=60;power_w=120} }
        $pinValue=$pin
        $e=Shared-PhysicalChat 'cuda-pilot-chat' $pin 75
        Require ($e.result -eq 'pass' -and $e.owner_terminal_counters.jobs -eq 2 -and $e.owner_terminal_counters.input -eq 22 -and $e.owner_terminal_counters.output -eq 8 -and $state.gpu_checks -eq 2 -and -not $state.ready -and $state.calls -ge 9 -and $script:report.shared_worker_phase -eq 'complete' -and $e.authenticated_readiness_heads_match -and $e.fixed_answer_json_sse_pass -and $e.strict_gpu_and_pin_required -and $e.owner_guarded_thermal_limit_c -eq 75 -and $e.observed_temperatures_c.Count -eq 3) 'Synthetic orchestration missed required gates'
        Require ($e.json.usage.fixed_answer -ceq '{"answer":56}' -and $e.sse.usage.fixed_answer -ceq '{"answer":56}' -and $e.json.binding.readiness_sha256 -cmatch '^[0-9a-f]{64}$' -and $e.json.binding.readiness_sha256 -ceq $e.json.binding.response_binding_sha256 -and $e.json.binding.readiness_sha256 -ceq $e.sse.binding.readiness_sha256 -and $e.sse.binding.readiness_sha256 -ceq $e.sse.binding.response_binding_sha256 -and $e.json.binding.request_attempt_sha256 -ceq $e.json.binding.response_attempt_sha256 -and $e.sse.binding.request_attempt_sha256 -ceq $e.sse.binding.response_attempt_sha256 -and $e.json.binding.request_attempt_sha256 -cne $e.sse.binding.request_attempt_sha256) 'Synthetic redacted independent receipt digests differ'
        $script:passes+=2
        if ($CrossCheckWithPython) {
            # Synthetic, isolated test only. Do not publish this fixture,
            # or equate structural consistency with physical attestation.
            $device=@{index=0;name='Synthetic RTX fixture';driver='fixture-driver';compute_capability='8.6';total_mib=12288;used_mib=980}
            $e.placement['model']='cuda-pilot-chat';$e.placement['weight_sha256']=$pin;$e.placement['device']=$device
            $e['unload_proven']=$true;$e['device_baseline_restored']=$true
            $fixture=@{result='pass';scope='native Windows authenticated loopback shared chat on physical GPU; not actual Router, WAN, billing, or release';
                source_sha=('a'*40);binary_sha256=('b'*64);version='0.3.2';shared_worker_only=$true;shared_worker_phase='complete';
                chat_profile='qwen3-4b-q4km';weights=@{chat=$pin};unload_proven=$true;synthetic_fixture_removed=$true;
                engine=@{kind='official-llama.cpp';tag='b13799';backend='cuda13';executable_sha256='3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6';bundle_verified=$true;verified_cuda_members=@(
                    @{name='ggml-cuda.dll';bytes=218930688;sha256='1be63182a925a81e41cd1d42a511ede77665905c23e105f5b99e86519f0be605'},
                    @{name='cudart64_13.dll';bytes=551024;sha256='16ab35d8150b6105b7e49da264d360db4ece090157ad48d226c1dc7254136008'})};
                device_before=$device;device_after=$device;shared_worker=$e;
                start_utc='2027-01-01T00:00:00Z';end_utc='2027-01-01T00:00:30Z'}
            $path=Join-Path $root 'synthetic-shared-control.json'
            [IO.File]::WriteAllText($path,($fixture|ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding($false)))
            $sha=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $check=& python (Join-Path $PSScriptRoot 'verify-native-shared-gpu.py') --report $path --source-sha ('a'*40) --binary-sha256 ('b'*64) --report-sha256 $sha --gpu-name 'Synthetic RTX fixture' --driver 'fixture-driver' --thermal-limit-c 75
            Require ($LASTEXITCODE -eq 0) 'Independent Python verifier refused synthetic exact PowerShell report'
            $result=$check|ConvertFrom-Json
            Require ($result.result -ceq 'receipt-consistent' -and $result.independent_physical_attestation -eq $false -and $result.router_probe_authorization -eq $false -and $result.sampled_output_tokens -eq 8 -and $result.visible_output_tokens -eq 6) 'Independent synthetic receipt boundary differs'
            $script:passes++
        }
        $state=New-SyntheticState;$state.wrong_count=$true
        Expect-Failure {Shared-PhysicalChat 'cuda-pilot-chat' $pin 75} 'Owner counters do not reconcile'
        $state=New-SyntheticState;$state.wrong_head=$true
        Expect-Failure {Shared-PhysicalChat 'cuda-pilot-chat' $pin 75} 'Correlated Worker head differs'
        $state=New-SyntheticState;$state.wrong_answer=$true
        Expect-Failure {Shared-PhysicalChat 'cuda-pilot-chat' $pin 75} 'Fixed shared JSON answer'
        $state=New-SyntheticState;$state.wrong_gpu=$true
        Expect-Failure {Shared-PhysicalChat 'cuda-pilot-chat' $pin 75} 'Worker readiness binding is not fully verified'
        $state=New-SyntheticState;$state.wrong_thermal=$true
        Expect-Failure {Shared-PhysicalChat 'cuda-pilot-chat' $pin 75} 'Owner thermal consent or fresh measurement mismatch'
    }
    # Strict semantic answers and hidden-thinking negatives without a model.
    Shared-FixedAnswer '{"answer":56}' 'stop';$passes++
    foreach ($bad in @('{"answer":55}','{"answer":"56"}','{"answer":56,"answer":56}','<think>x</think>{"answer":56}','{"answer":56} trailing')) {
        Expect-Failure {Shared-FixedAnswer $bad 'stop'} 'Fixed shared JSON answer'
    }
    Expect-Failure {Shared-FixedAnswer '{"answer":56}' 'length'} 'Fixed shared JSON answer'
    Expect-Failure {Shared-NoReasoning ([pscustomobject]@{content='{"answer":56}';reasoning_content='synthetic'})} 'Separate shared thinking present'
    $answerFrame=$frame2.Replace('"synthetic text"','"{\"answer\":56}"')
    $fixedSse=$complete.Replace($frame2,$answerFrame)
    $null=Shared-SseTerminal $fixedSse $alias $true;$passes++
    Expect-Failure {Shared-SseTerminal ($fixedSse.Replace('56','55')) $alias $true} 'Fixed shared JSON answer'
    Expect-Failure {Shared-SseTerminal ($fixedSse.Replace('"delta":{"content"','"delta":{"reasoning_content":"synthetic","content"')) $alias $true} 'Separate shared thinking present'

    # Conflicting modes fail at parameter validation without accessing files.
    $stub=@{Binary='not-a-real-binary';BinarySha256=('a'*64);SourceSha=('b'*40);Chat='no-model';EngineDirectory='no-engine';WorkParent='no-parent';ChatProfile='qwen3-4b-q4km';SharedWorkerOnly=$true}
    Expect-Failure { & $pilot @stub -ProductAnswerOnly } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub -StartupDiagnosticOnly } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub -EnduranceSeconds 60 } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub -Backend vulkan } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub -Embed 'no-embedding' } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub -ArchiveDirectory 'no-archives' } 'SharedWorkerOnly requires'
    Expect-Failure { & $pilot @stub } 'explicit owner-selected SharedThermalLimitC'
    Expect-Failure { & $pilot @stub -SharedThermalLimitC 81 } 'Cannot validate argument'
    # The exact 3080 profile cannot be selected by a report or loosened to 80C.
    $d20stub=@{Binary='not-a-real-binary';BinarySha256=('a'*64);SourceSha=('b'*40);Chat='no-model';Embed='no-embedding';EngineDirectory='no-engine';WorkParent='no-parent';ChatProfile='qwen3-4b-q4km';D20GpuProfile='rtx3080-10gb-62147'}
    Expect-Failure { & $pilot @d20stub -EnduranceSeconds 900 } 'D20 GPU profile requires exact RTX 3080'
    Expect-Failure { & $pilot @d20stub -ExpectedGpuName 'NVIDIA GeForce RTX 3080' -EnduranceSeconds 60 } 'D20 GPU profile requires exact RTX 3080'
    Expect-Failure { & $pilot @d20stub -ExpectedGpuName 'NVIDIA GeForce RTX 3080' -EnduranceSeconds 86400 -DurabilityEvidence -ThermalLimitC 80 } 'requires the owner-selected 75C thermal guard'
    Expect-Failure { & $pilot @d20stub -ExpectedGpuName 'NVIDIA GeForce RTX 3080' -EnduranceSeconds 900 -ArchiveDirectory 'no-archives' } 'D20 GPU profile requires exact RTX 3080'

    # Exercise actual .NET response-header extraction, including duplicates,
    # without a live network connection or real credential.
    Add-Type -AssemblyName System.Net.Http
    $script:workerBase='http://127.0.0.1:23456'
    $script:base='http://127.0.0.1:23457'
    $script:workerFixtureKey='a'*64
    $testTrace='12345678-1234-4abc-8abc-123456789abc'
    function New-SyntheticSharedResponse([string]$Fault) {
        $response=[Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $response.Content=[Net.Http.StringContent]::new('{"ok":true}')
        $headers=@{'x-client-request-id'=$testTrace;'x-burncloud-model-sha256'=('sha256:'+('a'*64));'x-burncloud-serving-profile-sha256'=('sha256:'+('b'*64));'x-burncloud-worker-instance'=('c'*32);'x-burncloud-worker-consent-epoch'='1'}
        foreach ($name in $headers.Keys) {
            if ($Fault -ceq 'missing' -and $name -ceq 'x-burncloud-worker-instance') { continue }
            $response.Headers.Add($name,[string]$headers[$name])
        }
        if ($Fault -ceq 'duplicate') { $response.Headers.Add('x-burncloud-worker-consent-epoch','2') }
        $response
    }
    function Set-SyntheticSharedResponse([string]$Fault) {
        $task=[pscustomobject]@{response=(New-SyntheticSharedResponse $Fault)}
        $task|Add-Member ScriptMethod GetAwaiter {$this}
        $task|Add-Member ScriptMethod GetResult {$this.response}
        $script:http=[pscustomobject]@{task=$task}
        $script:http|Add-Member ScriptMethod SendAsync { param($Request)
            Require ($Request.RequestUri.Host -ceq '127.0.0.1' -and @($Request.Headers.GetValues('x-client-request-id')).Count -eq 1 -and @($Request.Headers.GetValues('x-client-request-id'))[0] -ceq $testTrace -and $Request.Headers.Authorization.Scheme -ceq 'Bearer') 'Synthetic request header not forwarded'
            $this.task
        }
    }
    Set-SyntheticSharedResponse 'none'
    $head=Shared-Request '/v1/chat/completions' @{model='fixture'} $true ('a'*64) $testTrace
    Require ($head.status -eq 200 -and $head.binding.Count -eq 5 -and $head.binding['x-burncloud-worker-consent-epoch'] -ceq '1' -and $head.binding['x-client-request-id'] -ceq $testTrace) 'Actual header collection mismatch';$passes++
    Set-SyntheticSharedResponse 'missing'
    Expect-Failure {Shared-Request '/v1/chat/completions' @{model='fixture'} $true ('a'*64) $testTrace} 'Missing correlated Worker response header'
    Set-SyntheticSharedResponse 'duplicate'
    Expect-Failure {Shared-Request '/v1/chat/completions' @{model='fixture'} $true ('a'*64) $testTrace} 'Duplicate correlated Worker response header'
    $script:workerFixtureKey=$null

    # Only synthetic placeholder files, never an existing credential.
    $fixture=Join-Path $root 'worker-pilot-fixture'
    [IO.Directory]::CreateDirectory($fixture)|Out-Null
    $key=Join-Path $fixture 'worker.key';$marker=Join-Path $fixture 'worker.key.commit';$extra=Join-Path $fixture 'unrelated.txt'
    [IO.File]::WriteAllText($key,'synthetic-placeholder')
    [IO.File]::WriteAllText($marker,'synthetic-marker')
    [IO.File]::WriteAllText($extra,'unrelated')
    Expect-Failure {Remove-SharedFixture $fixture} 'Unexpected synthetic fixture path'
    Require ((Test-Path -LiteralPath $key) -and (Test-Path -LiteralPath $marker) -and (Test-Path -LiteralPath $extra)) 'Fixture cleanup affected unrelated or unchecked files';$passes++
    Remove-Item -LiteralPath $extra
    Remove-SharedFixture $fixture
    Require (-not (Test-Path -LiteralPath $fixture)) 'Synthetic fixture cleanup did not remove owned files';$passes++

    # Keep the actual own Node HTTP failure as bounded, redacted evidence.
    Add-Type -AssemblyName System.Net.Http
    $script:report=[ordered]@{}
    $errorJson='{"error":"GPU execution refused: official model loader did not prove requested GPU offload"}'
    $response=[System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::BadRequest)
    $response.Content=[System.Net.Http.StringContent]::new($errorJson)
    $fakeTask=[pscustomobject]@{response=$response}
    $fakeTask | Add-Member ScriptMethod GetAwaiter { $this }
    $fakeTask | Add-Member ScriptMethod GetResult { $this.response }
    $script:http=[pscustomobject]@{task=$fakeTask}
    $script:http | Add-Member ScriptMethod PostAsync { param($url,$content) $this.task }
    Expect-Failure { Json-Api '/api/generate' @{model='pilot'} } 'HTTP 400 /api/generate: GPU execution refused'
    Require ($script:report.http_failure.http_status -eq 400 -and $script:report.http_failure.api_path -eq '/api/generate' -and $script:report.http_failure.error_message -like '*did not prove requested GPU offload') 'HTTP failure detail missing'
    $passes++
    $example=(@{error=('failed under C:\Users\private\key.txt; bearer '+('a'*64))} | ConvertTo-Json -Compress)
    $detail=Format-NodeApiFailure 500 '/api/generate' $example
    Require ($detail.error_message -notlike '*C:\Users\private*' -and $detail.error_message -notlike ('*'+('a'*64)+'*') -and $detail.error_message -like '*failed under*') 'Private error data was not scrubbed'
    $passes++
    Require ((Format-NodeApiFailure 502 '/api/embed' '<not JSON>').error_message -eq 'Node returned no usable JSON error') 'Raw error body leaked'
    $passes++
    Require ((Format-NodeApiFailure 503 '/api/embed' ('x'*65537)).error_message -eq 'Node error body exceeded diagnostic limit') 'Unbounded diagnostic body accepted'
    $passes++

    $vk=Vulkan-Identity "Available devices:`n  Vulkan0: Synthetic RTX GPU (12288 MiB, 12000 MiB free)`n" 'Synthetic RTX GPU'
    Require ($vk.device -eq 'Vulkan0' -and $vk.total_mib -eq 12288) 'Vulkan identity parsing failed'
    $passes++
    Expect-Failure { Vulkan-Identity "Available devices:`n  Vulkan0: Other GPU (12288 MiB, 12000 MiB free)`n" 'Synthetic RTX GPU' } 'expected physical GPU'
    Expect-Failure { Vulkan-Identity "Available devices:`n  Vulkan0: Synthetic RTX GPU (12288 MiB, 12000 MiB free)`n  Vulkan1: Other GPU (8192 MiB, 100 MiB free)`n" 'Synthetic RTX GPU' } 'ambiguous'
    Expect-Failure { Vulkan-Identity "Available devices:`n  Vulkan0: Synthetic RTX GPU (12288 MiB, 13000 MiB free)`n" 'Synthetic RTX GPU' } 'Invalid Vulkan device memory'

    # Device identity and memory observation must not accept ambiguous devices.
    $script:D20GpuProfile=''
    $script:ExpectedGpuName='Synthetic RTX GPU'
    $script:smi='Fake-Smi'
    $script:gpuRows=@('0, Synthetic RTX GPU, 621.24, 8.6, 12288, 120')
    $script:computeRows=@('111, 123')
    function Fake-Smi {
        $global:LASTEXITCODE=0
        if ($args[0] -like '--query-gpu=*') { $script:gpuRows } else { $script:computeRows }
    }
    $d=Device
    Require ($d.total_mib -eq 12288 -and $d.used_mib -eq 120) 'Synthetic device parsing failed'
    $passes++
    $script:gpuRows=@('0, Wrong GPU, 621.24, 8.6, 12288, 120')
    Expect-Failure { Device } 'identity differs'
    $script:gpuRows=@('0, Synthetic RTX GPU, 621.24, 8.6, 12288, 120','1, Synthetic RTX GPU, 621.24, 8.6, 12288, 120')
    Expect-Failure { Device } 'exactly one'
    $script:gpuRows=@('0, Synthetic RTX GPU, 621.24, 8.6, 12288, 22228')
    Expect-Failure { Device } 'memory accounting'
    $script:gpuRows=@('0, Synthetic RTX GPU, 621.24, 8.6, 12288, N/A')
    Expect-Failure { Device } 'not measurable'
    $script:ExpectedGpuName='NVIDIA GeForce RTX 3080';$script:D20GpuProfile='rtx3080-10gb-62147'
    $script:gpuRows=@('0, NVIDIA GeForce RTX 3080, 621.47, 8.6, 10240, 3388')
    $device3080=Device
    Require ($device3080.total_mib -eq 10240 -and $device3080.used_mib -eq 3388 -and $device3080.driver -ceq '621.47') 'Exact synthetic D20 device refused';$passes++
    foreach ($badRow in @('0, NVIDIA GeForce RTX 3080, 621.24, 8.6, 10240, 3388','0, NVIDIA GeForce RTX 3080, 621.47, 8.9, 10240, 3388','0, NVIDIA GeForce RTX 3080, 621.47, 8.6, 12288, 3388')) {
        $script:gpuRows=@($badRow)
        Expect-Failure { Device } 'Exact independently selected D20 RTX 3080 GPU profile differs'
    }
    $script:gpuRows=@('0, NVIDIA GeForce RTX 3080 Ti, 621.47, 8.6, 10240, 3388')
    Expect-Failure { Device } 'identity differs'
    $script:gpuRows=@('0, NVIDIA GeForce RTX 3080, 621.47, 8.6, 10240, 10241')
    Expect-Failure { Device } 'memory accounting'
    $script:D20GpuProfile='';$script:ExpectedGpuName='Synthetic RTX GPU'
    $script:gpuRows=@('0, Synthetic RTX GPU, 621.24, 8.6, 12288, 120')
    $m=GpuMemory 111
    Require ($m.source -eq 'nvidia-smi-process' -and $m.dedicated_bytes -eq 123MB) 'Synthetic process memory check failed'
    $passes++

    # Windows WDDM may only expose a per-PID counter, not NVIDIA process memory.
    $script:computeRows=@('999, 222','111, N/A')
    $script:counterRows=@([pscustomobject]@{Name='pid_111_luid_0_phys_0';DedicatedUsage=67108864},[pscustomobject]@{Name='pid_1111_luid_0_phys_0';DedicatedUsage=999999999})
    function Get-CimInstance {
        param($ClassName,$Filter,$ErrorAction)
        if ($ClassName -eq 'Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory') { $script:counterRows }
        elseif ($ClassName -eq 'Win32_Process') { $script:processRows }
        else {throw 'unexpected synthetic query'}
    }
    function Start-Sleep { param($Seconds,$Milliseconds) }
    $m=GpuMemory 111
    Require ($m.source -eq 'windows-wddm-process-dedicated' -and $m.dedicated_bytes -eq 67108864) 'WDDM PID attribution failed'
    $passes++
    $script:counterRows=@([pscustomobject]@{Name='pid_1111_luid_0_phys_0';DedicatedUsage=999999999})
    Expect-Failure { GpuMemory 111 } 'No positive dedicated GPU memory'
    $script:computeRows=@('111, 123')
    $script:node=[pscustomobject]@{Id=42;HasExited=$false;StartTime=[DateTime]::UtcNow}
    $script:report=[ordered]@{}
    $script:serverExe=Join-Path $root 'llama-server.exe'
    $script:processRows=@([pscustomobject]@{Name='llama-server.exe';ExecutablePath=$script:serverExe;ProcessId=111;CreationDate=$script:node.StartTime})
    Require (@(Children).Count -eq 1 -and @(Children)[0] -eq 111) 'Synthetic child identity failed'
    $passes++
    $script:processRows=@([pscustomobject]@{Name='llama-server.exe';ExecutablePath=(Join-Path $root 'other/llama-server.exe');ProcessId=111;CreationDate=$script:node.StartTime})
    Expect-Failure { Children } 'Unexpected external process identity'
    $script:processRows=@([pscustomobject]@{Name='llama-server.exe';ExecutablePath=$script:serverExe;ProcessId=111;CreationDate=$script:node.StartTime})

    # A system console host never counts as an engine, but an arbitrary
    # sibling does not get a free pass alongside a verified model.
    $engineRow=$script:processRows[0]
    $script:processRows=@($engineRow,[pscustomobject]@{Name='conhost.exe';ExecutablePath=(Join-Path $env:SystemRoot 'System32\conhost.exe');ProcessId=112;CreationDate=$script:node.StartTime})
    Require (@(Children).Count -eq 1 -and @(Children)[0] -eq 111) 'Console helper counted as model'
    $passes++
    $script:processRows=@($engineRow,[pscustomobject]@{Name='unknown.exe';ExecutablePath=(Join-Path $root 'unknown.exe');ProcessId=113;CreationDate=$script:node.StartTime})
    Expect-Failure { Children } 'unknown.exe pid=113'
    $script:processRows=@($engineRow,[pscustomobject]@{Name='unknown.exe';ExecutablePath=(Join-Path $root 'unknown.exe');ProcessId=114;CreationDate=$script:node.StartTime.AddSeconds(-20)})
    Require (@(Children).Count -eq 1 -and @(Children)[0] -eq 111) 'Stale parent reference counted as model'
    $passes++
    $script:processRows=@($engineRow)

    # Full offload, exact weight, and newly owned PID must ALL hold, in
    # addition to independent positive process GPU memory. No CPU fallback.
    $script:model=[pscustomobject]@{name='pilot:latest';digest=$hash;engine_gpu_layers=4;engine_total_layers=4}
    function Json-Api { param($Path,$Body) [pscustomobject]@{models=@($script:model)} }
    $p=Model-Placement 'pilot' $hash @()
    Require ($p.gpu_layers -eq 4 -and $p.gpu_memory.dedicated_bytes -eq 123MB -and $p.process_id -eq 111) 'Synthetic placement controls failed'
    $passes++
    $script:model.engine_gpu_layers=0
    Expect-Failure { Model-Placement 'pilot' $hash @() } 'offload not proven'
    $script:model.engine_gpu_layers=3
    Expect-Failure { Model-Placement 'pilot' $hash @() } 'offload not proven'
    $script:model.engine_gpu_layers=4
    Expect-Failure { Model-Placement 'pilot' ('0'*64) @() } 'offload not proven'
    Expect-Failure { Model-Placement 'pilot' $hash @(111) } 'newly owned'
    $script:computeRows=@('111, N/A')
    $script:counterRows=@()
    Expect-Failure { Model-Placement 'pilot' $hash @() } 'No positive dedicated GPU memory'
    # Endurance checks must reject missing residency, invalid vectors and
    # timing discontinuity. These are synthetic controls, never GPU proof.
    Require ((P95 @(1.0,2.0,3.0,4.0,99.0)) -eq 99) 'P95 calculation mismatch'
    $passes++
    Expect-Failure { P95 @() } 'No measured latency'
    Check-ContinuousWindow 20 20.1 19 60
    $passes++
    Expect-Failure { Check-ContinuousWindow 90 90 10 60 } 'timing gap'
    Expect-Failure { Check-ContinuousWindow 10 10 11 60 } 'clock regression'
    Expect-Failure { Check-ContinuousWindow 10 30 9 60 } 'divergence'
    $vector=New-Object double[] 384
    $vector[0]=1.0
    $vectors=@(,$vector)+@(,$vector)
    Check-EmbeddingResult ([pscustomobject]@{embeddings=$vectors;prompt_eval_count=2})
    $passes++
    Expect-Failure { Check-EmbeddingResult ([pscustomobject]@{embeddings=@(,@(1.0));prompt_eval_count=2}) } 'Wrong actual vector count'
    Check-Resident 'pilot' $hash 4
    $passes++
    Expect-Failure { Check-Resident 'pilot' $hash 3 } 'placement drift'
    # Separate, objectively checkable product-answer evidence. The controls
    # are synthetic, not proof of Qwen behavior.
    $request=New-FixedProductRequest 'pilot'
    $encoded=$request | ConvertTo-Json -Compress -Depth 8 | ConvertFrom-Json
    Require ($encoded.think -is [bool] -and $encoded.think -eq $false -and
             $encoded.prompt -notmatch '/no_think' -and $encoded.stream -eq $false -and
             $encoded.options.num_gpu -eq -1) 'Hard non-thinking Boolean or GPU request not emitted'
    $passes++
    Require (@($ast.ParamBlock.Parameters | Where-Object {$_.Name.VariablePath.UserPath -eq 'ProductAnswerOnly'}).Count -eq 1) 'Product-only entry point missing'
    $passes++
    $fixed=[pscustomobject]@{response='{"answer":56}';done=$true;eval_count=8;eval_duration=100000000;prompt_eval_count=10}
    $visible=Check-FixedProductAnswer $fixed
    Require ($visible.result -eq 'pass' -and $visible.raw_json_correct -and $visible.non_thinking_observed) 'Valid fixed product answer rejected'
    $passes++
    $fixed.response='<think>private synthetic thought</think>{"answer":56}'
    $visible=Check-FixedProductAnswer $fixed
    Require ($visible.result -eq 'fail' -and $visible.final_answer_correct -and $visible.thinking_marker_visible -and -not $visible.non_thinking_observed) 'Thought prefix incorrectly passed'
    Require (($visible | ConvertTo-Json -Compress) -notmatch 'private synthetic thought') 'Generated reasoning leaked'
    $passes++
    $fixed.response='<think>incomplete'
    $visible=Check-FixedProductAnswer $fixed
    Require ($visible.result -eq 'fail' -and -not $visible.final_answer_correct) 'Thought-only text incorrectly passed'
    $passes++
    $fixed.response='{"answer":55}'
    Require ((Check-FixedProductAnswer $fixed).result -eq 'fail') 'Wrong answer incorrectly passed'
    $passes++
    $fixed.response='{"answer":56,"answer":56}'
    Require ((Check-FixedProductAnswer $fixed).result -eq 'fail') 'Duplicate answer key incorrectly passed'
    $passes++
    $fixed.response='{"answer":56}';$fixed.done=$false
    Require ((Check-FixedProductAnswer $fixed).result -eq 'fail') 'Incomplete response incorrectly passed'
    $passes++
    $fixed.done=$true;$fixed | Add-Member NoteProperty thinking 'sensitive synthetic thought'
    $visible=Check-FixedProductAnswer $fixed
    Require ($visible.result -eq 'fail' -and $visible.separate_thinking_present) 'Separate thinking incorrectly passed'
    Require (($visible | ConvertTo-Json -Compress) -notmatch 'sensitive synthetic thought') 'Separate reasoning leaked'
    $passes++
    $thermalParameter=@($ast.ParamBlock.Parameters | Where-Object {$_.Name.VariablePath.UserPath -eq 'ThermalLimitC'})
    Require ($thermalParameter.Count -eq 1 -and $null -eq $thermalParameter[0].DefaultValue -and $thermalParameter[0].Extent.Text -match 'ValidateRange\(60,80\)' -and
        $ast.Extent.Text -match 'DurabilityEvidence -and -not \$PSBoundParameters.ContainsKey\(''ThermalLimitC''\)') 'Explicit owner thermal threshold guard missing';$passes++
    $thermal=Parse-DurabilityThermal '0, 71, 122.18' 83
    Require ($thermal.temperature_c -eq 71 -and $thermal.power_w -eq 122.18) 'Physical sensor parser mismatch';$passes++
    Require ($null -eq (Parse-DurabilityThermal '0, 75, N/A' 83).power_w) 'Unsupported power must not be invented';$passes++
    $baselineRows=@(@{observed_seconds=0.0;temperature_c=59},@{observed_seconds=15.0;temperature_c=60},@{observed_seconds=30.0;temperature_c=60})
    $baselineThermal=New-D20BaselineThermalRecord $baselineRows 30.0 2
    Require ($baselineThermal.limit_c -eq 75 -and $baselineThermal.peak_c -eq 60 -and $baselineThermal.maximum_gap_seconds -eq 15 -and -not $baselineThermal.independent_watchdog) 'D20 baseline thermal receipt differs';$passes++
    $baselineRows[1].temperature_c=75
    Expect-Failure {New-D20BaselineThermalRecord $baselineRows 30.0 2} 'invalid thermal observation'
    $baselineRows[1].temperature_c='N/A'
    Expect-Failure {New-D20BaselineThermalRecord $baselineRows 30.0 2} 'invalid thermal observation'
    $baselineRows[1].temperature_c=60
    Expect-Failure {New-D20BaselineThermalRecord $baselineRows 30.0 3} 'must cover initial and every GPU sample'
    Expect-Failure {New-D20BaselineThermalRecord $baselineRows 61.0 2} 'thermal sampling gap'
    Expect-Failure {Parse-DurabilityThermal '0, 83, 100' 83} 'thermal guard reached'
    Expect-Failure {Parse-DurabilityThermal '0, N/A, 100' 83} 'thermal telemetry unavailable'
    Expect-Failure {Parse-DurabilityThermal "0, 70, 120`n1, 72, 110" 83} 'exactly one device'
    Expect-Failure {Parse-DurabilityThermal '0, 70, NaN' 83} 'Invalid measured GPU power'

    $observed=Parse-DurabilityThermal '0, 36.00, 19.73' 75
    Require ($observed.temperature_c -is [int] -and $observed.temperature_c -eq 36 -and $observed.power_w -eq 19.73 -and [BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, 36.00') -eq 36) 'Fractional NVIDIA driver output refused';$passes++
    foreach ($fixture in @(@('0.00',0),@('36.01',37),@('73.999999',74),@('74.00',74))) {
        $observed=Parse-DurabilityThermal ('0, '+$fixture[0]+', 19.73') 75
        Require ($observed.temperature_c -eq $fixture[1] -and [BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, '+$fixture[0]) -eq $fixture[1]) 'Both thermal observers must round conservatively upward';$passes++
    }
    foreach ($fixture in @('74.000001','74.99','75.00','75.01','120.00')) {
        Expect-Failure {Parse-DurabilityThermal ('0, '+$fixture+', 19.73') 75} 'thermal guard reached'
        Require ([BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, '+$fixture) -ge 75) 'Independent watchdog must stop at the conservative ceiling';$passes++
    }
    foreach ($fixture in @('NaN','Infinity','-0.01','+36.0','36,00','36.','36e0','.36','36.0000001','abc','')) {
        Expect-Failure {Parse-DurabilityThermal ('0, '+$fixture+', 19.73') 75} 'thermal telemetry unavailable'
        Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, '+$fixture)} 'Invalid thermal observation'
    }
    foreach ($fixture in @('120.000001','121','999.00')) {
        Expect-Failure {Parse-DurabilityThermal ('0, '+$fixture+', 19.73') 75} 'Invalid measured GPU temperature'
        Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, '+$fixture)} 'Invalid thermal observation'
    }
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature("")} 'Ambiguous thermal observation'
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature("0, 36.00`n1, 37.00")} 'Ambiguous thermal observation'
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature("1, 36.00")} 'Invalid thermal observation'
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature("0, 36.00, 19.73")} 'Invalid thermal observation'
    Expect-Failure {[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature(('0, '+('3'*4096)))} 'Thermal observation unavailable'

    $fractionalGuard=[BurnCloudPilot.ThermalGuardControl]::new($null,50,350)
    try {
        Require ($fractionalGuard.Guard.WaitReady(1500)) 'Fractional synthetic independent watchdog not ready'
        $fractionalGuard.Temperature=[BurnCloudPilot.ThermalGuard]::ParseNvidiaTemperature('0, 79.99')
        Require ($fractionalGuard.Guard.Token.WaitHandle.WaitOne(2500)) 'Independent watchdog did not stop at conservative ceil'
        $sample=$fractionalGuard.Guard.Snapshot()
        Require ($sample.tripped -and $sample.reason -ceq 'thermal-limit' -and $sample.termination_succeeded -and $fractionalGuard.Stops -eq 1) 'Fractional independent watchdog termination proof mismatch';$passes++
    } finally {$fractionalGuard.Dispose()}


    $checkpointRoot=Join-Path $root 'durability-control'
    [IO.Directory]::CreateDirectory($checkpointRoot)|Out-Null
    $id=[ordered]@{source_sha=('a'*40);binary_sha256=('b'*64);chat_sha256=('c'*64);embedding_sha256=('d'*64);engine_sha256=('e'*64)}
    $snapshot=[ordered]@{elapsed_seconds=60.1;cycles=10;chat_input_tokens=250;output_tokens=640;embedding_tokens=30;gpu_samples=5;temperature_c=70;temperature_peak_c=70;thermal_sample_elapsed_seconds=59.6;maximum_thermal_gap_seconds=12.0;power_w=110.5;power_peak_w=110.5;device_peak_mib=4000;chat_min_dedicated_bytes=3000000000L;embed_min_dedicated_bytes=200000000L;untrusted='must not leak'}
    function Synthetic-RequestRows([int]$Start,[double]$End) {
        for ($j=1;$j -le 10;$j++) {
            $ms=$End*1000.0-(10-$j)*6000.0
            $g=$null
            if ($j % 2 -eq 0) {
                $g=[ordered]@{observed_ms=$ms-500;temperature_c=70;power_w=110.5;chat_dedicated_bytes=3000000000L;embed_dedicated_bytes=200000000L;device_used_mib=4000}
            }
            [ordered]@{cycle=($Start+$j);chat_end_ms=($ms-2000);chat_wall_ms=1000;chat_input_tokens=25;chat_output_tokens=64;
                chat_eval_ns=640000000L;embed_end_ms=($ms-1000);embed_wall_ms=12;embed_input_tokens=3;cycle_end_ms=$ms;chat_gpu_layers=37;embed_gpu_layers=7;owned_engine_processes=2;non_thinking_observed=$true;gpu=$g}
        }
    }
    $snapshot.observations=@(Synthetic-RequestRows 0 60.1)
    $a=Write-DurabilityCheckpoint $checkpointRoot 1 ('0'*64) $snapshot $id
    $snapshot.elapsed_seconds=120.2;$snapshot.cycles=20;$snapshot.chat_input_tokens=500;$snapshot.output_tokens=1280;$snapshot.embedding_tokens=60;$snapshot.gpu_samples=10;$snapshot.thermal_sample_elapsed_seconds=119.7;$snapshot.maximum_thermal_gap_seconds=12.1
    $snapshot.observations=@(Synthetic-RequestRows 10 120.2)
    $b=Write-DurabilityCheckpoint $checkpointRoot 2 $a $snapshot $id
    $one=Join-Path $checkpointRoot 'checkpoint-0001.json';$two=Join-Path $checkpointRoot 'checkpoint-0002.json'
    $r=[IO.File]::ReadAllText($two)|ConvertFrom-Json
    Require ($r.previous_sha256 -ceq $a -and $a -ceq (Get-FileHash $one -Algorithm SHA256).Hash.ToLowerInvariant() -and $b -ceq (Get-FileHash $two -Algorithm SHA256).Hash.ToLowerInvariant() -and $r.scope -match 'incomplete' -and -not $r.PSObject.Properties['untrusted']) 'Incomplete checkpoint chain or whitelist mismatch';$passes++
    Require ($r.schema -eq 2 -and @($r.observations).Count -eq 10 -and $r.observations[0].cycle -eq 11 -and $r.observations[9].cycle -eq 20 -and
        $r.observations[9].gpu.chat_dedicated_bytes -eq 3000000000L -and $null -eq $r.observations[0].gpu -and $r.observations[3].chat_output_tokens -eq 64) 'Per-request and physical sample observations missing';$passes++
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 2 $a $snapshot $id} 'exist'
    if ($CrossCheckWithPython) {
        $auditScript=Join-Path $PSScriptRoot 'verify-native-gpu-durability.py'
        $fixtureAudit='import pathlib,runpy,sys; m=runpy.run_path(sys.argv[1]); a=m["ObservationAudit"]({"observed_ms":0,"temperature_c":60,"power_w":100.0},83); [a.checkpoint(m["obj"](pathlib.Path(p).read_bytes())) for p in sys.argv[2:]]; assert (a.cycles,a.samples,a.output,a.embedding)==(20,10,1280,60)'
        $fixtureAudit | & python - $auditScript $one $two
        Require ($LASTEXITCODE -eq 0) 'Independent Python rejected exact PowerShell per-request observations';$passes++
    }
    $saved=$snapshot.observations
    $snapshot.observations=@()
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid durability per-cycle batch'
    $snapshot.observations=$saved;$snapshot.observations[0]['content']='synthetic private text'
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid durability per-cycle schema'
    $snapshot.observations[0].Remove('content')
    $snapshot.observations[-1].cycle=21
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Durability batch does not match checkpoint terminal'
    $snapshot.observations[-1].cycle=20
    $snapshot.observations[1].gpu['address']='synthetic address'
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid durability GPU observation'
    $snapshot.observations[1].gpu.Remove('address')
    $snapshot.observations[1].chat_gpu_layers=36
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid durability request observation'
    $snapshot.observations[1].chat_gpu_layers=37
    $snapshot.observations[1].chat_eval_ns=1003000000L
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid durability request observation'
    $snapshot.observations[1].chat_eval_ns=640000000L
    $initial=[ordered]@{index=0;name='synthetic 3060';driver='621.24';compute_capability='8.6';total_mib=12288;used_mib=978}
    $measured=[ordered]@{index=0;name='synthetic 3060';driver='621.24';compute_capability='8.6';total_mib=12288;used_mib=1000}
    Check-DurabilityDevice $initial $measured -RequireRestored;$passes++
    $measured.used_mib=1200
    Expect-Failure {Check-DurabilityDevice $initial $measured -RequireRestored} 'original device baseline'
    $measured.driver='different'
    Expect-Failure {Check-DurabilityDevice $initial $measured} 'identity changed'
    $snapshot.gpu_samples=0
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid incomplete durability observation'
    # Exercise the real full-day producer loop in a deliberately short,
    # synthetic isolated fixture; do not execute the pilot entrypoint.
    & {
        $DurabilityEvidence=$true;$ThermalLimitC=80
        $script:work=Join-Path $root 'durability-loop-control'
        [IO.Directory]::CreateDirectory($script:work)|Out-Null
        $script:chatPin='c'*64;$script:embedPin='d'*64
        $device=[ordered]@{index=0;name='synthetic 3060';driver='621.24';compute_capability='8.6';total_mib=12288;used_mib=1000}
        $script:report=[ordered]@{source_sha=('a'*40);binary_sha256=('b'*64);engine=@{executable_sha256=('e'*64)};
            chat=@{process_id=1;gpu_layers=37};embedding=@{process_id=2;gpu_layers=7};device_before=$device}
        $script:syntheticDecodeDuration=5000000L;$script:syntheticVectorCalls=0
        function Json-Api($Path,$Body=$null,[int]$DeadlineMilliseconds=0) {
            Require ($DeadlineMilliseconds -gt 0 -and $DeadlineMilliseconds -le 10000) 'Synthetic durability request lacks live thermal bounded deadline'
            # The earlier diagnostic fixtures deliberately shadow Start-Sleep
            # with a no-op. The measured timing producer must not inherit it:
            # use an actual short .NET delay in this synthetic request only.
            if ($Path -eq '/api/generate') { Require ($Body.think -is [bool] -and -not $Body.think) 'Hard thinking disabled in durability workload'; [Threading.Thread]::Sleep(30); return [pscustomobject]@{done=$true;response='synthetic';eval_count=5;eval_duration=$script:syntheticDecodeDuration;prompt_eval_count=11} }
            if ($Path -eq '/api/embed') { $script:syntheticVectorCalls++; [Threading.Thread]::Sleep(30); $v=New-Object 'double[]' 384; $v[0]=1.0; return [pscustomobject]@{embeddings=@($v,$v);prompt_eval_count=7} }
            if ($Path -eq '/api/ps') { return [pscustomobject]@{models=@(
                [pscustomobject]@{name='test-chat:latest';digest=$script:chatPin;engine_gpu_layers=37;engine_total_layers=37},
                [pscustomobject]@{name='test-embed:latest';digest=$script:embedPin;engine_gpu_layers=7;engine_total_layers=7})} }
            throw 'Unexpected synthetic durability API path'
        }
        function Children { 1;2 }
        function GpuMemory($ProcessId) { return @{dedicated_bytes=if($ProcessId -eq 1){3000000000L}else{200000000L}} }
        function Device { return $device }
        function Read-DurabilityThermal($Limit) { return @{temperature_c=70;power_w=100.5} }
        Run-GpuEndurance 'test-chat' 'test-embed' 1
        $e=$script:report.endurance
        $chunks=@(Get-ChildItem -LiteralPath (Join-Path $script:work 'durability-checkpoints') -Filter 'checkpoint-*.json' | Sort-Object Name)
        $rows=@(foreach($chunk in $chunks) { ([IO.File]::ReadAllText($chunk.FullName)|ConvertFrom-Json).observations })
        Require ($e.result -eq 'pass' -and $rows.Count -eq $e.completed_cycles -and $e.completed_cycles -gt 0 -and
            $rows[0].cycle -eq 1 -and $rows[-1].cycle -eq $e.completed_cycles -and $e.output_tokens -eq 5*$rows.Count -and
            $e.embedding_tokens -eq 7*$rows.Count -and $e.chat_input_tokens -eq 11*$rows.Count -and $e.initial_thermal.temperature_c -eq 70 -and
            $rows[-1].chat_gpu_layers -eq 37 -and $rows[-1].embed_gpu_layers -eq 7) 'Synthetic actual durability loop evidence mismatch'
        if ($CrossCheckWithPython) {
            $auditScript=Join-Path $PSScriptRoot 'verify-native-gpu-durability.py'
            $partial=Join-Path $script:work 'incomplete-synthetic.json'
            [IO.File]::WriteAllText($partial,($e|ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
            $fixtureAudit='import pathlib,runpy,sys; m=runpy.run_path(sys.argv[1]); e=m["obj"](pathlib.Path(sys.argv[2]).read_bytes()); a=m["ObservationAudit"](e["initial_thermal"],80); [a.checkpoint(m["obj"](p.read_bytes())) for p in sorted(pathlib.Path(sys.argv[3]).glob("checkpoint-*.json"))]; a.final(e); assert a.cycles==e["completed_cycles"]'
            $fixtureAudit | & python - $auditScript $partial (Join-Path $script:work 'durability-checkpoints')
            Require ($LASTEXITCODE -eq 0) 'Independent Python rejected actual synthetic producer loop'
        }
        # A timing-inconsistent engine terminal is rejected immediately,
        # before the next request or a durability checkpoint is credited.
        $script:work=Join-Path $root 'durability-bad-decode-control'
        [IO.Directory]::CreateDirectory($script:work)|Out-Null
        $script:syntheticDecodeDuration=60000000000L;$script:syntheticVectorCalls=0
        Expect-Failure {Run-GpuEndurance 'test-chat' 'test-embed' 1} 'decode duration exceeds measured request wall time'
        Require ($script:syntheticVectorCalls -eq 0 -and @(Get-ChildItem -LiteralPath (Join-Path $script:work 'durability-checkpoints') -Filter 'checkpoint-*.json').Count -eq 0) 'Impossible decode timing credited later work or checkpoint'
        $passes++
    }
    $passes++
    # Exercise diagnostic-only subprocess/ACL/redirect paths with the local
    # PowerShell executable, which rejects the official llama-server flags.
    # This checks actual process logging and cleanup, not a GPU or upstream.
    $script:Backend='cuda13'
    $script:serverExe=(Get-Process -Id $PID -ErrorAction Stop).Path
    $probeWork=Join-Path $root 'probe-control'
    [IO.Directory]::CreateDirectory($probeWork) | Out-Null
    $probe=Probe-CudaStartup $f $probeWork
    Require ($probe.started -eq $true -and $probe.alive_after_wait -eq $false -and $probe.logs.Count -eq 2) 'Direct startup diagnostic fixture did not capture actual process exit/logs'
    Require ((Test-Path -LiteralPath (Join-Path $probeWork 'engine-startup-stdout.log')) -and (Test-Path -LiteralPath (Join-Path $probeWork 'engine-startup-stderr.log')) -and -not (Test-Path -LiteralPath (Join-Path $probeWork 'temporary-probe-api.key'))) 'Diagnostic logfile/key cleanup fixture failed'
    $passes++
    Write-Output "PASS $passes parser/fixture/synthetic GPU acceptance controls (NOT real GPU)"
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
