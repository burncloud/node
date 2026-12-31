# Parser and synthetic negative tests only. This does not run GPU inference,
# touch a remote device, download engines or authorize a physical GPU result.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$pilot=Join-Path $PSScriptRoot 'test-native-official-cuda-pilot.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($pilot,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw ($errors | Out-String) }
# Load only the known top-level functions from our own test script; never run
# its Windows/physical entry point. Substitute read-only synthetic observations.
$wanted=@('Require','Exact-File','Device','Format-NodeApiFailure','Json-Api','Canonical-ChildPath','Classify-Child','Children','GpuMemory','Model-Placement','Vulkan-Identity','Probe-CudaStartup','Check-EmbeddingResult','P95','Check-ContinuousWindow','Parse-DurabilityThermal','Write-DurabilityCheckpoint','Check-Resident','New-FixedProductRequest','Check-FixedProductAnswer')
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
    $script:base='https://not-local.invalid';$script:http=$null
    Expect-Failure { Json-Api '/api/runtime' } 'loopback'
    $script:base='http://127.0.0.1:12345'
    Expect-Failure { Json-Api '/arbitrary' } 'API path'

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
    $thermal=Parse-DurabilityThermal '0, 71, 122.18' 83
    Require ($thermal.temperature_c -eq 71 -and $thermal.power_w -eq 122.18) 'Physical sensor parser mismatch';$passes++
    Require ($null -eq (Parse-DurabilityThermal '0, 75, N/A' 83).power_w) 'Unsupported power must not be invented';$passes++
    Expect-Failure {Parse-DurabilityThermal '0, 83, 100' 83} 'thermal guard reached'
    Expect-Failure {Parse-DurabilityThermal '0, N/A, 100' 83} 'thermal telemetry unavailable'
    Expect-Failure {Parse-DurabilityThermal "0, 70, 120`n1, 72, 110" 83} 'exactly one device'
    Expect-Failure {Parse-DurabilityThermal '0, 70, NaN' 83} 'Invalid measured GPU power'
    $checkpointRoot=Join-Path $root 'durability-control'
    [IO.Directory]::CreateDirectory($checkpointRoot)|Out-Null
    $id=[ordered]@{source_sha=('a'*40);binary_sha256=('b'*64);chat_sha256=('c'*64);embedding_sha256=('d'*64);engine_sha256=('e'*64)}
    $snapshot=[ordered]@{elapsed_seconds=60.1;cycles=10;output_tokens=640;embedding_tokens=33;gpu_samples=5;temperature_c=70;temperature_peak_c=72;thermal_sample_elapsed_seconds=58.0;maximum_thermal_gap_seconds=15.2;power_w=110.5;power_peak_w=115.2;device_peak_mib=4000;chat_min_dedicated_bytes=3000000000L;embed_min_dedicated_bytes=200000000L;untrusted='must not leak'}
    $a=Write-DurabilityCheckpoint $checkpointRoot 1 ('0'*64) $snapshot $id
    $snapshot.elapsed_seconds=120.2;$snapshot.cycles=20;$snapshot.thermal_sample_elapsed_seconds=118.0
    $b=Write-DurabilityCheckpoint $checkpointRoot 2 $a $snapshot $id
    $one=Join-Path $checkpointRoot 'checkpoint-0001.json';$two=Join-Path $checkpointRoot 'checkpoint-0002.json'
    $r=[IO.File]::ReadAllText($two)|ConvertFrom-Json
    Require ($r.previous_sha256 -ceq $a -and $a -ceq (Get-FileHash $one -Algorithm SHA256).Hash.ToLowerInvariant() -and $b -ceq (Get-FileHash $two -Algorithm SHA256).Hash.ToLowerInvariant() -and $r.scope -match 'incomplete' -and -not $r.PSObject.Properties['untrusted']) 'Incomplete checkpoint chain or whitelist mismatch';$passes++
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 2 $a $snapshot $id} 'exist'
    $snapshot.gpu_samples=0
    Expect-Failure {Write-DurabilityCheckpoint $checkpointRoot 3 $b $snapshot $id} 'Invalid incomplete durability observation'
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
