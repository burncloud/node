# Native Windows, owner-authorized isolated GPU pilot. No WSL, compiler, remote
# downloads, firewall/driver changes or existing model store. SharedWorkerOnly
# is an explicitly owner-run, authenticated loopback-only synthetic workload.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$BinarySha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true)][string]$Chat,
    [string]$Embed,
    [Parameter(Mandatory=$true)][string]$EngineDirectory,
    [string]$ArchiveDirectory,
    [Parameter(Mandatory=$true)][string]$WorkParent,
    [string]$ExpectedGpuName = 'NVIDIA GeForce RTX 3060',
    [ValidateSet('rtx3080-10gb-62147')][string]$D20GpuProfile,
    [ValidateSet('cuda13','vulkan')][string]$Backend = 'cuda13',
    [switch]$StartupDiagnosticOnly,
    [switch]$ProductAnswerOnly,
    [switch]$SharedWorkerOnly,
    [ValidateSet('smollm2-135m','qwen3-4b-q4km')][string]$ChatProfile='smollm2-135m',
    [ValidateRange(0,86400)][int]$EnduranceSeconds=0,
    [switch]$DurabilityEvidence,
    [ValidateRange(60,80)][int]$ThermalLimitC,
    [ValidateRange(50,80)][int]$SharedThermalLimitC
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$chatPin = 'f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57'
$embedPin = '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'
# Official Qwen/Qwen3-4B-GGUF Q4_K_M content pin; no download by this script.
if ($ChatProfile -eq 'qwen3-4b-q4km') { $chatPin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5' }
if ($EnduranceSeconds -gt 0 -and $EnduranceSeconds -lt 60) { throw 'Endurance must run at least 60 seconds' }
if (($DurabilityEvidence -or $EnduranceSeconds -eq 86400) -and
    (-not $DurabilityEvidence -or $EnduranceSeconds -ne 86400 -or $Backend -ne 'cuda13' -or $ChatProfile -ne 'qwen3-4b-q4km')) {
    throw '24-hour durability requires explicit DurabilityEvidence, cuda13, and Qwen3-4B'
}
if ($DurabilityEvidence -and -not $PSBoundParameters.ContainsKey('ThermalLimitC')) { throw '24-hour durability requires explicit owner-selected ThermalLimitC (60-80)' }
if (-not $DurabilityEvidence -and $PSBoundParameters.ContainsKey('ThermalLimitC')) { throw 'ThermalLimitC requires explicit DurabilityEvidence' }
if ($StartupDiagnosticOnly -and $EnduranceSeconds -gt 0) { throw 'Startup diagnostic is not endurance' }
if ($ProductAnswerOnly -and ($StartupDiagnosticOnly -or $EnduranceSeconds -gt 0 -or $ChatProfile -ne 'qwen3-4b-q4km')) { throw 'ProductAnswerOnly requires Qwen3-4B and excludes startup diagnostics/endurance' }
if ($SharedWorkerOnly -and ($ProductAnswerOnly -or $StartupDiagnosticOnly -or $EnduranceSeconds -gt 0 -or $DurabilityEvidence -or $Backend -ne 'cuda13' -or $ChatProfile -ne 'qwen3-4b-q4km' -or $PSBoundParameters.ContainsKey('Embed') -or $PSBoundParameters.ContainsKey('ArchiveDirectory'))) {
    throw 'SharedWorkerOnly requires pinned Qwen3-4B, installed cuda13, and excludes other modes or import archives'
}
if ($SharedWorkerOnly -and -not $PSBoundParameters.ContainsKey('SharedThermalLimitC')) { throw 'SharedWorkerOnly requires explicit owner-selected SharedThermalLimitC (50-80)' }
if (-not $SharedWorkerOnly -and $PSBoundParameters.ContainsKey('SharedThermalLimitC')) { throw 'SharedThermalLimitC requires SharedWorkerOnly' }
if (-not $ProductAnswerOnly -and -not $SharedWorkerOnly -and [string]::IsNullOrWhiteSpace($Embed)) { throw 'Embed is required for the full pilot' }
# Explicit owner-authorized device configuration for this D20 run, not a change to the default RTX 3060 pilot.
if ($D20GpuProfile) {
    if ($ExpectedGpuName -cne 'NVIDIA GeForce RTX 3080' -or $Backend -cne 'cuda13' -or $ChatProfile -cne 'qwen3-4b-q4km' -or $EnduranceSeconds -notin @(900,86400) -or $StartupDiagnosticOnly -or $ProductAnswerOnly -or $SharedWorkerOnly -or $PSBoundParameters.ContainsKey('ArchiveDirectory')) { throw 'D20 GPU profile requires exact RTX 3080, pinned CUDA13/Qwen3-4B, installed engine, and 900-second or separately approved 24-hour pilot' }
    if ($DurabilityEvidence -and $ThermalLimitC -ne 75) { throw 'D20 RTX 3080 profile requires the owner-selected 75C thermal guard' }
}
function Require([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Requires-PinnedCudaMembers([bool]$Shared,[bool]$Durability,[int]$Seconds,[string]$BackendName,[string]$Profile) {
    return ($Shared -or $Durability -or ($Seconds -eq 900 -and $BackendName -ceq 'cuda13' -and $Profile -ceq 'qwen3-4b-q4km'))
}
function Exact-File([string]$Path, [string]$Pin) {
    $item = Get-Item -LiteralPath $Path
    Require (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected a regular, non-reparse file'
    Require ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Pin) 'File SHA-256 mismatch'
    $item.FullName
}
# Start-Process keeps its redirect writer open on Windows PowerShell 5.1.
# A reader must explicitly share write access, including while the child writes.
function Read-StartupLog([string]$Path) {
    $stream=$null; $reader=$null
    try {
        $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true)
        return $reader.ReadToEnd()
    } catch {
        # PowerShell wraps .NET method exceptions. A transient missing file /
        # sharing violation may be retried by the existing bounded poll only.
        $cause=$_.Exception
        while ($null -ne $cause.InnerException) { $cause=$cause.InnerException }
        if ($cause -is [IO.FileNotFoundException] -or
            ($cause -is [IO.IOException] -and (($cause.HResult -band 0xffff) -in @(32,33)))) { return '' }
        throw
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}
function Device {
    $out = & $script:smi --query-gpu=index,name,driver_version,compute_cap,memory.total,memory.used --format=csv,noheader,nounits
    Require ($LASTEXITCODE -eq 0) 'NVIDIA GPU query failed'
    $rows = @($out | ConvertFrom-Csv -Header index,name,driver,compute,total,used)
    Require ($rows.Count -eq 1) 'Pilot requires exactly one visible NVIDIA GPU'
    $g=$rows[0]
    Require ($g.index.Trim() -eq '0' -and $g.name.Trim() -eq $ExpectedGpuName) 'Physical GPU identity differs from expected'
    Require ($g.total.Trim() -match '^\d+$' -and $g.used.Trim() -match '^\d+$' -and $g.compute.Trim() -match '^\d+\.\d+$') 'GPU memory/capability not measurable'
    $total=[long]$g.total.Trim(); $used=[long]$g.used.Trim()
    Require ($total -gt 0 -and $used -ge 0 -and $used -le $total) 'Invalid device memory accounting'
    if ($D20GpuProfile -ceq 'rtx3080-10gb-62147') {
        Require ($g.name.Trim() -ceq 'NVIDIA GeForce RTX 3080' -and $g.driver.Trim() -ceq '621.47' -and $g.compute.Trim() -ceq '8.6' -and $total -eq 10240) 'Exact independently selected D20 RTX 3080 GPU profile differs'
    }
    [ordered]@{index=0;name=$g.name.Trim();driver=$g.driver.Trim();compute_capability=$g.compute.Trim();total_mib=$total;used_mib=$used}
}
function Vulkan-Identity([string]$Text,[string]$Expected) {
    $parts=$Text -split 'Available devices:\r?\n',2
    Require ($parts.Count -eq 2) 'Official Vulkan list missing'
    $rows=@($parts[1] -split '\r?\n' | ForEach-Object {$_.Trim()} | Where-Object {$_})
    Require ($rows.Count -eq 1) 'Official Vulkan device is ambiguous or missing'
    $pattern='^Vulkan0: '+[regex]::Escape($Expected)+' \(([0-9]+) MiB, ([0-9]+) MiB free\)$'
    Require ($rows[0] -match $pattern) 'Official Vulkan device is not the expected physical GPU'
    $total=[long]$Matches[1];$free=[long]$Matches[2]
    Require ($total -gt 0 -and $free -gt 0 -and $free -le $total) 'Invalid Vulkan device memory'
    [ordered]@{device='Vulkan0';name=$Expected;total_mib=$total;free_mib=$free}
}
function Probe-Vulkan {
    # Independent direct probe of the already verified official executable,
    # with the same minimal environment as Node. No external network or models.
    $info=New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName=$script:serverExe
    $info.WorkingDirectory=[IO.Path]::GetDirectoryName($script:serverExe)
    $info.Arguments='--list-devices'
    $info.UseShellExecute=$false
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.CreateNoWindow=$true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['PATH']=$info.WorkingDirectory
    $info.EnvironmentVariables['SystemRoot']=$env:SystemRoot
    $info.EnvironmentVariables['WINDIR']=$env:SystemRoot
    $p=New-Object System.Diagnostics.Process
    $p.StartInfo=$info
    try {
        Require ($p.Start()) 'Cannot launch verified official Vulkan probe'
        $out=$p.StandardOutput.ReadToEndAsync()
        $err=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(10000)) {
            $p.Kill(); $null=$p.WaitForExit(5000)
            throw 'Official Vulkan probe timed out'
        }
        Require ($p.ExitCode -eq 0) 'Official Vulkan probe failed'
        $text=$out.GetAwaiter().GetResult()
        Require (($text.Length+$err.GetAwaiter().GetResult().Length) -le 65536) 'Unexpected Vulkan probe output'
        Vulkan-Identity $text $ExpectedGpuName
    } finally { $p.Dispose() }
}
# Preserve bounded diagnostics from our own loopback Node. Never store an
# arbitrary response body, model prompt, private paths, credentials or tickets.
function Format-NodeApiFailure([int]$Status,[string]$Path,[string]$Json) {
    $message='Node returned no usable JSON error'
    if ($Json.Length -le 65536) {
        try {
            $data=$Json | ConvertFrom-Json
            if ($null -ne $data -and $data.PSObject.Properties['error'] -and $data.error -is [string]) {
                $message=[string]$data.error
                if ($message.Length -gt 2048) { $message=$message.Substring(0,2048)+' [truncated]' }
                # Scrub exact local root prefixes, then general absolute
                # Windows paths, long hex/credential-like strings and controls.
                foreach ($privatePath in @($env:USERPROFILE,$env:LOCALAPPDATA,$env:TEMP,$env:TMP) | Where-Object { $_ }) {
                    $message=[regex]::Replace($message,[regex]::Escape($privatePath),'[local-path]','IgnoreCase')
                }
                $message=[regex]::Replace($message,'(?i)(?:\\\\\?\\)?[A-Z]:\\[^"''\r\n,;:|]+','[local-path]')
                $message=[regex]::Replace($message,'(?i)\b(?:bearer|token|api[_ -]?key|secret|password)\s*[:= ]\s*[A-Za-z0-9._~+/=-]+','[credential]')
                $message=[regex]::Replace($message,'(?i)\b[0-9a-f]{32,}\b','[hex]')
                $message=[regex]::Replace($message,'[\x00-\x1f\x7f]',' ')
                if ([string]::IsNullOrWhiteSpace($message)) { $message='Node returned an empty JSON error' }
            }
        } catch { $message='Node returned no usable JSON error' }
    } else { $message='Node error body exceeded diagnostic limit' }
    [ordered]@{http_status=$Status;api_path=$Path;error_message=$message}
}
function Json-Api([string]$Path, [object]$Body=$null, [ValidateRange(0,30000)][int]$DeadlineMilliseconds=0) {
    Require ($script:base -match '^http://127\.0\.0\.1:[1-9][0-9]{0,4}$') 'Invalid own loopback service address'
    Require ($Path -match '^/api/[a-z]+$' -or ((Get-Variable SharedWorkerOnly -Scope Script -ErrorAction SilentlyContinue) -and $script:SharedWorkerOnly -and $Path -ceq '/api/worker/consent')) 'Unexpected pilot API path'
    $content=$null; $response=$null;$cancellation=$null;$guard=$null
    try {
        $guardVariable=Get-Variable -Name durabilityWatchdog -Scope Script -ErrorAction SilentlyContinue
        $guard=if ($null -ne $guardVariable) {$guardVariable.Value} else {$null}
        if ($null -ne $guard) {
            $cancellation=[Threading.CancellationTokenSource]::CreateLinkedTokenSource($guard.Token,[Threading.CancellationToken]::None)
        } elseif ($DeadlineMilliseconds -gt 0) {
            $cancellation=New-Object Threading.CancellationTokenSource
        }
        if ($DeadlineMilliseconds -gt 0) { $cancellation.CancelAfter($DeadlineMilliseconds) }
        if ($null -eq $Body) {
            if ($null -ne $cancellation) { $response=$script:http.GetAsync($script:base+$Path,$cancellation.Token).GetAwaiter().GetResult() }
            else { $response=$script:http.GetAsync($script:base+$Path).GetAwaiter().GetResult() }
        } else {
            $content=New-Object System.Net.Http.StringContent(($Body | ConvertTo-Json -Compress -Depth 8),[Text.Encoding]::UTF8,'application/json')
            if ($null -ne $cancellation) { $response=$script:http.PostAsync($script:base+$Path,$content,$cancellation.Token).GetAwaiter().GetResult() }
            else { $response=$script:http.PostAsync($script:base+$Path,$content).GetAwaiter().GetResult() }
        }
        $json=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne 200) {
            $detail=Format-NodeApiFailure ([int]$response.StatusCode) $Path $json
            $script:report.http_failure=$detail
            throw ("Local Node HTTP "+$detail.http_status+" "+$detail.api_path+": "+$detail.error_message)
        }
        Require ($json.Length -le 2000000) 'Unexpected local Node response size'
        $json | ConvertFrom-Json
    } catch {
        if ($null -ne $guard -and $guard.Token.IsCancellationRequested) { throw 'Independent durability watchdog stopped the owned workload' }
        if ($null -ne $cancellation -and $cancellation.IsCancellationRequested) {
            throw 'Durability local API observation exceeded its bounded request deadline'
        }
        throw
    } finally {
        if ($null -ne $content) { $content.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $cancellation) { $cancellation.Dispose() }
    }
}
# Classify actual engines separately from Windows console infrastructure and
# stale parent PID references. Unknown children remain fail-closed.
function Canonical-ChildPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    if ($Path -match '^\\\\\?\\[A-Za-z]:\\') { $Path=$Path.Substring(4) }
    if ($Path -notmatch '^[A-Za-z]:\\') { return '' }
    [IO.Path]::GetFullPath($Path)
}
function Classify-Child([object]$Child,[datetime]$ParentStart,[string]$ExpectedEngine,[string]$SystemRoot,[string]$NvidiaTool) {
    $name=[string]$Child.Name
    $pidValue=[int]$Child.ProcessId
    if ($name -notmatch '^[A-Za-z0-9_.-]{1,80}$') { $name='unrecognized' }
    $kind='unknown'
    $actual=Canonical-ChildPath ([string]$Child.ExecutablePath)
    $expected=Canonical-ChildPath $ExpectedEngine
    $console=Canonical-ChildPath (Join-Path $SystemRoot 'System32\conhost.exe')
    $nvidia=Canonical-ChildPath $NvidiaTool
    if ($null -ne $Child.CreationDate -and ([datetime]$Child.CreationDate).ToUniversalTime() -lt $ParentStart.ToUniversalTime().AddSeconds(-2)) {
        $kind='older-than-node'
    } elseif ($name -ieq 'llama-server.exe' -and $actual -and $actual -ieq $expected) {
        $kind='verified-engine-path'
    } elseif ($name -ieq 'conhost.exe' -and $actual -and $actual -ieq $console) {
        $kind='windows-console-host'
    } elseif ($name -ieq 'nvidia-smi.exe' -and $actual -and $actual -ieq $nvidia) {
        $kind='nvidia-hardware-probe'
    }
    [ordered]@{process_id=$pidValue;name=$name;classification=$kind;path_available=[bool]$actual}
}
function Children {
    # Only the exact verified official engine counts as a model process.
    # Retry transient probes/exiting processes for at most three seconds.
    # Never record command lines or absolute executable paths.
    $deadline=[DateTime]::UtcNow.AddSeconds(3)
    do {
        Require (-not $script:node.HasExited) 'Isolated Node exited during process audit'
        $rows=@(Get-CimInstance Win32_Process -Filter ("ParentProcessId = "+$script:node.Id) -ErrorAction Stop)
        Require ($rows.Count -le 32) 'Unexpected number of child processes'
        $observed=@(foreach ($child in $rows) {
            Classify-Child $child $script:node.StartTime $script:serverExe $env:SystemRoot $script:smi
        })
        $script:report.last_child_observation=@($observed)
        $unknown=@($observed | Where-Object {$_.classification -in @('unknown','nvidia-hardware-probe')})
        if ($unknown.Count -eq 0) {
            foreach ($entry in $observed) {
                if ($entry.classification -eq 'verified-engine-path') {
                    $jobVariable=Get-Variable -Name durabilityJob -Scope Script -ErrorAction SilentlyContinue
                    if ($null -ne $jobVariable -and $null -ne $jobVariable.Value) {
                        $observedProcess=Get-Process -Id ([int]$entry.process_id) -ErrorAction Stop
                        try { Require ($jobVariable.Value.Contains($observedProcess)) 'Verified engine is outside the owned durability job' }
                        finally { $observedProcess.Dispose() }
                    }
                    [int]$entry.process_id
                }
            }
            return
        }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $deadline)
    $summary=($unknown | ForEach-Object { "$($_.name) pid=$($_.process_id) class=$($_.classification) path_available=$($_.path_available)" }) -join '; '
    throw ('Unexpected external process identity: '+$summary)
}
function GpuMemory([int]$ProcessId) {
    # WDDM can report N/A in nvidia-smi. Accept only positive PID-specific
    # dedicated GPU memory from either independent native observation.
    for ($attempt=0; $attempt -lt 4; $attempt++) {
        $cmd=@();$queryOk=$false
        try {
            $cmd=@(& $script:smi --query-compute-apps=pid,used_gpu_memory --format=csv,noheader,nounits 2>$null)
            $queryOk=($LASTEXITCODE -eq 0)
        } catch { } # WDDM may not expose an NVIDIA process query.
        if ($queryOk) {
            foreach ($line in @($cmd)) {
                $parts=$line -split ','
                if ($parts.Count -eq 2 -and $parts[0].Trim() -eq "$ProcessId" -and $parts[1].Trim() -match '^\d+$') {
                    $mib=[long]$parts[1].Trim()
                    if ($mib -gt 0) { return [ordered]@{source='nvidia-smi-process';dedicated_bytes=$mib*1MB} }
                }
            }
        }
        try {
            $rows=@(Get-CimInstance -ClassName Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory -ErrorAction Stop |
                Where-Object { $_.Name -match ("^pid_"+$ProcessId+"_") })
            $values=@($rows | ForEach-Object { [long]$_.DedicatedUsage } | Where-Object { $_ -gt 0 })
            if ($values.Count -gt 0) {
                return [ordered]@{source='windows-wddm-process-dedicated';dedicated_bytes=[long](($values | Measure-Object -Maximum).Maximum)}
            }
        } catch { } # Missing WDDM provider is not a successful observation.
        Start-Sleep -Seconds 1
    }
    throw 'No positive dedicated GPU memory measured on the actual official engine child'
}
function Model-Placement([string]$Alias,[string]$Pin,[int[]]$Before) {
    $ps=Json-Api '/api/ps'
    $models=@($ps.models | Where-Object { $_.name -eq ($Alias+':latest') })
    Require ($models.Count -eq 1) 'Expected verified resident model missing'
    $m=$models[0]
    Require ($m.digest -ceq $Pin -and $m.engine_gpu_layers -gt 0 -and $m.engine_gpu_layers -eq $m.engine_total_layers) 'Full positive GPU offload not proven'
    $now=@(Children)
    $new=@($now | Where-Object { $_ -notin $Before })
    Require ($new.Count -eq 1) 'Expected one newly owned official model process'
    $gpu=GpuMemory $new[0]
    [ordered]@{model=$Alias;weight_sha256=$Pin;gpu_layers=[int]$m.engine_gpu_layers;total_layers=[int]$m.engine_total_layers;process_id=$new[0];gpu_memory=$gpu;device=Device}
}
# Direct upstream startup diagnostic, not Node/GPU inference acceptance.
# Only the exact verified local server, fixed verified model, loopback listener,
# no inference request, no remote download, no changes to existing model store.
function Probe-CudaStartup([string]$Model,[string]$Work) {
    Require ($Backend -eq 'cuda13') 'Startup diagnostic currently supports CUDA13 only'
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $bytes=New-Object byte[] 32; $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $key=([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant()
    $keyFile=Join-Path $Work 'temporary-probe-api.key'
    $p=$null; $out=$null; $err=$null
    $diagnostic=[ordered]@{scope='direct official CUDA startup diagnostic only; not BurnCloud inference acceptance';backend='cuda13';started=$false;alive_after_wait=$false;device_memory=$null;process_gpu_memory=$null}
    try {
        [IO.File]::WriteAllText($keyFile,$key+[Environment]::NewLine,(New-Object Text.UTF8Encoding($false)))
        $acl=Get-Acl -LiteralPath $keyFile
        $acl.SetAccessRuleProtection($true,$false)
        $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)
        $acl.SetAccessRule($rule); Set-Acl -LiteralPath $keyFile -AclObject $acl
        foreach ($path in @($Model,$keyFile)) { Require ($path -notmatch '["\r\n]' -and [IO.Path]::IsPathRooted($path)) 'Unsafe diagnostic argument path' }
        $info=New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName=$script:serverExe
        $info.WorkingDirectory=[IO.Path]::GetDirectoryName($script:serverExe)
        $info.Arguments='--model "'+$Model+'" --host 127.0.0.1 --port 0 --api-key-file "'+$keyFile+'" --n-gpu-layers all --threads 1 --ctx-size 1024 --batch-size 512 --ubatch-size 512 --parallel 1 --no-ui --no-context-shift --alias burncloud-diagnostic --device CUDA0 --fit off --log-colors off --log-verbosity 4 --offline'
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $info.RedirectStandardInput=$true; $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true
        $info.EnvironmentVariables.Clear()
        $info.EnvironmentVariables['PATH']=$info.WorkingDirectory
        $info.EnvironmentVariables['SystemRoot']=$env:SystemRoot
        $info.EnvironmentVariables['WINDIR']=$env:SystemRoot
        foreach ($name in @('HOME','TMPDIR','TEMP','TMP')) { $info.EnvironmentVariables[$name]=$Work }
        $p=New-Object System.Diagnostics.Process
        $p.StartInfo=$info
        Require ($p.Start()) 'Could not start verified official CUDA diagnostic'
        $diagnostic.started=$true
        $p.StandardInput.Close()
        $diagnostic.process_id=$p.Id
        $out=$p.StandardOutput.ReadToEndAsync()
        $err=$p.StandardError.ReadToEndAsync()
        $null=$p.WaitForExit(20000)
        $diagnostic.alive_after_wait=(-not $p.HasExited)
        if ($p.HasExited) { $diagnostic.upstream_exit_code=$p.ExitCode }
        else {
            try { $diagnostic.device_memory=Device } catch { $diagnostic.device_memory_error=$_.Exception.GetType().Name }
            try { $diagnostic.process_gpu_memory=GpuMemory $p.Id } catch { $diagnostic.process_gpu_memory_error=$_.Exception.GetType().Name }
            $p.Kill(); Require ($p.WaitForExit(5000)) 'Owned official probe cleanup timed out'
        }
        $stdout=$out.GetAwaiter().GetResult()
        $stderr=$err.GetAwaiter().GetResult()
        # Redact our generated temporary token and paths. Output only bounded
        # model-loading diagnostics from this owned child; no prompt was sent.
        $logFiles=@()
        foreach ($entry in @(@{name='engine-startup-stdout.log';text=$stdout},@{name='engine-startup-stderr.log';text=$stderr})) {
            $text=[string]$entry.text
            foreach ($secret in @($key,$keyFile,$Model,$Work,$env:USERPROFILE) | Where-Object {$_}) {
                $text=[regex]::Replace($text,[regex]::Escape($secret),'[redacted]','IgnoreCase')
            }
            if ($text.Length -gt 262144) { $text=$text.Substring(0,262144)+[Environment]::NewLine+'[truncated]' }
            $dest=Join-Path $Work $entry.name
            [IO.File]::WriteAllText($dest,$text,(New-Object Text.UTF8Encoding($false)))
            $logFiles+=@{file=$entry.name;characters=$text.Length}
        }
        $diagnostic.logs=$logFiles
        $diagnostic.offload_lines=@(($stdout+[Environment]::NewLine+$stderr) -split '\r?\n' | Where-Object {$_ -match '(?i)offloaded\s+\d+/\d+\s+layers\s+to\s+GPU'} | ForEach-Object { [regex]::Match($_,'(?i)offloaded\s+\d+/\d+\s+layers\s+to\s+GPU').Value } | Select-Object -First 16)
    } finally {
        if ($null -ne $p) {
            if ($diagnostic.started -and -not $p.HasExited) { $p.Kill(); Require ($p.WaitForExit(5000)) 'Owned official probe cleanup timed out' }
            $p.Dispose()
        }
        if (Test-Path -LiteralPath $keyFile) { Remove-Item -LiteralPath $keyFile -Force }
    }
    $diagnostic
}
# Long-running two-model physical acceptance is deliberately isolated and
# uses the same exact original engine, weights and fail-closed GPU proof.
function Check-EmbeddingResult([object]$Embedding) {
    Require (@($Embedding.embeddings).Count -eq 2) 'Wrong actual vector count'
    foreach ($v in $Embedding.embeddings) {
        Require (@($v).Count -eq 384) 'Wrong actual vector dimensions'
        $norm=0.0
        foreach ($value in $v) {
            $n=[double]$value
            Require (-not [double]::IsNaN($n) -and -not [double]::IsInfinity($n)) 'Non-finite actual vector'
            $norm+=$n*$n
        }
        Require ([Math]::Abs($norm-1.0) -lt 0.001) 'Unexpected vector norm'
    }
    Require ($Embedding.prompt_eval_count -gt 0) 'Actual embedding token count missing'
}
function P95([double[]]$Values) {
    Require ($Values.Count -gt 0) 'No measured latency values'
    $ordered=@($Values | Sort-Object)
    [Math]::Round([double]$ordered[[int][Math]::Ceiling(0.95*$ordered.Count)-1],3)
}
function Check-ContinuousWindow([double]$Elapsed,[double]$WallElapsed,[double]$Previous,[double]$MaxGap) {
    Require ($Elapsed -ge $Previous -and ($Elapsed-$Previous) -le $MaxGap) 'Continuous GPU acceptance timing gap or clock regression'
    Require ([Math]::Abs($WallElapsed-$Elapsed) -le 2.0) 'Wall/monotonic divergence: sleep or clock adjustment invalidates endurance'
}
function Check-Resident([string]$Name,[string]$Pin,[int]$Layers,[switch]$ObserveLayers,[int]$DeadlineMilliseconds=0) {
    $status=if ($DeadlineMilliseconds -gt 0) { Json-Api '/api/ps' -DeadlineMilliseconds $DeadlineMilliseconds } else { Json-Api '/api/ps' }
    $resident=@($status.models | Where-Object {$_.name -eq ($Name+':latest')})
    Require ($resident.Count -eq 1) 'GPU endurance model not resident'
    $entry=$resident[0]
    Require ($entry.digest -ceq $Pin -and $entry.engine_gpu_layers -eq $Layers -and $entry.engine_total_layers -eq $Layers -and $Layers -gt 0) 'GPU endurance residency/placement drift'
    if ($ObserveLayers) { [int]$entry.engine_gpu_layers }
}
function Check-DurabilityDevice([object]$Initial,[object]$Measured,[switch]$RequireRestored) {
    foreach ($key in @('index','name','driver','compute_capability','total_mib')) {
        Require ($null -ne $Initial[$key] -and $Initial[$key] -ceq $Measured[$key]) 'Physical GPU identity changed during durability'
    }
    if ($RequireRestored) {
        Require ($Measured.used_mib -le $Initial.used_mib+128) 'Durability GPU unload did not return near the original device baseline'
    }
}
# A full day is a separate opt-in physical test, never an automatic
# extension of a 900-second pilot. These records do not constitute a pass.
# Keep at least 5 seconds of the existing 30-second thermal-observation
# ceiling for the next hardware query; never wait the generic 180-second
# HttpClient default inside the full-day loop.
# Compiled only for this opt-in physical test and its synthetic controls;
# it is not part of the Rust runtime or ordinary 900-second pilot.
function Initialize-DurabilityGuard {
    if (-not ('BurnCloudPilot.DurabilityJob' -as [type])) {
        Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace BurnCloudPilot {
    // Test-harness containment only. No named or existing job is ever opened.
    public sealed class DurabilityJob : IDisposable {
        const uint KillOnClose = 0x2000;
        const uint Suspended = 0x4, ExtendedStartup = 0x80000, NoWindow = 0x08000000;
        const uint UseStdHandles = 0x100;
        readonly object gate = new object();
        SafeFileHandle job;
        bool rootAttempted;
        [StructLayout(LayoutKind.Sequential)] struct BasicLimit {
            public long PerProcessTime, PerJobTime;
            public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet;
            public uint ActiveLimit;
            public UIntPtr Affinity;
            public uint Priority, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)] struct IoCounts {
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        }
        [StructLayout(LayoutKind.Sequential)] struct ExtendedLimit {
            public BasicLimit Basic;
            public IoCounts Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcess, PeakJob;
        }
        [StructLayout(LayoutKind.Sequential)] struct Accounting {
            public long UserTime, KernelTime, PeriodUser, PeriodKernel;
            public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }
        [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes {
            public int Length;
            public IntPtr Descriptor;
            [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct Startup {
            public uint Size;
            public IntPtr Reserved, Desktop, Title;
            public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
            public ushort Show, Reserved2;
            public IntPtr Reserved3, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)] struct StartupEx {
            public Startup Info;
            public IntPtr Attributes;
        }
        [StructLayout(LayoutKind.Sequential)] struct ProcessInfo {
            public IntPtr Process, Thread;
            public uint ProcessId, ThreadId;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateJobObjectW(IntPtr attr, string name);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(SafeFileHandle handle, int kind, ref ExtendedLimit value, uint length);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool QueryInformationJobObject(SafeFileHandle handle,int kind,out Accounting value,uint length,IntPtr returned);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsProcessInJob(IntPtr process, SafeFileHandle job, out bool result);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateJobObject(SafeFileHandle job,uint exitCode);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process,uint exitCode);
        [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
        [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string name,uint access,uint share,ref SecurityAttributes attributes,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr size,IntPtr previous,IntPtr returned);
        [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string workingDirectory,ref StartupEx startup,out ProcessInfo process);
        static void Check(bool ok, string operation) {
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), operation);
        }
        public DurabilityJob() {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException("Native Windows job required");
            job=CreateJobObjectW(IntPtr.Zero,null);
            if(job==null || job.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(),"Create private job");
            ExtendedLimit limit=new ExtendedLimit();
            limit.Basic.Flags=KillOnClose;
            try { Check(SetInformationJobObject(job,9,ref limit,(uint)Marshal.SizeOf(typeof(ExtendedLimit))),"Set owned job kill-on-close"); }
            catch { job.Dispose(); throw; }
        }
        void CheckOpen() { if(job==null || job.IsClosed) throw new ObjectDisposedException("DurabilityJob"); }
        public bool Contains(Process process) {
            lock(gate) { CheckOpen(); bool member; Check(IsProcessInJob(process.Handle,job,out member),"Check owned job membership"); return member; }
        }
        uint Active() {
            lock(gate) { CheckOpen(); Accounting a; Check(QueryInformationJobObject(job,1,out a,(uint)Marshal.SizeOf(typeof(Accounting)),IntPtr.Zero),"Count owned job processes"); return a.ActiveProcesses; }
        }
        public uint ActiveProcesses { get { return Active(); } }
        // New suspended process; no user task, Node or model runs until assignment succeeds.
        // Restrict inherited handles to the three specific stdio handles, no broad inheritable handles.
        public Process StartOwned(string executable,string arguments,string work,string stdout,string stderr) {
            lock(gate) {
                CheckOpen();
                if(rootAttempted || Active()!=0) throw new InvalidOperationException("Job already has a root process or attempt");
                rootAttempted=true;
                executable=Path.GetFullPath(executable);
                work=Path.GetFullPath(work);
                stdout=Path.GetFullPath(stdout); stderr=Path.GetFullPath(stderr);
                if(executable.IndexOf('"')>=0 || !File.Exists(executable) || !Directory.Exists(work) ||
                   !String.Equals(Path.GetDirectoryName(stdout),work,StringComparison.OrdinalIgnoreCase) ||
                   !String.Equals(Path.GetDirectoryName(stderr),work,StringComparison.OrdinalIgnoreCase) ||
                   String.Equals(stdout,stderr,StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Invalid owned process or log path");
                SecurityAttributes sa=new SecurityAttributes(); sa.Length=Marshal.SizeOf(typeof(SecurityAttributes));sa.Inherit=true;
                using(SafeFileHandle input=CreateFileW("NUL",0x80000000,3,ref sa,3,0,IntPtr.Zero))
                using(SafeFileHandle output=CreateFileW(stdout,0x40000000,1,ref sa,1,0x80,IntPtr.Zero))
                using(SafeFileHandle error=CreateFileW(stderr,0x40000000,1,ref sa,1,0x80,IntPtr.Zero)) {
                    if(input.IsInvalid || output.IsInvalid || error.IsInvalid) throw new IOException("Unable to open fresh owned stdio");
                    IntPtr size=IntPtr.Zero, list=IntPtr.Zero, handles=IntPtr.Zero;
                    bool initialized=false, resumed=false; ProcessInfo pi=new ProcessInfo(); Process result=null;
                    try {
                        InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
                        if(size.ToInt64()<=0 || size.ToInt64()>65536) throw new InvalidOperationException("Invalid handle list size");
                        list=Marshal.AllocHGlobal(size);
                        Check(InitializeProcThreadAttributeList(list,1,0,ref size),"Initialize restricted handle list");initialized=true;
                        handles=Marshal.AllocHGlobal(IntPtr.Size*3);
                        Marshal.WriteIntPtr(handles,0,input.DangerousGetHandle());
                        Marshal.WriteIntPtr(handles,IntPtr.Size,output.DangerousGetHandle());
                        Marshal.WriteIntPtr(handles,IntPtr.Size*2,error.DangerousGetHandle());
                        Check(UpdateProcThreadAttribute(list,0,new IntPtr(0x00020002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"Restrict inherited stdio");
                        StartupEx startup=new StartupEx();
                        startup.Info.Size=(uint)Marshal.SizeOf(typeof(StartupEx));startup.Info.Flags=UseStdHandles;
                        startup.Info.Input=input.DangerousGetHandle();startup.Info.Output=output.DangerousGetHandle();startup.Info.Error=error.DangerousGetHandle();startup.Attributes=list;
                        StringBuilder cmd=new StringBuilder("\""+executable+"\" "+arguments);
                        Check(CreateProcessW(executable,cmd,IntPtr.Zero,IntPtr.Zero,true,Suspended|ExtendedStartup|NoWindow,IntPtr.Zero,work,ref startup,out pi),"Create suspended owned root");
                        Check(AssignProcessToJobObject(job,pi.Process),"Assign suspended root to private job");
                        result=Process.GetProcessById(checked((int)pi.ProcessId));
                        if(!Contains(result)) throw new InvalidOperationException("Owned root membership unproven");
                        if(ResumeThread(pi.Thread)==UInt32.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error(),"Resume owned root");
                        resumed=true;
                        return result;
                    } finally {
                        bool cleanupUnproven=false;
                        if(!resumed && pi.Process!=IntPtr.Zero) {
                            // The exact still-suspended handle, never a PID, even on assignment failure.
                            TerminateProcess(pi.Process,1);
                            cleanupUnproven=WaitForSingleObject(pi.Process,5000)!=0;
                        }
                        if(pi.Thread!=IntPtr.Zero) CloseHandle(pi.Thread);
                        if(pi.Process!=IntPtr.Zero) CloseHandle(pi.Process);
                        if(!resumed && result!=null) result.Dispose();
                        if(initialized) DeleteProcThreadAttributeList(list);
                        if(list!=IntPtr.Zero) Marshal.FreeHGlobal(list);
                        if(handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles);
                        if(cleanupUnproven) throw new IOException("Suspended owned-root cleanup unproven; workload was not started");
                    }
                }
            }
        }
        // Sole termination scope is this anonymous job, never any discovered PID.
        public bool Terminate() { lock(gate) { CheckOpen(); return Active()==0 || TerminateJobObject(job,1); } }
        public bool TerminateAndWait(int milliseconds) {
            if(milliseconds<1 || milliseconds>10000) throw new ArgumentOutOfRangeException("milliseconds");
            if(!Terminate()) return false;
            Stopwatch watch=Stopwatch.StartNew();
            do { if(Active()==0) return true; Thread.Sleep(50); } while(watch.ElapsedMilliseconds<milliseconds);
            return Active()==0;
        }
        public void Dispose() { lock(gate) { if(job!=null) { job.Dispose(); job=null; } } }
    }
    public sealed class ThermalGuardReport {
        public long samples, elapsed_ms, max_gap_ms, last_sample_age_ms;
        public int peak_c, limit_c;
        public bool ready, stopped, tripped, termination_succeeded;
        public string reason;
    }
    // Managed worker thread, no PowerShell callback/runspace or synchronous HTTP dependency.
    public sealed class ThermalGuard : IDisposable {
        readonly object gate=new object();
        readonly Func<int> read;
        readonly Func<bool> ownerStop;
        readonly Func<bool> terminate;
        readonly int limit, interval, maxGap;
        readonly CancellationTokenSource cancellation=new CancellationTokenSource();
        readonly ManualResetEvent stop=new ManualResetEvent(false);
        readonly ManualResetEvent first=new ManualResetEvent(false);
        readonly Stopwatch time=Stopwatch.StartNew();
        readonly Thread thread;
        readonly Timer staleTimer;
        long samples,last,maxGapSeen;
        int peak;
        bool ready,stopped,tripped,terminationSucceeded;
        string reason="none";
        public ThermalGuard(Func<int> read,Func<bool> ownerStop,Func<bool> terminate,int limit,int interval,int maxGap) {
            if(read==null || ownerStop==null || terminate==null || limit<60 || limit>80 || interval<20 || maxGap<interval) throw new ArgumentException("Invalid thermal guard");
            this.read=read;this.ownerStop=ownerStop;this.terminate=terminate;this.limit=limit;this.interval=interval;this.maxGap=maxGap;
            thread=new Thread(Run);thread.IsBackground=true;
            // Separate timer can stop the job if a sensor call itself stalls.
            int tick=Math.Max(10, Math.Min(1000,maxGap/4));
            staleTimer=new Timer(CheckStale,null,tick,tick);thread.Start();
        }
        public CancellationToken Token { get { return cancellation.Token; } }
        public bool WaitReady(int timeoutMs) { if(!first.WaitOne(timeoutMs)) return false;lock(gate) {return ready&&!tripped;} }
        void CheckStale(object unused) {
            try {
                if(stop.WaitOne(0)) return;
                bool stale;
                lock(gate) {stale=time.ElapsedMilliseconds-last>maxGap;}
                if(stale && !stop.WaitOne(0)) Trip("sensor-gap");
            } catch (ObjectDisposedException) { }
        }
        void Trip(string why) {
            lock(gate) { if(tripped) return;tripped=true;reason=why;}
            bool done=false;
            try { done=terminate(); } catch {}
            lock(gate) { terminationSucceeded=done;}
            try { cancellation.Cancel(); } catch {}
            first.Set();stop.Set();
        }
        void Run() {
            try {
                while(!stop.WaitOne(0)) {
                    if(ownerStop()) {Trip("owner-stop");break;}
                    int value;
                    try {value=read();} catch {Trip("sensor-unavailable");break;}
                    long now=time.ElapsedMilliseconds;
                    lock(gate) {
                        long gap=now-last; maxGapSeen=Math.Max(maxGapSeen,gap); last=now; samples++;peak=Math.Max(peak,value);
                        if(value>=0 && value<limit && gap<=maxGap) ready=true;
                    }
                    if(value<0 || value>120) {Trip("sensor-invalid");break;}
                    if(value>=limit) {Trip("thermal-limit");break;}
                    if(maxGapSeen>maxGap) {Trip("sensor-gap");break;}
                    first.Set();
                    long next=now+interval;
                    while(time.ElapsedMilliseconds<next && !stop.WaitOne(100)) {
                        if(ownerStop()) {Trip("owner-stop");break;}
                    }
                }
            } catch { Trip("monitor-error"); }
            finally { lock(gate) {stopped=true;} first.Set(); }
        }
        public ThermalGuardReport Snapshot() {
            lock(gate) {return new ThermalGuardReport{samples=samples,elapsed_ms=time.ElapsedMilliseconds,max_gap_ms=maxGapSeen,last_sample_age_ms=time.ElapsedMilliseconds-last,peak_c=peak,limit_c=limit,ready=ready,stopped=stopped,tripped=tripped,termination_succeeded=terminationSucceeded,reason=reason};}
        }
        readonly object finishGate=new object();
        bool timerDisposed,timerDrained;
        public bool Finish(int timeoutMs) {
            lock(finishGate) {
                stop.Set();
                if(!timerDisposed) {
                    timerDisposed=true;
                    using(ManualResetEvent drained=new ManualResetEvent(false)) {
                        timerDrained=staleTimer.Dispose(drained) && drained.WaitOne(3000);
                    }
                }
                return thread.Join(timeoutMs)&&timerDrained;
            }
        }
        // Read only the exact preselected local NVIDIA tool. No clocks, fan,
        // power or driver modification. A missing/ambiguous reading refuses.
        public static int ReadNvidiaTemperature(string executable) {
            using(Process p=new Process()) {
                p.StartInfo=new ProcessStartInfo(executable,"--query-gpu=index,temperature.gpu --format=csv,noheader,nounits");
                p.StartInfo.UseShellExecute=false;p.StartInfo.CreateNoWindow=true;
                p.StartInfo.RedirectStandardOutput=true;p.StartInfo.RedirectStandardError=true;
                if(!p.Start()) throw new IOException("No thermal sensor process");
                Task<string> output=p.StandardOutput.ReadToEndAsync(), error=p.StandardError.ReadToEndAsync();
                if(!p.WaitForExit(5000)) {try{p.Kill();p.WaitForExit(1000);}catch{} throw new TimeoutException("Thermal sensor timeout");}
                if(!Task.WaitAll(new Task[]{output,error},1000) || p.ExitCode!=0 || output.Result.Length>4096 || error.Result.Length>4096) throw new IOException("Thermal observation unavailable");
                return ParseNvidiaTemperature(output.Result);
            }
        }
        public static int ParseNvidiaTemperature(string text) {
            if(text==null || text.Length>4096) throw new IOException("Thermal observation unavailable");
            string[] rows=text.Trim().Split(new char[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            if(rows.Length!=1) throw new IOException("Ambiguous thermal observation");
            string[] cols=rows[0].Split(',');
            decimal measured;
            if(cols.Length!=2 || cols[0].Trim()!="0" ||
               !System.Text.RegularExpressions.Regex.IsMatch(cols[1].Trim(), @"\A[0-9]{1,3}(?:\.[0-9]{1,6})?\z") ||
               !Decimal.TryParse(cols[1].Trim(),NumberStyles.AllowDecimalPoint,CultureInfo.InvariantCulture,out measured) ||
               measured<0 || measured>120) throw new IOException("Invalid thermal observation");
            return (int)Math.Ceiling(measured);
        }
        public static bool HasStopMarker(string stopPath) {
            // Treat a directory, file or reparse entry as stop; an inaccessible
            // parent is a monitor failure, never interpreted as approval.
            if(!Path.IsPathRooted(stopPath)||Path.GetFileName(stopPath)!="stop-durability.request"||
                !Directory.Exists(Path.GetDirectoryName(stopPath))) throw new IOException("Private stop marker directory unavailable");
            try { File.GetAttributes(stopPath); return true; }
            catch(FileNotFoundException) { return false; }
        }
        public static ThermalGuard StartNvidia(string executable,string stopPath,DurabilityJob job,int limit) {
            if(!Path.IsPathRooted(executable)||!File.Exists(executable)||job==null||HasStopMarker(stopPath)) throw new ArgumentException("Invalid private monitor inputs or owner stop");
            return new ThermalGuard(delegate{return ReadNvidiaTemperature(executable);},delegate{return HasStopMarker(stopPath);},delegate{return job.Terminate();},limit,10000,30000);
        }
        public void Dispose() {
            if(Finish(7000)) {first.Dispose();stop.Dispose();cancellation.Dispose();}
        }
    }
    // Synthetic controls use the same managed worker and cancellation logic,
    // never the NVIDIA executable. The physical entry point cannot select this.
    public sealed class ThermalGuardControl : IDisposable {
        public volatile int Temperature=70;
        public volatile bool FailRead,OwnerStop;
        public volatile int DelayMs;
        int stops;
        readonly DurabilityJob job;
        public readonly ThermalGuard Guard;
        public ThermalGuardControl(DurabilityJob job,int interval,int maxGap) {
            this.job=job;
            Guard=new ThermalGuard(Read,delegate{return OwnerStop;},Terminate,80,interval,maxGap);
        }
        int Read() {int delay=DelayMs;if(delay>0) Thread.Sleep(delay);if(FailRead) throw new IOException("Synthetic sensor failure");return Temperature;}
        bool Terminate() {Interlocked.Increment(ref stops);return job==null || job.Terminate();}
        public int Stops {get {return Interlocked.CompareExchange(ref stops,0,0);}}
        public void Dispose() {Guard.Dispose();}
    }
}
'@
    }
}
function Get-DurabilityRequestBudget([double]$Elapsed,[double]$ThermalAt) {
    Require (-not [double]::IsNaN($Elapsed) -and -not [double]::IsInfinity($Elapsed) -and
        -not [double]::IsNaN($ThermalAt) -and -not [double]::IsInfinity($ThermalAt) -and
        $Elapsed -ge $ThermalAt -and $ThermalAt -ge 0) 'Invalid durability request monotonic timing'
    $remaining=[Math]::Floor((25.0-($Elapsed-$ThermalAt))*1000.0)
    Require ($remaining -ge 1) 'Durability thermal observation too old for another request'
    [int][Math]::Min(10000.0,$remaining)
}
function Parse-DurabilityThermal([string]$Text,[int]$Limit) {
    $rows=@($Text -split '\r?\n' | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
    Require ($rows.Count -eq 1 -and $Text.Length -le 4096) 'Durability thermal observation must contain exactly one device'
    $row=@($rows[0] -split ',' | ForEach-Object {$_.Trim()})
    Require ($row.Count -eq 3 -and $row[0] -ceq '0' -and $row[1] -cmatch '\A[0-9]{1,3}(?:\.[0-9]{1,6})?\z') 'Durability thermal telemetry unavailable'
    $measured=[decimal]0
    Require ([decimal]::TryParse($row[1],[Globalization.NumberStyles]::AllowDecimalPoint,[Globalization.CultureInfo]::InvariantCulture,[ref]$measured) -and $measured -ge 0 -and $measured -le 120) 'Invalid measured GPU temperature'
    $temp=[int][Math]::Ceiling($measured)
    Require ($temp -lt $Limit) 'Owner thermal guard reached; stop isolated GPU endurance'
    $power=$null
    if ($row[2] -notin @('N/A','[Not Supported]')) {
        $value=0.0
        Require ([double]::TryParse($row[2],[Globalization.NumberStyles]::AllowDecimalPoint,[Globalization.CultureInfo]::InvariantCulture,[ref]$value) -and
            -not [double]::IsNaN($value) -and -not [double]::IsInfinity($value) -and $value -ge 0 -and $value -le 1000) 'Invalid measured GPU power'
        $power=$value
    }
    [ordered]@{temperature_c=$temp;power_w=$power}
}
function Read-DurabilityThermal([int]$Limit) {
    $si=New-Object Diagnostics.ProcessStartInfo
    $si.FileName=$script:smi
    $si.Arguments='--query-gpu=index,temperature.gpu,power.draw --format=csv,noheader,nounits'
    $si.UseShellExecute=$false;$si.CreateNoWindow=$true
    $si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    $p=New-Object Diagnostics.Process;$p.StartInfo=$si
    try {
        Require ($p.Start()) 'Cannot launch physical GPU thermal observation'
        $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(5000)) {
            $p.Kill();$null=$p.WaitForExit(5000)
            throw 'Physical thermal observation timed out'
        }
        Require ($p.ExitCode -eq 0) 'Physical GPU thermal observation failed'
        $raw=$out.GetAwaiter().GetResult();$stderr=$err.GetAwaiter().GetResult()
        Require ($stderr.Length -le 4096) 'Unexpected thermal diagnostic size'
        Parse-DurabilityThermal $raw $Limit
    } finally { $p.Dispose() }
}
function Write-DurabilityCheckpoint([string]$Root,[int]$Number,[string]$PriorSha,[object]$Snapshot,[object]$Identity) {
    Require ($Number -ge 1 -and $Number -le 2000 -and $PriorSha -cmatch '^[0-9a-f]{64}$') 'Invalid durability checkpoint sequence'
    $record=[ordered]@{schema=2;scope='incomplete physical GPU observation, not a release or pass';sequence=$Number;
        previous_sha256=$PriorSha;observed_utc=[DateTime]::UtcNow.ToString('o');
        source_sha=$Identity.source_sha;binary_sha256=$Identity.binary_sha256;chat_sha256=$Identity.chat_sha256;
        embedding_sha256=$Identity.embedding_sha256;engine_sha256=$Identity.engine_sha256;
        requested_seconds=86400;elapsed_seconds=[Math]::Round([double]$Snapshot.elapsed_seconds,3);
        cycles=[long]$Snapshot.cycles;chat_input_tokens=[long]$Snapshot.chat_input_tokens;output_tokens=[long]$Snapshot.output_tokens;embedding_tokens=[long]$Snapshot.embedding_tokens;
        gpu_samples=[long]$Snapshot.gpu_samples;temperature_c=[int]$Snapshot.temperature_c;temperature_peak_c=[int]$Snapshot.temperature_peak_c;
        thermal_sample_elapsed_seconds=[Math]::Round([double]$Snapshot.thermal_sample_elapsed_seconds,3);
        maximum_thermal_gap_seconds=[Math]::Round([double]$Snapshot.maximum_thermal_gap_seconds,3);
        power_w=$Snapshot.power_w;power_peak_w=$Snapshot.power_peak_w;device_peak_mib=[long]$Snapshot.device_peak_mib;
        chat_min_dedicated_bytes=[long]$Snapshot.chat_min_dedicated_bytes;embed_min_dedicated_bytes=[long]$Snapshot.embed_min_dedicated_bytes;
        observations=@($Snapshot.observations)}
    Require ($record.observations.Count -ge 1 -and $record.observations.Count -le 1000) 'Invalid durability per-cycle batch'
    # Only numeric observations generated by the owned loop enter each
    # chunk. No request text, model path, PID, host, key or response body.
    foreach ($entry in $record.observations) {
        Require ($entry.Count -eq 15 -and @($entry.Keys | Where-Object {$_ -cnotin @('cycle','chat_end_ms','chat_wall_ms','chat_input_tokens','chat_output_tokens','chat_eval_ns','embed_end_ms','embed_wall_ms','embed_input_tokens','cycle_end_ms','chat_gpu_layers','embed_gpu_layers','owned_engine_processes','non_thinking_observed','gpu')}).Count -eq 0) 'Invalid durability per-cycle schema'
        Require ($entry.cycle -gt 0 -and $entry.chat_input_tokens -gt 0 -and $entry.chat_output_tokens -gt 0 -and $entry.chat_output_tokens -le 64 -and
            $entry.chat_eval_ns -gt 0 -and $entry.embed_input_tokens -gt 0 -and
            $entry.chat_end_ms -gt 0 -and $entry.chat_wall_ms -gt 0 -and -not [double]::IsInfinity([double]$entry.chat_wall_ms) -and
            -not [double]::IsNaN([double]$entry.chat_wall_ms) -and
            ([double]$entry.chat_eval_ns/1000000.0) -le ([double]$entry.chat_wall_ms+2.0) -and
            $entry.embed_end_ms -gt $entry.chat_end_ms -and
            $entry.embed_wall_ms -gt 0 -and $entry.cycle_end_ms -ge $entry.embed_end_ms -and
            $entry.chat_gpu_layers -eq 37 -and $entry.embed_gpu_layers -eq 7 -and $entry.owned_engine_processes -eq 2 -and $entry.non_thinking_observed -is [bool] -and $entry.non_thinking_observed) 'Invalid durability request observation'
        if ($null -ne $entry.gpu) {
            Require ($entry.gpu.Count -eq 6 -and @($entry.gpu.Keys | Where-Object {$_ -cnotin @('observed_ms','temperature_c','power_w','chat_dedicated_bytes','embed_dedicated_bytes','device_used_mib')}).Count -eq 0 -and
                $entry.gpu.observed_ms -ge $entry.embed_end_ms -and $entry.gpu.observed_ms -le $entry.cycle_end_ms -and
                $entry.gpu.chat_dedicated_bytes -gt 0 -and $entry.gpu.embed_dedicated_bytes -gt 0 -and $entry.gpu.device_used_mib -gt 0) 'Invalid durability GPU observation'
        }
    }
    Require ($record.observations[-1].cycle -eq $record.cycles -and [Math]::Abs($record.observations[-1].cycle_end_ms/1000.0-$record.elapsed_seconds) -le 0.002) 'Durability batch does not match checkpoint terminal'
    Require ($record.source_sha -cmatch '^[0-9a-f]{40}$') 'Invalid durability source identity'
    foreach ($key in @('binary_sha256','chat_sha256','embedding_sha256','engine_sha256')) { Require ($record[$key] -cmatch '^[0-9a-f]{64}$') 'Invalid durability pinned identity' }
    Require (-not [double]::IsNaN($record.elapsed_seconds) -and -not [double]::IsInfinity($record.elapsed_seconds) -and $record.elapsed_seconds -gt 0 -and $record.cycles -gt 0 -and $record.chat_input_tokens -gt 0 -and $record.output_tokens -gt 0 -and
        $record.embedding_tokens -gt 0 -and $record.gpu_samples -gt 0 -and $record.temperature_c -ge 0 -and
        $record.thermal_sample_elapsed_seconds -ge 0 -and $record.thermal_sample_elapsed_seconds -le $record.elapsed_seconds -and
        ($record.elapsed_seconds-$record.thermal_sample_elapsed_seconds) -le 30 -and
        $record.maximum_thermal_gap_seconds -ge 0 -and $record.maximum_thermal_gap_seconds -le 30 -and
        $record.temperature_peak_c -ge $record.temperature_c -and $record.chat_min_dedicated_bytes -gt 0 -and
        $record.embed_min_dedicated_bytes -gt 0) 'Invalid incomplete durability observation'
    $path=Join-Path $Root ('checkpoint-{0:D4}.json' -f $Number)
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($record | ConvertTo-Json -Depth 8 -Compress))
    Require ($bytes.Length -le 524288) 'Durability checkpoint exceeds observation bound'
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
# This is an ordinary baseline timing/sensor summary, NOT a full-day watchdog.
function New-D20BaselineThermalRecord([object[]]$Rows,[double]$Elapsed,[int]$GpuSamples) {
    Require ($GpuSamples -gt 0 -and $Rows.Count -eq $GpuSamples+1) 'D20 baseline thermal samples must cover initial and every GPU sample'
    $previous=0.0;$peak=0;$gap=0.0
    for ($i=0;$i -lt $Rows.Count;$i++) {
        $row=$Rows[$i];$at=[double]$row.observed_seconds
        Require (-not [double]::IsNaN($at) -and -not [double]::IsInfinity($at) -and $at -ge $previous -and ($i -eq 0 -or $at -gt $previous) -and $at -le $Elapsed -and $row.temperature_c -is [int] -and $row.temperature_c -ge 0 -and $row.temperature_c -lt 75) 'D20 baseline invalid thermal observation'
        $peak=[Math]::Max($peak,[int]$row.temperature_c);$gap=[Math]::Max($gap,$at-$previous);$previous=$at
    }
    $gap=[Math]::Max($gap,$Elapsed-$previous)
    Require ($gap -gt 0 -and $gap -le 30.0) 'D20 baseline thermal sampling gap'
    [ordered]@{limit_c=75;independent_watchdog=$false;observations=$Rows;peak_c=$peak;maximum_gap_seconds=[Math]::Round($gap,3)}
}
function Run-GpuEndurance([string]$ChatAlias,[string]$EmbedAlias,[int]$Seconds) {
    $chatPid=[int]$script:report.chat.process_id
    $embedPid=[int]$script:report.embedding.process_id
    Require ($chatPid -ne $embedPid) 'Distinct GPU processes required'
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $wall=[DateTime]::UtcNow
    $last=0.0; $cycle=0; $tokens=0L; $chatInputs=0L; $evalNs=0.0; $embedTokens=0L; $samples=0
    $chatLatencies=New-Object 'System.Collections.Generic.List[double]'
    $embedLatencies=New-Object 'System.Collections.Generic.List[double]'
    $maxDevice=0L; $minChat=[long]::MaxValue; $minEmbed=[long]::MaxValue
    $nextSample=0.0
    $script:report.endurance=[ordered]@{result='incomplete';requested_seconds=$Seconds;completed_cycles=0;start_utc=$wall.ToString('o');scope='continuous isolated physical GPU test; sequential text/embedding, not concurrent production SLA'}
    $checkpointCount=0;$checkpointAt=0.0;$nextCheckpoint=0.0;$checkpointHash=('0'*64)
    $thermal=$null;$peakTemperature=0;$peakPower=$null;$thermalAt=0.0;$maxThermalGap=0.0
    $d20Baseline=($D20GpuProfile -ceq 'rtx3080-10gb-62147' -and $Seconds -eq 900 -and -not $DurabilityEvidence)
    $thermalGuarded=($DurabilityEvidence -or $d20Baseline)
    $baselineThermalRows=New-Object 'System.Collections.Generic.List[object]'
    $checkpointRoot=$null;$identity=$null
    $observations=New-Object 'System.Collections.Generic.List[object]'
    if ($DurabilityEvidence) {
        $checkpointRoot=Join-Path $script:work 'durability-checkpoints'
        Require (-not (Test-Path -LiteralPath $checkpointRoot)) 'Refuse existing durability checkpoint directory'
        [IO.Directory]::CreateDirectory($checkpointRoot) | Out-Null
        $identity=[ordered]@{source_sha=$script:report.source_sha;binary_sha256=$script:report.binary_sha256;
            chat_sha256=$script:chatPin;embedding_sha256=$script:embedPin;engine_sha256=$script:report.engine.executable_sha256}
        $script:report.endurance.durability_evidence_requested=$true
        $script:report.endurance.thermal_limit_c=$ThermalLimitC
        $script:report.endurance.checkpoints=0
        $script:report.endurance.checkpoint_scope='incomplete observations; final report and owner unload still required'
        $thermal=Read-DurabilityThermal $ThermalLimitC
        $thermalAt=$clock.Elapsed.TotalSeconds
        $peakTemperature=[int]$thermal.temperature_c
        $peakPower=$thermal.power_w
        $maxThermalGap=$thermalAt
        $script:report.endurance.initial_thermal=[ordered]@{observed_ms=[Math]::Round($thermalAt*1000,3);temperature_c=[int]$thermal.temperature_c;power_w=$thermal.power_w}
    } elseif ($d20Baseline) {
        $thermal=Read-DurabilityThermal 75
        $thermalAt=$clock.Elapsed.TotalSeconds
        Require ($thermalAt -le 30.0) 'D20 baseline initial thermal sampling gap'
        $baselineThermalRows.Add([ordered]@{observed_seconds=[Math]::Round($thermalAt,3);temperature_c=[int]$thermal.temperature_c})
    }
    do {
        $cycle++
        $t=[Diagnostics.Stopwatch]::StartNew()
        $request=@{model=$ChatAlias;prompt="Summarize practical ways to keep computers cool. Test sequence $cycle.";stream=$false;keep_alive='5m';options=@{num_gpu=-1;num_predict=64;temperature=0;seed=0;num_ctx=1024}}
        $budget=0
        if ($DurabilityEvidence) {
            $request.think=$false
        }
        if ($thermalGuarded) { $budget=Get-DurabilityRequestBudget $clock.Elapsed.TotalSeconds $thermalAt }
        $chatResult=Json-Api '/api/generate' $request -DeadlineMilliseconds $budget
        $t.Stop()
        Require ($chatResult.done -eq $true -and -not [string]::IsNullOrWhiteSpace($chatResult.response) -and $chatResult.eval_count -gt 0 -and $chatResult.eval_duration -gt 0 -and $chatResult.prompt_eval_count -gt 0) 'GPU endurance text/token timing missing'
        if ($DurabilityEvidence) {
            Require ($chatResult.response -is [string] -and $chatResult.response -notmatch '(?i)</?think>' -and
                (-not $chatResult.PSObject.Properties['thinking'] -or [string]::IsNullOrWhiteSpace([string]$chatResult.thinking))) 'Durability response exposed thinking despite hard disable'
        }
        $chatInputs+=[long]$chatResult.prompt_eval_count
        $chatLatencies.Add($t.Elapsed.TotalMilliseconds)
        $tokens+=[long]$chatResult.eval_count; $evalNs+=[double]$chatResult.eval_duration
        Check-ContinuousWindow $clock.Elapsed.TotalSeconds (([DateTime]::UtcNow-$wall).TotalSeconds) $last 60
        $last=$clock.Elapsed.TotalSeconds
        $chatEnd=[Math]::Round($last*1000,3)
        $chatWall=[Math]::Round($t.Elapsed.TotalMilliseconds,3)
        if ($DurabilityEvidence) {
            Require (([double]$chatResult.eval_duration/1000000.0) -le ($chatWall+2.0)) 'Durability engine decode duration exceeds measured request wall time'
        }
        $t.Restart()
        $budget=if ($thermalGuarded) { Get-DurabilityRequestBudget $clock.Elapsed.TotalSeconds $thermalAt } else {0}
        $vectorResult=Json-Api '/api/embed' @{model=$EmbedAlias;input=@("Local GPU endurance sequence $cycle","Fixed vector test $cycle");truncate=$false;keep_alive='5m';options=@{num_gpu=-1;num_ctx=1024}} -DeadlineMilliseconds $budget
        $t.Stop()
        Check-EmbeddingResult $vectorResult
        $embedLatencies.Add($t.Elapsed.TotalMilliseconds)
        $embedTokens+=[long]$vectorResult.prompt_eval_count
        Check-ContinuousWindow $clock.Elapsed.TotalSeconds (([DateTime]::UtcNow-$wall).TotalSeconds) $last 60
        $last=$clock.Elapsed.TotalSeconds
        $embedEnd=[Math]::Round($last*1000,3)
        $embedWall=[Math]::Round($t.Elapsed.TotalMilliseconds,3)
        $gpuRow=$null

        # Every cycle verifies actual model identity/full GPU layers and both
        # original owned process IDs. Periodically re-measure independent VRAM.
        $budget=if ($thermalGuarded) { Get-DurabilityRequestBudget $clock.Elapsed.TotalSeconds $thermalAt } else {0}
        $chatLayers=Check-Resident $ChatAlias $script:chatPin ([int]$script:report.chat.gpu_layers) -ObserveLayers:$DurabilityEvidence -DeadlineMilliseconds $budget
        $budget=if ($thermalGuarded) { Get-DurabilityRequestBudget $clock.Elapsed.TotalSeconds $thermalAt } else {0}
        $embedLayers=Check-Resident $EmbedAlias $script:embedPin ([int]$script:report.embedding.gpu_layers) -ObserveLayers:$DurabilityEvidence -DeadlineMilliseconds $budget
        $children=@(Children)
        Require ($children.Count -eq 2 -and $chatPid -in $children -and $embedPid -in $children) 'GPU endurance owned process continuity lost'
        if ($clock.Elapsed.TotalSeconds -ge $nextSample -or $clock.Elapsed.TotalSeconds -ge $Seconds) {
            $chatMemory=GpuMemory $chatPid; $embedMemory=GpuMemory $embedPid; $device=Device
            $minChat=[Math]::Min($minChat,[long]$chatMemory.dedicated_bytes);$minEmbed=[Math]::Min($minEmbed,[long]$embedMemory.dedicated_bytes)
            $maxDevice=[Math]::Max($maxDevice,[long]$device.used_mib); $samples++
            if ($DurabilityEvidence) {
                Check-DurabilityDevice $script:report.device_before $device
                Require ($clock.Elapsed.TotalSeconds-$thermalAt -le 30.0) 'Durability thermal sampling gap'
                $thermal=Read-DurabilityThermal $ThermalLimitC
                $nowThermal=$clock.Elapsed.TotalSeconds
                Require ($nowThermal-$thermalAt -le 30.0) 'Durability thermal sampling gap'
                $maxThermalGap=[Math]::Max($maxThermalGap,$nowThermal-$thermalAt)
                $thermalAt=$nowThermal
                $peakTemperature=[Math]::Max($peakTemperature,[int]$thermal.temperature_c)
                if ($null -ne $thermal.power_w) {
                    $peakPower=if ($null -eq $peakPower) {[double]$thermal.power_w} else {[Math]::Max($peakPower,[double]$thermal.power_w)}
                }
                $gpuRow=[ordered]@{observed_ms=[Math]::Round($thermalAt*1000,3);temperature_c=[int]$thermal.temperature_c;power_w=$thermal.power_w;
                    chat_dedicated_bytes=[long]$chatMemory.dedicated_bytes;embed_dedicated_bytes=[long]$embedMemory.dedicated_bytes;device_used_mib=[long]$device.used_mib}
            } elseif ($d20Baseline) {
                Check-DurabilityDevice $script:report.device_before $device
                Require ($clock.Elapsed.TotalSeconds-$thermalAt -le 30.0) 'D20 baseline thermal sampling gap'
                $thermal=Read-DurabilityThermal 75
                $nowThermal=$clock.Elapsed.TotalSeconds
                Require ($nowThermal-$thermalAt -le 30.0) 'D20 baseline thermal sampling gap'
                $thermalAt=$nowThermal
                $baselineThermalRows.Add([ordered]@{observed_seconds=[Math]::Round($thermalAt,3);temperature_c=[int]$thermal.temperature_c})
            }
            $nextSample=$clock.Elapsed.TotalSeconds+15
        }
        Check-ContinuousWindow $clock.Elapsed.TotalSeconds (([DateTime]::UtcNow-$wall).TotalSeconds) $last 60
        $last=$clock.Elapsed.TotalSeconds
        $script:report.endurance.completed_cycles=$cycle
        $script:report.endurance.elapsed_seconds=[Math]::Round($last,3)
        $script:report.endurance.output_tokens=$tokens
        $script:report.endurance.embedding_tokens=$embedTokens
        if ($DurabilityEvidence) {
            # Recorded only after both actual request terminals, full-layer
            # residency and both original owned process identities passed.
            $observations.Add([ordered]@{cycle=$cycle;chat_end_ms=$chatEnd;chat_wall_ms=$chatWall;
                chat_input_tokens=[long]$chatResult.prompt_eval_count;chat_output_tokens=[long]$chatResult.eval_count;chat_eval_ns=[long]$chatResult.eval_duration;
                embed_end_ms=$embedEnd;embed_wall_ms=$embedWall;embed_input_tokens=[long]$vectorResult.prompt_eval_count;
                cycle_end_ms=[Math]::Round($last*1000,3);chat_gpu_layers=$chatLayers;embed_gpu_layers=$embedLayers;
                owned_engine_processes=$children.Count;non_thinking_observed=$true;gpu=$gpuRow})
        }
        if ($DurabilityEvidence -and ($last -ge $nextCheckpoint -or $last -ge $Seconds)) {
            Require ($null -ne $thermal -and $last-$checkpointAt -le 75.0) 'Durability checkpoint sampling gap'
            $checkpointCount++
            $snapshot=[ordered]@{elapsed_seconds=$last;cycles=$cycle;chat_input_tokens=$chatInputs;output_tokens=$tokens;embedding_tokens=$embedTokens;
                gpu_samples=$samples;temperature_c=$thermal.temperature_c;temperature_peak_c=$peakTemperature;
                thermal_sample_elapsed_seconds=$thermalAt;maximum_thermal_gap_seconds=$maxThermalGap;
                power_w=$thermal.power_w;power_peak_w=$peakPower;device_peak_mib=$maxDevice;
                chat_min_dedicated_bytes=$minChat;embed_min_dedicated_bytes=$minEmbed;observations=$observations.ToArray()}
            $checkpointHash=Write-DurabilityCheckpoint $checkpointRoot $checkpointCount $checkpointHash $snapshot $identity
            $observations.Clear()
            $checkpointAt=$last;$nextCheckpoint=$last+60.0
            $script:report.endurance.checkpoints=$checkpointCount
            $script:report.endurance.checkpoint_chain_sha256=$checkpointHash
            $script:report.endurance.temperature_peak_c=$peakTemperature
            $script:report.endurance.maximum_thermal_gap_seconds=[Math]::Round($maxThermalGap,3)
            $script:report.endurance.power_peak_w=$peakPower
        }
        if ($clock.Elapsed.TotalSeconds -lt $Seconds) { Start-Sleep -Milliseconds 200 }
    } while ($last -lt $Seconds)
    Require ($cycle -gt 0 -and $samples -gt 0 -and $last -ge $Seconds) 'Incomplete GPU endurance'
    if ($DurabilityEvidence) {
        Require ($checkpointCount -ge [Math]::Ceiling($Seconds/75.0) -and $checkpointAt -ge $Seconds -and $checkpointHash -cmatch '^[0-9a-f]{64}$' -and $observations.Count -eq 0) 'Incomplete durability evidence chain'
    }
    if ($d20Baseline) {
        Require ($last-$thermalAt -le 30.0) 'D20 baseline final thermal sampling gap'
        $script:report.endurance.d20_baseline_thermal=New-D20BaselineThermalRecord ($baselineThermalRows.ToArray()) ([Math]::Round($last,3)) $samples
    }
    $clock.Stop()
    $script:report.endurance.result='pass'
    $script:report.endurance.wall_seconds=[Math]::Round(([DateTime]::UtcNow-$wall).TotalSeconds,3)
    $script:report.endurance.chat_requests=$cycle
    if ($DurabilityEvidence) { $script:report.endurance.chat_input_tokens=$chatInputs }
    $script:report.endurance.embedding_requests=$cycle
    $script:report.endurance.embedding_vectors=2*$cycle
    $script:report.endurance.chat_latency_p95_ms=P95 ($chatLatencies.ToArray())
    $script:report.endurance.embedding_latency_p95_ms=P95 ($embedLatencies.ToArray())
    $script:report.endurance.chat_decode_tokens_per_second=[Math]::Round($tokens*1e9/$evalNs,3)
    $script:report.endurance.device_peak_mib=$maxDevice
    $script:report.endurance.chat_min_dedicated_bytes=$minChat
    $script:report.endurance.embed_min_dedicated_bytes=$minEmbed
    $script:report.endurance.gpu_samples=$samples
    $script:report.endurance.unload_pending=$true
}
# Separate product-answer evidence; the physical GPU and endurance gates
# remain unchanged. Never preserve any generated reasoning or raw text.
function New-FixedProductRequest([string]$Alias) {
    # Hard, explicit API switch, not a soft /no_think prompt suffix.
    @{model=$Alias;prompt='What is 7 times 8? Respond only with one JSON object having the numeric key "answer". No explanation.';think=$false;stream=$false;keep_alive='5m';options=@{num_gpu=-1;num_predict=128;temperature=0;seed=0;num_ctx=1024}}
}
function Check-FixedProductAnswer([object]$Response) {
    $raw=if ($Response.PSObject.Properties['response'] -and $Response.response -is [string]) {$Response.response.Trim()} else {''}
    $format='\A\{\s*"answer"\s*:\s*56\s*\}\z'
    $marker=[regex]::IsMatch($raw,'(?i)</?think>')
    $visible=$raw
    $closed=[regex]::Match($raw,'(?is)\A\s*(?:<think>)?(?<thought>.*?)</think>\s*(?<answer>.*)\z')
    if ($closed.Success) { $visible=$closed.Groups['answer'].Value.Trim() }
    $separate=$Response.PSObject.Properties['thinking'] -and -not [string]::IsNullOrWhiteSpace([string]$Response.thinking)
    $finalCorrect=[regex]::IsMatch($visible,$format)
    $rawCorrect=[regex]::IsMatch($raw,$format)
    $complete=$Response.PSObject.Properties['done'] -and $Response.done -is [bool] -and $Response.done
    $timings=$Response.PSObject.Properties['eval_count'] -and $Response.PSObject.Properties['eval_duration'] -and $Response.PSObject.Properties['prompt_eval_count'] -and $Response.eval_count -gt 0 -and $Response.eval_duration -gt 0 -and $Response.prompt_eval_count -gt 0
    $valid=$complete -and $timings -and $rawCorrect -and -not $separate
    [ordered]@{
        result=if ($valid) {'pass'} else {'fail'}
        route='/api/generate';stream=$false;non_thinking_requested=$true
        completed=[bool]$complete;token_timings_present=[bool]$timings
        final_answer_correct=$finalCorrect;raw_json_correct=$rawCorrect
        thinking_marker_visible=$marker;separate_thinking_present=[bool]$separate
        non_thinking_observed=([bool]$rawCorrect -and -not $marker -and -not $separate)
        output_tokens=if ($timings) {[int]$Response.eval_count} else {0}
        decode_tokens_per_second=if ($timings) {[Math]::Round(([double]$Response.eval_count*1e9/[double]$Response.eval_duration),3)} else {0}
    }
}
# Explicit owner-run synthetic workload, authenticated loopback only.
# Only numeric terminal evidence leaves this process; never return raw text.
function Shared-Integer([object]$Value) {
    Require (($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -le 1000000) 'Invalid small-workload integer counter'
    [long]$Value
}
function Shared-Counters([object]$Consent) {
    $o=$Consent.shared_usage_observation
    Require ((Shared-Integer $o.schema) -eq 1 -and $o.available -is [bool] -and $o.available -and $o.reset_on_restart -is [bool] -and $o.reset_on_restart -and $o.scope -ceq 'process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment') 'Invalid owner shared usage observation'
    Require (@($o.chat.PSObject.Properties).Count -eq 3 -and @($o.embedding.PSObject.Properties).Count -eq 2) 'Unexpected shared counter schema'
    [ordered]@{jobs=(Shared-Integer $o.chat.completed_jobs);input=(Shared-Integer $o.chat.input_tokens);output=(Shared-Integer $o.chat.output_tokens);embedding_jobs=(Shared-Integer $o.embedding.completed_jobs);embedding_input=(Shared-Integer $o.embedding.input_tokens)}
}
function Shared-Usage([object]$Usage) {
    $inputTokens=Shared-Integer $Usage.prompt_tokens
    $outputTokens=Shared-Integer $Usage.completion_tokens
    $total=Shared-Integer $Usage.total_tokens
    Require ($inputTokens -gt 0 -and $outputTokens -gt 0 -and $outputTokens -le 64 -and $total -eq $inputTokens+$outputTokens) 'Invalid real Worker terminal token totals'
    $pd=$Usage.prompt_tokens_details;$cd=$Usage.completion_tokens_details
    Require (@($pd.PSObject.Properties).Count -eq 2 -and @($cd.PSObject.Properties).Count -eq 4) 'Invalid Worker token detail schema'
    foreach ($name in @('cached_tokens','audio_tokens')) { Require ((Shared-Integer $pd.$name) -eq 0) 'Nonzero unsupported Worker prompt detail' }
    foreach ($name in @('reasoning_tokens','audio_tokens','accepted_prediction_tokens','rejected_prediction_tokens')) { Require ((Shared-Integer $cd.$name) -eq 0) 'Nonzero unsupported Worker completion detail' }
    [ordered]@{input=$inputTokens;output=$outputTokens;total=$total}
}
function Shared-ObservedTerminal([object]$Usage,[object]$Observation,[string]$Finish) {
    $u=Shared-Usage $Usage
    Require ($null -ne $Observation -and @($Observation.PSObject.Properties).Count -eq 5 -and
        (Shared-Integer $Observation.schema) -eq 1 -and $Observation.contract -ceq 'fixed-qwen-visible-text-v1') 'Missing or invalid fixed Qwen token observation'
    $sampled=Shared-Integer $Observation.sampled_output_tokens
    $visible=Shared-Integer $Observation.visible_output_tokens
    Require ($sampled -gt 0 -and $sampled -le 64 -and $visible -eq $u.output -and
        (($Finish -ceq 'stop' -and $Observation.engine_stop_type -cin @('eos','word')) -or
        ($Finish -ceq 'length' -and $Observation.engine_stop_type -ceq 'limit'))) 'Fixed Qwen sampled/visible or stop observation mismatch'
    $u['sampled_output']=$sampled
    $u['engine_stop_type']=[string]$Observation.engine_stop_type
    $u
}
function Shared-Delta([object]$Before,[object]$After,[object]$Usage) {
    Require ($Before.embedding_jobs -eq 0 -and $After.embedding_jobs -eq 0 -and $Before.embedding_input -eq 0 -and $After.embedding_input -eq 0 -and $After.jobs -eq $Before.jobs+1 -and $After.input -eq $Before.input+$Usage.input -and $After.output -eq $Before.output+$Usage.sampled_output) 'Owner counters do not reconcile with one actual shared terminal'
}
function Shared-Same([object]$A,[object]$B) {
    foreach ($name in @('jobs','input','output','embedding_jobs','embedding_input')) { Require ($A.$name -eq $B.$name) 'Non-shared or refused work changed owner counters' }
}
function Shared-FixedAnswer([string]$Text,[string]$Finish) {
    # Check exact unmodified visible text (no normalization or stripping).
    Require ($Finish -ceq 'stop' -and $Text -cmatch '\A[ \t\r\n]*\{[ \t\r\n]*"answer"[ \t\r\n]*:[ \t\r\n]*56[ \t\r\n]*\}[ \t\r\n]*\z') 'Fixed shared JSON answer or finish differs'
}
function Shared-NoReasoning([object]$Message) {
    foreach ($n in @('thinking','reasoning_content')) {
        if ($Message.PSObject.Properties[$n]) { Require ([string]::IsNullOrEmpty([string]$Message.$n)) 'Separate shared thinking present' }
    }
}
function Shared-JsonTerminal([object]$Data,[string]$Alias,[bool]$Fixed=$false) {
    Require ($Data.model -ceq $Alias -and @($Data.choices).Count -eq 1 -and $Data.choices[0].finish_reason -in @('stop','length') -and $Data.choices[0].message.content -is [string] -and -not [string]::IsNullOrWhiteSpace($Data.choices[0].message.content)) 'Missing real Worker JSON completion'
    Shared-NoReasoning $Data.choices[0].message
    if ($Fixed) { Shared-FixedAnswer $Data.choices[0].message.content $Data.choices[0].finish_reason }
    Require ($null -ne $Data.PSObject.Properties['burncloud_token_observation']) 'Missing or invalid fixed Qwen token observation'
    $u=Shared-ObservedTerminal $Data.usage $Data.burncloud_token_observation $Data.choices[0].finish_reason
    # Only retain the already accepted fixed synthetic answer; never a
    # failed response, arbitrary input, raw thinking or a customer prompt.
    if ($Fixed) { $u['fixed_answer']=[string]$Data.choices[0].message.content }
    $u
}
function Shared-SseTerminal([string]$Raw,[string]$Alias,[bool]$Fixed=$false) {
    $done=$false;$usage=$null;$finish=$false;$finishReason=$null;$textSeen=$false;$text=[Text.StringBuilder]::new()
    Require ($Raw.Length -le 2000000) 'Unexpected Worker SSE size'
    foreach ($line in ($Raw -split '\r?\n')) {
        if ($line -eq '') { continue }
        Require (-not $done -and $line.StartsWith('data: ')) 'Invalid Worker SSE framing'
        $payload=$line.Substring(6)
        if ($payload -ceq '[DONE]') { $done=$true;continue }
        $f=$payload|ConvertFrom-Json
        Require ($f.model -ceq $Alias) 'Worker SSE model mismatch'
        if ($f.PSObject.Properties['usage'] -and $null -ne $f.usage) {
            Require ($null -eq $usage -and $finish -and @($f.choices).Count -eq 0) 'Duplicate or premature Worker SSE usage'
            Require ($null -ne $f.PSObject.Properties['burncloud_token_observation']) 'Missing or invalid fixed Qwen token observation'
            $usage=Shared-ObservedTerminal $f.usage $f.burncloud_token_observation $finishReason
        } else {
            Require ($null -eq $usage -and -not $finish -and @($f.choices).Count -eq 1) 'Unexpected Worker SSE choice'
            Require (-not $f.PSObject.Properties['burncloud_token_observation']) 'Premature Worker token observation'
            $ch=$f.choices[0]
            Shared-NoReasoning $ch.delta
            if ($ch.delta.PSObject.Properties['content'] -and $ch.delta.content -is [string]) {
                $null=$text.Append($ch.delta.content)
                if (-not [string]::IsNullOrWhiteSpace($ch.delta.content)) { $textSeen=$true }
            }
            if ($null -ne $ch.finish_reason) { Require ($ch.finish_reason -in @('stop','length')) 'Unexpected Worker SSE terminal';$finish=$true;$finishReason=$ch.finish_reason }
        }
    }
    Require ($done -and $finish -and $textSeen -and $null -ne $usage) 'Incomplete real Worker SSE completion'
    if ($Fixed) { Shared-FixedAnswer ($text.ToString()) $finishReason; $usage['fixed_answer']=$text.ToString() }
    $usage
}
function Shared-Request([string]$Path,[object]$Body=$null,[bool]$Authenticated=$true,[string]$Pin='',[string]$Trace='') {
    Require ($script:workerBase -match '^http://127\.0\.0\.1:[1-9][0-9]{0,4}$' -and $script:workerBase -cne $script:base -and $Path -in @('/v1/models','/v1/chat/completions','/api/worker/consent')) 'Invalid isolated Worker endpoint'
    $method=if ($null -eq $Body) {[Net.Http.HttpMethod]::Get} else {[Net.Http.HttpMethod]::Post}
    $request=[Net.Http.HttpRequestMessage]::new($method,$script:workerBase+$Path)
    $response=$null
    try {
        if ($Authenticated) { $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:workerFixtureKey) }
        if ($Pin) { $request.Headers.Add('X-BurnCloud-Model-SHA256','sha256:'+$Pin) }
        if ($Trace) {
            Require ($Path -ceq '/v1/chat/completions' -and $Authenticated -and $Trace -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') 'Invalid synthetic attempt trace'
            $request.Headers.Add('x-client-request-id',$Trace)
        }
        if ($null -ne $Body) { $request.Content=[Net.Http.StringContent]::new(($Body|ConvertTo-Json -Compress -Depth 8),[Text.Encoding]::UTF8,'application/json') }
        $response=$script:http.SendAsync($request).GetAwaiter().GetResult()
        $raw=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        Require ($raw.Length -le 2000000) 'Unexpected Worker response size'
        $binding=@{}
        if ($Trace -and [int]$response.StatusCode -eq 200) {
            foreach ($name in @('x-client-request-id','x-burncloud-model-sha256','x-burncloud-serving-profile-sha256','x-burncloud-worker-instance','x-burncloud-worker-consent-epoch')) {
                Require ($response.Headers.Contains($name)) 'Missing correlated Worker response header'
                $values=@($response.Headers.GetValues($name))
                Require ($values.Count -eq 1) 'Duplicate correlated Worker response header'
                $binding[$name]=[string]$values[0]
            }
        }
        [ordered]@{status=[int]$response.StatusCode;raw=$raw;binding=$binding}
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        $request.Dispose()
    }
}
function Shared-Catalog([string]$Alias,[bool]$Ready,[string]$Pin) {
    $r=Shared-Request '/v1/models'
    Require ($r.status -eq 200) 'Authenticated Worker catalog rejected'
    $d=$r.raw|ConvertFrom-Json
    Require ($d.burncloud_readiness_schema -eq 1 -and $d.ready -is [bool] -and $d.ready -eq $Ready) 'Unexpected Worker readiness'
    Require ($d.burncloud_gpu_required -is [bool] -and $d.burncloud_gpu_required -and $d.burncloud_model_pin_required -is [bool] -and $d.burncloud_model_pin_required) 'Worker does not require full GPU and model pin'
    Require ($null -ne $d.PSObject.Properties['burncloud_readiness_observation'] -and $null -ne $d.PSObject.Properties['burncloud_verified_serving_profile_sha256']) 'Authenticated readiness binding unavailable'
    if ($Ready) {
        Require (@($d.data).Count -eq 1 -and $d.data[0].id -ceq $Alias -and $d.data[0].burncloud_model_sha256 -ceq ('sha256:'+$Pin)) 'Worker advertised model pin mismatch'
        $o=$d.burncloud_readiness_observation
        Require ($null -ne $o -and @($o.PSObject.Properties).Count -eq 7 -and (Shared-Integer $o.schema) -eq 1 -and $o.instance_id -is [string] -and $o.instance_id -cmatch '^[0-9a-f]{32}$' -and $o.consent_epoch -is [string] -and $o.consent_epoch -cmatch '^[1-9][0-9]{0,19}$' -and $o.model_sha256 -ceq ('sha256:'+$Pin) -and $o.serving_profile_sha256 -is [string] -and $o.serving_profile_sha256 -cmatch '^sha256:[0-9a-f]{64}$' -and $o.serving_profile_sha256 -ceq $d.burncloud_verified_serving_profile_sha256 -and $o.gpu_required -is [bool] -and $o.gpu_required -and $o.full_gpu_offload_observed -is [bool] -and $o.full_gpu_offload_observed) 'Worker readiness binding is not fully verified'
        $o
    } else {
        Require (@($d.data).Count -eq 0 -and $null -eq $d.burncloud_readiness_observation -and $null -eq $d.burncloud_verified_serving_profile_sha256) 'Closed Worker advertised model, profile or readiness binding'
    }
}
function Shared-Guard([object]$Consent,[string]$Pin,[int]$Limit) {
    $g=$Consent.owner_activation_guard;$t=$Consent.cuda_thermal_admission
    Require ($Consent.owner_activation_in_progress -is [bool] -and -not $Consent.owner_activation_in_progress -and $Consent.model_pin_required -is [bool] -and $Consent.model_pin_required -and $Consent.gpu_required -is [bool] -and $Consent.gpu_required) 'Owner activation or full GPU policy unavailable'
    Require ($null -ne $g -and @($g.PSObject.Properties).Count -eq 4 -and (Shared-Integer $g.schema) -eq 1 -and $g.instance_id -is [string] -and $g.instance_id -cmatch '^[0-9a-f]{32}$' -and $g.revision -is [string] -and $g.revision -cmatch '^(0|[1-9][0-9]{0,19})$' -and $g.model_sha256 -ceq ('sha256:'+$Pin)) 'Invalid fresh owner activation guard'
    Require ($null -ne $t -and @($t.PSObject.Properties).Count -eq 5 -and (Shared-Integer $t.schema) -eq 2 -and (Shared-Integer $t.ceiling_c) -ge 50 -and $t.ceiling_c -le 80 -and $Limit -ge 50 -and $Limit -le $t.ceiling_c) 'Explicit owner temperature exceeds permitted ceiling'
    $g
}
function Shared-CheckBinding([object]$Observation,[object]$Guard,[object]$Consent,[int]$Limit) {
    $t=$Consent.cuda_thermal_admission
    Require ($Observation.instance_id -ceq $Guard.instance_id -and $Observation.consent_epoch -ceq $Guard.revision -and $Observation.model_sha256 -ceq $Guard.model_sha256 -and $Observation.serving_profile_sha256 -ceq $Consent.verified_serving_profile.profile_sha256 -and $Consent.verified_serving_profile.profile.full_gpu_offload_observed -is [bool] -and $Consent.verified_serving_profile.profile.full_gpu_offload_observed) 'Readiness does not bind current owner and verified GPU profile'
    Require ($t.state -ceq 'safe' -and (Shared-Integer $t.limit_c) -eq $Limit -and (Shared-Integer $t.temperature_c) -lt $Limit) 'Owner thermal consent or fresh measurement mismatch'
}
function Shared-Hash([string]$Domain,[string[]]$Parts) {
    # All parts are previously validated canonical ASCII IDs/digests/epochs.
    # No secrets or raw process/attempt identifiers survive in the report.
    $h=[Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Domain+'|'+($Parts -join '|'))))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() }
}
function Shared-CheckHead([object]$Response,[object]$Observation,[string]$Trace) {
    Require ($Response.status -eq 200 -and $Response.binding.Count -eq 5 -and $Response.binding['x-client-request-id'] -ceq $Trace -and $Response.binding['x-burncloud-model-sha256'] -ceq $Observation.model_sha256 -and $Response.binding['x-burncloud-serving-profile-sha256'] -ceq $Observation.serving_profile_sha256 -and $Response.binding['x-burncloud-worker-instance'] -ceq $Observation.instance_id -and $Response.binding['x-burncloud-worker-consent-epoch'] -ceq $Observation.consent_epoch) 'Correlated Worker head differs from fresh authenticated readiness'
    [ordered]@{
        readiness_sha256=(Shared-Hash 'burncloud-readiness-v1' @($Observation.instance_id,$Observation.consent_epoch,$Observation.model_sha256,$Observation.serving_profile_sha256))
        response_binding_sha256=(Shared-Hash 'burncloud-readiness-v1' @($Response.binding['x-burncloud-worker-instance'],$Response.binding['x-burncloud-worker-consent-epoch'],$Response.binding['x-burncloud-model-sha256'],$Response.binding['x-burncloud-serving-profile-sha256']))
        request_attempt_sha256=(Shared-Hash 'burncloud-attempt-v1' @($Trace))
        response_attempt_sha256=(Shared-Hash 'burncloud-attempt-v1' @($Response.binding['x-client-request-id']))
        serving_profile_sha256=$Observation.serving_profile_sha256
    }
}
function Shared-PhysicalChat([string]$Alias,[string]$Pin,[int]$Limit) {
    $script:report.shared_worker_phase='closed-default'
    $wireAlias=$Alias+':latest'
    $body=@{model=$wireAlias;messages=@(@{role='user';content='What is 7 times 8? Respond only with one JSON object having the numeric key "answer". No explanation.'});max_tokens=64;temperature=0;seed=0;top_p=1;think=$false;response_format=@{type='json_object'};stream=$false}
    $zero=[ordered]@{jobs=0;input=0;output=0;embedding_jobs=0;embedding_input=0}
    $consent=Json-Api '/api/worker/consent'
    Require ($consent.accepting_shared_work -eq $false -and $consent.ready -eq $false) 'Shared intake must start closed'
    Shared-Same $zero (Shared-Counters $consent)
    Shared-Catalog $wireAlias $false $Pin
    Require ((Shared-Request '/v1/models' $null $false).status -eq 401) 'Unauthenticated Worker catalog accepted'
    Require ((Shared-Request '/v1/chat/completions' $body $true $Pin).status -eq 503) 'Closed Worker admitted shared work'
    Require ((Shared-Request '/api/worker/consent').status -eq 404) 'Owner consent exposed on Worker listener'
    $script:report.shared_worker_phase='verified-activation'
    $oldGuard=Shared-Guard $consent $Pin $Limit
    $preThermal=Read-DurabilityThermal $Limit
    $consent=Json-Api '/api/worker/consent' @{accepting_shared_work=$true;expected_owner_guard=$oldGuard;lease_seconds=900;cuda_thermal_limit_c=$Limit}
    Require ($consent.accepting_shared_work -eq $true -and $consent.ready -eq $true) 'Owner did not activate verified Worker'
    $activeGuard=Shared-Guard $consent $Pin $Limit
    Require ($activeGuard.instance_id -ceq $oldGuard.instance_id -and [uint64]$activeGuard.revision -eq [uint64]$oldGuard.revision+1) 'Fresh owner epoch did not advance'
    $readyBinding=Shared-Catalog $wireAlias $true $Pin
    Shared-CheckBinding $readyBinding $activeGuard $consent $Limit
    Shared-Same $zero (Shared-Counters $consent)
    $placement=Model-Placement $Alias $Pin @()
    Require ($placement.gpu_layers -eq 37 -and $placement.total_layers -eq 37) 'Pinned shared Qwen3-4B full 37-layer GPU offload not proven'
    $pidValue=[int]$placement.process_id
    $before=Shared-Counters (Json-Api '/api/worker/consent')
    $script:report.shared_worker_phase='wrong-pin-refusal'
    $admittedBefore=Shared-Integer (Json-Api '/api/admission').state.accepted
    $bad=Shared-Request '/v1/chat/completions' $body $true ('0'*64)
    Require ($bad.status -eq 409 -and ($bad.raw|ConvertFrom-Json).error.code -ceq 'worker_artifact_pin_mismatch') 'Wrong Worker artifact pin not rejected'
    Require ((Shared-Integer (Json-Api '/api/admission').state.accepted) -eq $admittedBefore) 'Wrong pin changed actual admission count'
    Shared-Same $before (Shared-Counters (Json-Api '/api/worker/consent'))
    $script:report.shared_worker_phase='physical-json'
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $trace1=[Guid]::NewGuid().ToString('D')
    $r=Shared-Request '/v1/chat/completions' $body $true $Pin $trace1
    $watch.Stop()
    Require ($r.status -eq 200) 'Actual shared JSON request failed'
    $jsonBinding=Shared-CheckHead $r $readyBinding $trace1
    $u1=Shared-JsonTerminal ($r.raw|ConvertFrom-Json) $wireAlias $true
    $after1=Shared-Counters (Json-Api '/api/worker/consent')
    Shared-Delta $before $after1 $u1
    Check-Resident $Alias $Pin 37
    Require (@(Children).Count -eq 1 -and $pidValue -in @(Children)) 'Shared JSON GPU residency changed'
    $jsonGpu=GpuMemory $pidValue
    $jsonThermal=Read-DurabilityThermal $Limit
    $jsonMs=[Math]::Round($watch.Elapsed.TotalMilliseconds,3)
    $script:report.shared_worker_phase='physical-sse'
    $body.stream=$true;$body.stream_options=@{include_usage=$true}
    $consent=Json-Api '/api/worker/consent'
    $freshGuard=Shared-Guard $consent $Pin $Limit
    $readySse=Shared-Catalog $wireAlias $true $Pin
    Shared-CheckBinding $readySse $freshGuard $consent $Limit
    Require ($readySse.instance_id -ceq $readyBinding.instance_id -and $readySse.consent_epoch -ceq $readyBinding.consent_epoch -and $readySse.serving_profile_sha256 -ceq $readyBinding.serving_profile_sha256) 'Shared authenticated readiness binding changed between requests'
    $trace2=[Guid]::NewGuid().ToString('D')
    Require ($trace2 -cne $trace1) 'Synthetic attempt ID repeated'
    $watch.Restart()
    $r=Shared-Request '/v1/chat/completions' $body $true $Pin $trace2
    $watch.Stop()
    Require ($r.status -eq 200) 'Actual shared SSE request failed'
    $sseBinding=Shared-CheckHead $r $readySse $trace2
    $u2=Shared-SseTerminal $r.raw $wireAlias $true
    $after2=Shared-Counters (Json-Api '/api/worker/consent')
    Shared-Delta $after1 $after2 $u2
    Check-Resident $Alias $Pin 37
    Require (@(Children).Count -eq 1 -and $pidValue -in @(Children)) 'Shared SSE GPU residency changed'
    $sseGpu=GpuMemory $pidValue
    $sseThermal=Read-DurabilityThermal $Limit
    $sseMs=[Math]::Round($watch.Elapsed.TotalMilliseconds,3)
    $script:report.shared_worker_phase='owner-pause'
    $paused=Json-Api '/api/worker/consent' @{accepting_shared_work=$false}
    Require ($paused.accepting_shared_work -eq $false -and $paused.ready -eq $false) 'Owner pause did not revoke Worker readiness'
    Shared-Catalog $wireAlias $false $Pin
    Require ((Shared-Request '/v1/chat/completions' $body $true $Pin).status -eq 503) 'Owner pause did not close shared intake'
    Shared-Same $after2 (Shared-Counters (Json-Api '/api/worker/consent'))
    $script:report.shared_worker_phase='complete'
    [ordered]@{result='pass';scope='same-host authenticated shared chat, no Router, WAN, payment or delivery attestation';closed_by_default=$true;unauthenticated_refused=$true;owner_api_isolated=$true;wrong_pin_refused=$true;wrong_pin_admission_delta=0;owner_pause_refused=$true;warmup_and_refusals_excluded=$true;placement=$placement;json=@{usage=$u1;wall_ms=$jsonMs;gpu_memory=$jsonGpu;binding=$jsonBinding};sse=@{usage=$u2;wall_ms=$sseMs;gpu_memory=$sseGpu;binding=$sseBinding};owner_terminal_counters=$after2;gpu_residency_proven=$true;fixed_answer_json_sse_pass=$true;strict_gpu_and_pin_required=$true;authenticated_readiness_heads_match=$true;owner_guarded_thermal_limit_c=$Limit;observed_temperatures_c=@([int]$preThermal.temperature_c,[int]$jsonThermal.temperature_c,[int]$sseThermal.temperature_c);closed_readiness_binding_absent=$true}
}

function Remove-SharedFixture([string]$Directory) {
    $dir=Get-Item -LiteralPath $Directory
    Require ($dir.PSIsContainer -and $dir.Name -ceq 'worker-pilot-fixture' -and -not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected synthetic key directory'
    # Validate the entire fresh directory before removing any file. Never
    # recurse, follow reparse points, or remove any unrelated credential.
    $owned=@(Get-ChildItem -LiteralPath $dir.FullName -Force)
    foreach ($item in $owned) {
        Require ($item.Name -cin @('worker.key','worker.key.commit') -and -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected synthetic fixture path'
    }
    foreach ($item in $owned) { Remove-Item -LiteralPath $item.FullName -Force }
    Require (@(Get-ChildItem -LiteralPath $dir.FullName -Force).Count -eq 0) 'Unexpected synthetic fixture directory contents'
    Remove-Item -LiteralPath $dir.FullName
    Require (-not (Test-Path -LiteralPath $Directory)) 'Synthetic fixture cleanup failed'
}

function Install-Model([string]$Name,[string]$File,[string]$Pin) {
    $modelfile=Join-Path $script:work ($Name+'.Modelfile')
    [IO.File]::WriteAllText($modelfile, ("FROM "+($File | ConvertTo-Json -Compress)+"`nPARAMETER num_thread 1`n"), (New-Object Text.UTF8Encoding($false)))
    # Known local CLI; no registry and no external URLs.
    & $script:exe create $Name -f $modelfile | Out-Null
    Require ($LASTEXITCODE -eq 0) 'Local model import failed'
    $proof=Json-Api '/api/verify' @{model=$Name}
    Require ($proof.verified -eq $true -and $proof.digest -ceq ('sha256:'+$Pin)) 'Imported model SHA mismatch'
}
Require ($env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Native 64-bit Windows is required'
$exe=Exact-File $Binary $BinarySha256
$chatFile=Exact-File $Chat $chatPin
$embedFile=if (-not $ProductAnswerOnly -and -not $SharedWorkerOnly) { Exact-File $Embed $embedPin } else { $null }
$parentItem=Get-Item -LiteralPath $WorkParent
Require ($parentItem.PSIsContainer -and -not ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Work parent must be an existing non-reparse directory'
$parent=$parentItem.FullName
Require ([IO.Path]::IsPathRooted($EngineDirectory)) 'Specify an absolute engine directory'
$engine=[IO.Path]::GetFullPath($EngineDirectory)
foreach ($prefix in @('BURNCLOUD','OLAMA')) {
    foreach ($suffix in @('PORT','MODEL','SHA256','KEY_FILE','MAX_TOKENS','MODE','EMBED_DIMENSIONS','EMBED_PROFILE_SHA256','EMBED_RECOVERY','REQUIRE_MODEL_PIN','REQUIRE_FULL_GPU','SERVING_PROFILE_SHA256','ATTEMPT_LIMIT','CUDA_THERMAL_LIMIT_C')) {
        Require (-not (Test-Path ("Env:"+$prefix+"_WORKER_"+$suffix))) 'Use an isolated shell without Worker configuration'
    }
}
$workPrefix=if ($Backend -eq 'cuda13') {'official-cuda-pilot-'} else {'official-vulkan-pilot-'}
$work=Join-Path $parent ($workPrefix+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($work) | Out-Null
$report=[ordered]@{result='fail';scope='native Windows physical GPU pilot only, no WAN, production, durability or release claim';source_sha=$SourceSha;binary_sha256=$BinarySha256;weights=@{chat=$chatPin;embed=$embedPin};engine=@{kind='official-llama.cpp';tag='b13799';backend=$Backend};start_utc=[DateTime]::UtcNow.ToString('o')}
if ($DurabilityEvidence) { $report.scope='native Windows isolated 24-hour physical GPU durability; no WAN, concurrent production SLA or release claim' }
if ($D20GpuProfile) { $report.d20_gpu_profile=$D20GpuProfile }
if ($ProductAnswerOnly) {
    $report.scope='native Windows physical GPU product-answer-only; no new endurance, embedding, WAN, or release claim'
    $report.weights=@{chat=$chatPin}
    $report.product_answer_only=$true
    $report.chat_profile=$ChatProfile
}
if ($SharedWorkerOnly) {
    $report.scope='native Windows authenticated loopback shared chat on physical GPU; not actual Router, WAN, billing, or release'
    $report.weights=@{chat=$chatPin}
    $report.shared_worker_only=$true
    $report.chat_profile=$ChatProfile
}
$workerFixtureKey=$null;$workerKeyDir=$null;$workerBase=''
$stage='engine-package'
$node=$null
$http=$null
$script:durabilityJob=$null
$script:durabilityWatchdog=$null
$changed=@{}
try {
    if (-not (Test-Path -LiteralPath $engine)) {
        Require (-not $ProductAnswerOnly -and -not $SharedWorkerOnly) 'Retest requires the already installed official engine'
        Require (-not [string]::IsNullOrWhiteSpace($ArchiveDirectory)) 'Exact offline archive directory required; pilot never downloads'
        $offline=(Get-Item -LiteralPath $ArchiveDirectory).FullName
        $installer=& $exe engine install --backend $Backend --archive-dir $offline --directory $engine | ConvertFrom-Json
        Require ($LASTEXITCODE -eq 0 -and $installer.verified -eq $true -and $installer.tag -eq 'b13799') 'Official offline GPU engine install failed'
    }
    $proof=& $exe engine verify --backend $Backend --directory $engine | ConvertFrom-Json
    Require ($LASTEXITCODE -eq 0 -and $proof.verified -eq $true -and $proof.tag -eq 'b13799' -and $proof.backend -eq $Backend) 'Official GPU bundle verification failed'
    $serverExe=(Get-Item -LiteralPath (Join-Path $engine 'llama-server.exe')).FullName
    $report.engine.executable_sha256=(Get-FileHash -LiteralPath $serverExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if (Requires-PinnedCudaMembers ([bool]$SharedWorkerOnly) ([bool]$DurabilityEvidence) $EnduranceSeconds $Backend $ChatProfile) {
        # Full official bundle has already been verified by the CLI. Rehash
        # two pinned backend-specific members independently of that result;
        # the tiny server EXE alone is shared by CPU and CUDA distributions.
        $members=@(
            @{name='ggml-cuda.dll';bytes=218930688;sha256='1be63182a925a81e41cd1d42a511ede77665905c23e105f5b99e86519f0be605'},
            @{name='cudart64_13.dll';bytes=551024;sha256='16ab35d8150b6105b7e49da264d360db4ece090157ad48d226c1dc7254136008'}
        )
        $verifiedMembers=@()
        foreach ($member in $members) {
            $path=Exact-File (Join-Path $engine $member.name) $member.sha256
            $actualBytes=(Get-Item -LiteralPath $path).Length
            Require ($actualBytes -eq $member.bytes) 'Official CUDA member length mismatch'
            $verifiedMembers+=@{name=$member.name;bytes=$actualBytes;sha256=$member.sha256}
        }
        $report.engine.bundle_verified=$true
        $report.engine.verified_cuda_members=$verifiedMembers
    }
    $stage='gpu-device'
    $smi=@("$env:SystemRoot\System32\nvidia-smi.exe", "$env:ProgramFiles\NVIDIA Corporation\NVSMI\nvidia-smi.exe") | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
    Require (-not [string]::IsNullOrEmpty($smi)) 'Trusted local NVIDIA tooling not found'
    $report.device_before=Device
    if ($DurabilityEvidence) { $report.durability_thermal_preflight=Read-DurabilityThermal $ThermalLimitC }
    elseif ($D20GpuProfile) {
        # The baseline has a real thermal preflight and periodic thermal
        # sampling in the endurance loop, but no independent watchdog.
        # Owner must actively monitor 75C throughout.
        $null=Read-DurabilityThermal 75
    }
    if ($Backend -eq 'vulkan') {
        $report.engine.physical_device=Probe-Vulkan
    }
    if ($StartupDiagnosticOnly) {
        $stage='direct-official-cuda-startup'
        $report.scope='direct official CUDA startup diagnostic only; not BurnCloud inference acceptance'
        $report.startup_diagnostic=Probe-CudaStartup $chatFile $work
        $report.result='diagnostic-only'
        return
    }
    $stage='isolated-service'
    $settings=@{
        BURNCLOUD_HOST='127.0.0.1:0';BURNCLOUD_MODELS=(Join-Path $work 'models')
        BURNCLOUD_REGISTRY='off';BURNCLOUD_P2P='off';BURNCLOUD_WORKER_PORT=$null
        BURNCLOUD_LLAMA_ENGINE_DIR=$engine;BURNCLOUD_LLAMA_BACKEND=$Backend
        BURNCLOUD_MAX_LOADED_MODELS='2';BURNCLOUD_NUM_THREAD='1'
    }
    if ($ProductAnswerOnly -or $SharedWorkerOnly) { $settings.BURNCLOUD_MAX_LOADED_MODELS='1' }
    if ($SharedWorkerOnly) {
        # Only a newly generated synthetic loopback credential. Never access an
        # existing owner key, print it or preserve it in evidence.
        $workerKeyDir=Join-Path $work 'worker-pilot-fixture'
        Require (-not (Test-Path -LiteralPath $workerKeyDir)) 'Fresh Worker fixture directory required'
        $keyInit=& $exe worker-key-init --directory $workerKeyDir 2>&1
        Require ($LASTEXITCODE -eq 0) 'Synthetic Worker key provisioning failed'
        $keyFile=Join-Path $workerKeyDir 'worker.key'
        $keyItem=Get-Item -LiteralPath $keyFile
        Require (-not $keyItem.PSIsContainer -and -not ($keyItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $keyItem.Length -eq 65) 'Unexpected synthetic Worker key file'
        $workerFixtureKey=[IO.File]::ReadAllText($keyItem.FullName).TrimEnd([char]10)
        Require ($workerFixtureKey -cmatch '^[0-9a-f]{64}$') 'Invalid synthetic Worker fixture format'
        Require (-not (($keyInit|Out-String).Contains($workerFixtureKey))) 'Synthetic Worker provisioning leaked fixture'
        $keyInit=$null
        $settings.BURNCLOUD_WORKER_PORT='0'
        $settings.BURNCLOUD_WORKER_MODEL='cuda-pilot-chat:latest'
        $settings.BURNCLOUD_WORKER_SHA256='sha256:'+$chatPin
        $settings.BURNCLOUD_WORKER_KEY_FILE=$keyItem.FullName
        $settings.BURNCLOUD_WORKER_MAX_TOKENS='64'
        $settings.BURNCLOUD_WORKER_REQUIRE_MODEL_PIN='true'
        $settings.BURNCLOUD_WORKER_REQUIRE_FULL_GPU='true'
    }
    foreach ($key in $settings.Keys) {
        $changed[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
        if ($null -eq $settings[$key]) { Remove-Item -LiteralPath ('Env:'+$key) -ErrorAction SilentlyContinue }
        else { [Environment]::SetEnvironmentVariable($key,$settings[$key],'Process') }
    }
    $stdout=Join-Path $work 'node-stdout.log'
    $stderr=Join-Path $work 'node-stderr.log'
    if ($DurabilityEvidence) {
        $stage='durability-containment'
        Initialize-DurabilityGuard
        $script:durabilityJob=New-Object BurnCloudPilot.DurabilityJob
        $node=$script:durabilityJob.StartOwned($exe,'serve',$work,$stdout,$stderr)
        Require ($script:durabilityJob.Contains($node)) 'Owned Node job membership not proven'
        $report.durability_owned_job_started=$true
        $stopPath=Join-Path $work 'stop-durability.request'
        Require (-not (Test-Path -LiteralPath $stopPath)) 'Existing owner stop marker refuses workload'
        $stage='durability-independent-watchdog'
        $script:durabilityWatchdog=[BurnCloudPilot.ThermalGuard]::StartNvidia($smi,$stopPath,$script:durabilityJob,$ThermalLimitC)
        Require ($script:durabilityWatchdog.WaitReady(8000)) 'Independent thermal monitor did not establish a safe initial observation'
        Require (-not $script:durabilityWatchdog.Token.IsCancellationRequested) 'Independent thermal monitor already stopped workload'
        $stage='isolated-service'
    } else {
        $node=Start-Process -FilePath $exe -ArgumentList 'serve' -WorkingDirectory $work -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    }
    $deadline=[DateTime]::UtcNow.AddSeconds(45)
    $base=''
    while ([DateTime]::UtcNow -lt $deadline) {
        Require (-not $node.HasExited) 'Isolated Node stopped before readiness'
        $line=(Read-StartupLog $stdout)+(Read-StartupLog $stderr)
        if ($SharedWorkerOnly) {
            if ($line -match 'BurnCloud Node [^\r\n]*?(http://127\.0\.0\.1:[1-9][0-9]{0,4})/ui') { $base=$Matches[1] }
            if ($line -match 'BurnCloud Worker [^\r\n]*?(http://127\.0\.0\.1:[1-9][0-9]{0,4})(?:\r?\n|$)') { $workerBase=$Matches[1] }
            if ($base -and $workerBase -and $base -cne $workerBase) { break }
        } elseif ($line -match 'http://127\.0\.0\.1:[1-9][0-9]{0,4}') { $base=$Matches[0]; break }
        Start-Sleep -Milliseconds 200
    }
    Require ($base.Length -gt 0 -and (-not $SharedWorkerOnly -or ($workerBase.Length -gt 0 -and $base -cne $workerBase))) 'Isolated Node or Worker did not listen'
    $env:BURNCLOUD_HOST=$base
    # Use only the private loopback endpoint: no proxy or redirects, even
    # when the machine has a separately configured system HTTP proxy.
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy=$false
    $handler.AllowAutoRedirect=$false
    $http=New-Object System.Net.Http.HttpClient($handler)
    $http.Timeout=[TimeSpan]::FromSeconds(180)
    $runtime=Json-Api '/api/runtime'
    Require ($runtime.runtime -eq 'burncloud-node' -and $runtime.inference -eq $true -and $runtime.gpu_offload_supported -eq $true -and $runtime.engine.kind -eq 'official-llama.cpp' -and $runtime.engine.tag -eq 'b13799' -and $runtime.engine.backend -eq $Backend -and $runtime.engine.bundle_verified -eq $true -and $runtime.engine.gpu_device_enumerated -eq $true) 'Official GPU runtime not ready'
    $report.version=$runtime.version
    $hardware=(Json-Api '/api/recommendations').hardware
    Require ($hardware.os -eq 'windows' -and $hardware.architecture -eq 'x86_64' -and $hardware.gpu_visibility_filtered -eq $false) 'Unexpected native platform or GPU visibility configuration'
    Require (@(Children).Count -eq 0) 'Unexpected initialized external model'
    $stage='verified-weights'
    $chatAlias=if ($Backend -eq 'cuda13') {'cuda-pilot-chat'} else {'vulkan-pilot-chat'}
    $embedAlias=if ($Backend -eq 'cuda13') {'cuda-pilot-embed'} else {'vulkan-pilot-embed'}
    Install-Model $chatAlias $chatFile $chatPin
    $aliases=@($chatAlias)
    if ($SharedWorkerOnly) {
        $stage='physical-shared-worker-chat'
        $report.shared_worker=Shared-PhysicalChat $chatAlias $chatPin $SharedThermalLimitC
    } elseif ($ProductAnswerOnly) {
        $stage='visible-answer'
        $report.product_answer=[ordered]@{result='fail';route='/api/generate';stream=$false;non_thinking_requested=$true;hard_thinking_control=$true}
        $clock=[Diagnostics.Stopwatch]::StartNew()
        try {
            $answer=Json-Api '/api/generate' (New-FixedProductRequest $chatAlias)
            $report.product_answer=Check-FixedProductAnswer $answer
            $report.product_answer.hard_thinking_control=$true
        } finally {
            $clock.Stop()
            $report.product_answer.wall_ms=[Math]::Round($clock.Elapsed.TotalMilliseconds,3)
        }
        $report.chat=Model-Placement $chatAlias $chatPin @()
        Require ($report.chat.gpu_layers -eq 37 -and $report.chat.total_layers -eq 37) 'Pinned Qwen3-4B full 37-layer GPU offload not proven'
        Check-Resident $chatAlias $chatPin ([int]$report.chat.gpu_layers)
        $answerChildren=@(Children)
        Require ($answerChildren.Count -eq 1 -and [int]$report.chat.process_id -in $answerChildren) 'Product answer GPU residency changed'
        $report.product_answer.gpu_residency_proven=$true
    } else {
        Install-Model $embedAlias $embedFile $embedPin
        $aliases+=@($embedAlias)
        $stage='physical-chat'
        $r=Json-Api '/api/generate' @{model=$chatAlias;prompt='What is the capital of France?';stream=$false;keep_alive='5m';options=@{num_gpu=-1;num_predict=16;temperature=0;seed=0;num_ctx=1024}}
        Require ($r.done -eq $true -and -not [string]::IsNullOrWhiteSpace($r.response) -and $r.eval_count -gt 0 -and $r.eval_duration -gt 0 -and $r.prompt_eval_count -gt 0) 'Actual generated text/token timing missing'
        $report.chat=Model-Placement $chatAlias $chatPin @()
        $report.chat.output_tokens=[int]$r.eval_count
        $report.chat.tokens_per_second=[Math]::Round(([double]$r.eval_count*1e9/[double]$r.eval_duration),3)
        $before=@(Children)
        $stage='physical-embedding'
        $embedding=Json-Api '/api/embed' @{model=$embedAlias;input=@('hello world','local GPU pilot');truncate=$false;keep_alive='5m';options=@{num_gpu=-1;num_ctx=1024}}
        Check-EmbeddingResult $embedding
        $report.embedding=Model-Placement $embedAlias $embedPin $before
        $report.embedding.vectors=2
        $report.embedding.dimensions=384
        $report.embedding.input_tokens=[int]$embedding.prompt_eval_count
        $report.chat_profile=$ChatProfile
        if ($EnduranceSeconds -gt 0) {
            $stage='physical-gpu-endurance'
            Run-GpuEndurance $chatAlias $embedAlias $EnduranceSeconds
        }
        # Run once AFTER timing the hardware workload. Qwen3 may emit thought-only
        # text with a small token budget; the original smoke is hardware evidence,
        # while this checks a specific user-visible answer separately.
        if ($ChatProfile -eq 'qwen3-4b-q4km') {
            $stage='visible-answer'
            $report.product_answer=[ordered]@{result='fail';route='/api/generate';stream=$false;non_thinking_requested=$true}
            $answerClock=[Diagnostics.Stopwatch]::StartNew()
            try {
                $answer=Json-Api '/api/generate' (New-FixedProductRequest $chatAlias)
                $report.product_answer=Check-FixedProductAnswer $answer
                $report.product_answer.hard_thinking_control=$true
            } catch {
                $report.product_answer.failure_type=$_.Exception.GetType().Name
            } finally {
                $answerClock.Stop()
                $report.product_answer.wall_ms=[Math]::Round($answerClock.Elapsed.TotalMilliseconds,3)
            }
            # A semantic failure must not be misreported as a GPU failure, nor
            # may it weaken the already required full offload/process residency.
            Check-Resident $chatAlias $chatPin ([int]$report.chat.gpu_layers)
            Check-Resident $embedAlias $embedPin ([int]$report.embedding.gpu_layers)
            $answerChildren=@(Children)
            Require ($answerChildren.Count -eq 2 -and [int]$report.chat.process_id -in $answerChildren -and [int]$report.embedding.process_id -in $answerChildren) 'Product answer GPU residency changed'
            $report.product_answer.gpu_residency_proven=$true
        }
    }
    $stage='owned-unload'
    $ids=@(Children)
    if ($SharedWorkerOnly) { $ids=@($ids+@([int]$report.shared_worker.placement.process_id) | Select-Object -Unique) }
    foreach ($alias in $aliases) {
        $null=Json-Api '/api/generate' @{model=$alias;keep_alive=0;stream=$false}
    }
    $deadline=[DateTime]::UtcNow.AddSeconds(10)
    do {
        if (@(Children).Count -eq 0 -and @((Json-Api '/api/ps').models).Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    Require (@(Children).Count -eq 0 -and @((Json-Api '/api/ps').models).Count -eq 0) 'Owner unload did not release all external children'
    foreach ($id in $ids) {
        # PIDs are checked only; never kill another process by a stale PID.
        Require (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) 'Expected external child PID still resident'
    }
    $report.device_after=Device
    if ($DurabilityEvidence) {
        Check-DurabilityDevice $report.device_before $report.device_after -RequireRestored
        $report.endurance.device_baseline_restored=$true
    }
    $report.unload_proven=$true
    if ($SharedWorkerOnly) {
        $report.shared_worker.unload_proven=$true
        Require ($report.device_after.used_mib -le $report.device_before.used_mib+128) 'Shared GPU unload did not return near the original device baseline'
        $report.shared_worker.device_baseline_restored=$true
    }
    if ($EnduranceSeconds -gt 0) {
        $report.endurance.unload_pending=$false
        $report.endurance.unload_proven=$true
    }
    if (($ProductAnswerOnly -or $DurabilityEvidence) -and $report.product_answer.result -ne 'pass') {
        $report.result='fail';$report.failure_stage='visible-answer';$report.failure_type='ProductAnswerMismatch'
    } else { $report.result='pass' }
} catch {
    $report.failure_stage=$stage
    $report.failure_type=$_.Exception.GetType().Name
    if ($SharedWorkerOnly) {
        # A malformed Worker response/HTTP exception can contain its input.
        # Preserve stage/type only, never untrusted response or fixture key.
        [Console]::Error.WriteLine("Shared GPU pilot failed at ${stage}: "+$report.failure_type)
    } else { [Console]::Error.WriteLine("GPU pilot failed at ${stage}: "+$_.Exception.Message) }
} finally {
    if ($null -ne $http) {
        try { $http.Dispose() } catch { $report.result='fail';$report.failure_stage='http-cleanup' }
    }
    if ($DurabilityEvidence) {
        if ($report.result -ne 'pass' -and $null -ne $script:durabilityJob) {
            # Failure stops the owned job before waiting for observer shutdown.
            try { $null=$script:durabilityJob.Terminate() } catch { }
        }
        # Stop the observer, preserve only numeric/fixed-label evidence, then
        # terminate the exact private job even if the Node API or child failed.
        if ($null -ne $script:durabilityWatchdog) {
            try {
                $finished=$script:durabilityWatchdog.Finish(8000)
                $watch=$script:durabilityWatchdog.Snapshot()
                $report.durability_independent_watchdog=[ordered]@{samples=$watch.samples;elapsed_ms=$watch.elapsed_ms;
                    max_gap_ms=$watch.max_gap_ms;last_sample_age_ms=$watch.last_sample_age_ms;
                    peak_c=$watch.peak_c;limit_c=$watch.limit_c;ready=$watch.ready;stopped=$watch.stopped;
                    tripped=$watch.tripped;reason=$watch.reason;termination_succeeded=$watch.termination_succeeded}
                if (-not $finished -or -not $watch.ready -or $watch.tripped -or $watch.last_sample_age_ms -gt 30000 -or
                    ($report.result -eq 'pass' -and ($watch.elapsed_ms -lt 86400000 -or $watch.samples -lt 2880 -or
                     $watch.max_gap_ms -gt 30000 -or $watch.peak_c -ge $ThermalLimitC))) {
                    $report.result='fail';$report.failure_stage='durability-independent-watchdog'
                }
            } catch { $report.result='fail';$report.failure_stage='durability-independent-watchdog' }
            finally {
                try { $script:durabilityWatchdog.Dispose() } catch { $report.result='fail';$report.failure_stage='durability-independent-watchdog' }
                $script:durabilityWatchdog=$null
            }
        }
        if ($null -ne $script:durabilityJob) {
            try {
                $report.durability_owned_job_empty=$script:durabilityJob.TerminateAndWait(10000)
                Require ($report.durability_owned_job_empty) 'Owned durability job cleanup not proven'
            } catch { $report.result='fail';$report.failure_stage='owned-process-cleanup' }
            finally {
                try { $script:durabilityJob.Dispose() } catch { $report.result='fail';$report.failure_stage='owned-process-cleanup' }
                $script:durabilityJob=$null
            }
        }
    } elseif ($null -ne $node -and -not $node.HasExited) {
        try { $node.Kill(); Require ($node.WaitForExit(10000)) 'Owned Node cleanup timed out'  } catch { $report.result='fail'; $report.failure_stage='owned-process-cleanup' }
    }
    if ($SharedWorkerOnly -and $null -ne $workerKeyDir -and (Test-Path -LiteralPath $workerKeyDir)) {
        # Only known generated files beneath the owned new directory.
        try {
            Remove-SharedFixture $workerKeyDir
            $report.synthetic_fixture_removed=$true
        } catch { $report.result='fail';$report.failure_stage='synthetic-fixture-cleanup' }
    }
    $workerFixtureKey=$null
    foreach ($key in $changed.Keys) {
        if ($null -eq $changed[$key]) { Remove-Item -LiteralPath ('Env:'+$key) -ErrorAction SilentlyContinue }
        else { [Environment]::SetEnvironmentVariable($key,$changed[$key],'Process') }
    }
    $report.end_utc=[DateTime]::UtcNow.ToString('o')
    $reportPath=Join-Path $work 'gpu-pilot-report.json'
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding($false)))
    Write-Output "GPU pilot report: $reportPath"
}
if ($report.result -ne 'pass') { throw "GPU pilot failed: $($report.failure_stage)" }
