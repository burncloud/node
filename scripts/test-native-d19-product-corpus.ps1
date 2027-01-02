[CmdletBinding(DefaultParameterSetName='SelfTest')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='SelfTest')][switch]$SelfTest,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][switch]$ConfirmOwnerReady,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][string]$Binary,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][ValidatePattern('^[0-9a-f]{64}$')][string]$BinarySha256,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][string]$Chat,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][string]$EngineDirectory,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][string]$WorkParent,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][ValidateSet('NVIDIA GeForce RTX 3060','NVIDIA GeForce RTX 3080')][string]$ExpectedGpuName,
    [Parameter(Mandatory=$true,ParameterSetName='Physical')][ValidateRange(60,75)][int]$ThermalLimitC
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$helperSha='21b8cc3821017971e68731494e8682409186165e904cdb5eecb2b9f9e9a7d25a'
$helperSelfTestCrlfSha='1e45d8c1e9bba9e18cec64374a8cac930f22401d2156c77adb3685dde2f9a4bd'
$chatPin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$enginePin='3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6'
$D20GpuProfile=''
$SharedWorkerOnly=$false

function Assert-D19([bool]$Condition,[string]$Category) {
    if (-not $Condition) { throw $Category }
}
function Get-PilotHelperHash([byte[]]$Bytes,[bool]$SyntheticOnly=$false) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $hash=([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    Assert-D19 ($hash -ceq $helperSha -or ($SyntheticOnly -and $hash -ceq $helperSelfTestCrlfSha)) 'Pinned pilot helper SHA mismatch'
    $hash
}
function Get-VerifiedPilotDefinitions([string]$Path,[bool]$SyntheticOnly=$false) {
    $item=Get-Item -LiteralPath $Path
    Assert-D19 (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Invalid pinned pilot helper file'
    $bytes=[IO.File]::ReadAllBytes($item.FullName)
    $script:observedHelperSha=Get-PilotHelperHash $bytes $SyntheticOnly
    $source=(New-Object Text.UTF8Encoding($false,$true)).GetString($bytes)
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
    Assert-D19 ($errors.Count -eq 0) 'Pinned pilot helper parse failed'
    $wanted=@('Require','Exact-File','Read-StartupLog','Device','Format-NodeApiFailure','Json-Api','Canonical-ChildPath','Classify-Child','Children','GpuMemory','Model-Placement','Check-Resident','Check-DurabilityDevice','Initialize-DurabilityGuard','Parse-DurabilityThermal','Read-DurabilityThermal','Install-Model')
    $defs=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -cin $wanted})
    Assert-D19 ($defs.Count -eq $wanted.Count -and @($defs.Name | Select-Object -Unique).Count -eq $wanted.Count) 'Pinned pilot helper list differs'
    ($defs | ForEach-Object {$_.Extent.Text}) -join [Environment]::NewLine
}
$pilot=Join-Path $PSScriptRoot 'test-native-official-cuda-pilot.ps1'
$definitions=Get-VerifiedPilotDefinitions $pilot ([bool]$SelfTest)
. ([ScriptBlock]::Create($definitions))
$definitions=$null

function D19-Property($Object,[string]$Name) {
    if ($null -eq $Object) { return $null }
    $p=$Object.PSObject.Properties[$Name]
    if ($null -ne $p) { return ,$p.Value }
}
function D19-PositiveInteger($Value,[long]$Max) {
    Assert-D19 (($Value -is [int] -or $Value -is [long]) -and $Value -ge 1 -and $Value -le $Max) 'Invalid D19 token or timing counter'
    [long]$Value
}
function D19-NoReasoning($Object) {
    foreach ($name in @('thinking','reasoning','reasoning_content','analysis')) {
        $v=D19-Property $Object $name
        Assert-D19 ($null -eq $v -or ($v -is [string] -and [string]::IsNullOrWhiteSpace($v))) 'Unexpected D19 separate reasoning'
    }
}
function Read-D19Answer($Reply,[string]$Route,[string]$Model,[int]$Answer,[double]$WallMs) {
    Assert-D19 ($Reply -is [pscustomobject] -and (D19-Property $Reply 'done') -is [bool] -and $Reply.done) 'D19 terminal response missing'
    Assert-D19 ((D19-Property $Reply 'model') -ceq $Model -and (D19-Property $Reply 'done_reason') -ceq 'stop') 'D19 model or terminal stop differs'
    D19-NoReasoning $Reply
    if ($Route -ceq '/api/chat') {
        $message=D19-Property $Reply 'message'
        Assert-D19 ($message -is [pscustomobject] -and (D19-Property $message 'role') -ceq 'assistant') 'Invalid D19 chat assistant message'
        D19-NoReasoning $message
        Assert-D19 (@($message.PSObject.Properties.Name | Where-Object {$_ -cnotin @('role','content','thinking','reasoning','reasoning_content','analysis')}).Count -eq 0) 'Unexpected D19 chat message field'
        $content=D19-Property $message 'content'
    } else {
        Assert-D19 ($Route -ceq '/api/generate') 'Invalid D19 route'
        $content=D19-Property $Reply 'response'
    }
    $number=$Answer.ToString([Globalization.CultureInfo]::InvariantCulture)
    $pattern='\A[ \t\r\n]*\{[ \t\r\n]*"answer"[ \t\r\n]*:[ \t\r\n]*'+[regex]::Escape($number)+'[ \t\r\n]*\}[ \t\r\n]*\z'
    Assert-D19 ($content -is [string] -and $content.Length -le 256 -and $content -cmatch $pattern) 'D19 exact JSON answer failed'
    $object=$content | ConvertFrom-Json
    Assert-D19 (@($object.PSObject.Properties).Count -eq 1 -and ($object.answer -is [int] -or $object.answer -is [long]) -and $object.answer -eq $Answer) 'D19 expected numeric JSON answer differs'
    $input=D19-PositiveInteger (D19-Property $Reply 'prompt_eval_count') 1023
    $output=D19-PositiveInteger (D19-Property $Reply 'eval_count') 128
    $duration=D19-PositiveInteger (D19-Property $Reply 'eval_duration') 30000000000
    Assert-D19 (-not [double]::IsNaN($WallMs) -and -not [double]::IsInfinity($WallMs) -and $WallMs -gt 0 -and $WallMs -le 30002 -and $duration -le (($WallMs+2)*1000000)) 'D19 token timing exceeds request wall time'
    [ordered]@{content=$content;input_tokens=$input;output_tokens=$output;decode_ns=$duration}
}
function New-D19Cases {
    @(
        [ordered]@{id='fixed-7x8';route='/api/generate';conversation='none';turn=1;answer=56;prompt='What is 7 times 8? Respond only with one JSON object having the numeric key "answer". No explanation.'},
        [ordered]@{id='en-1';route='/api/chat';conversation='en';turn=1;answer=17;prompt='Remember the number 17 in this conversation. Return only a JSON object with numeric key "answer" containing that number, with no explanation.'},
        [ordered]@{id='zh-1';route='/api/chat';conversation='zh';turn=1;answer=23;prompt='请记住本次对话中的数字23。只返回一个JSON对象，answer字段为该数值，不要解释。'},
        [ordered]@{id='en-2';route='/api/chat';conversation='en';turn=2;answer=17;prompt='What number did I ask you to remember earlier in this conversation? Return only a JSON object with its numeric answer, without explanation.'},
        [ordered]@{id='zh-2';route='/api/chat';conversation='zh';turn=2;answer=23;prompt='之前在本次对话中我让你记住的数字是多少？只返回一个JSON对象，answer字段为该数值，不要解释。'}
    )
}
function Invoke-D19Corpus([string]$Alias,[scriptblock]$Request,[scriptblock]$Observe,[scriptblock]$Progress=$null) {
    $model=$Alias+':latest'
    $histories=@{en=@();zh=@()}
    $out=@()
    foreach ($case in @(New-D19Cases)) {
        if ($null -ne $Progress) {& $Progress "start" $case.id | Out-Null}
        $body=[ordered]@{model=$model;expected_digest=('sha256:'+$chatPin);think=$false;stream=$false;truncate=$false;keep_alive='5m';options=@{num_gpu=-1;num_predict=128;temperature=0;seed=0;num_ctx=1024}}
        if ($case.route -ceq '/api/chat') {
            $history=@($histories[$case.conversation])
            Assert-D19 ($history.Count -eq (($case.turn-1)*2)) 'D19 conversation history length differs'
            $history+=@{role='user';content=$case.prompt}
            $body.messages=@($history)
        } else { $body.prompt=$case.prompt }
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $reply=& $Request $case.route $body
        $clock.Stop()
        $answer=Read-D19Answer $reply $case.route $model $case.answer $clock.Elapsed.TotalMilliseconds
        $observation=& $Observe $case.id
        Assert-D19 ($null -ne $observation) 'D19 placement observation missing'
        if ($case.route -ceq '/api/chat') {
            $histories[$case.conversation]=@($history)+@(@{role='assistant';content=$answer.content})
        }
        $row=[ordered]@{id=$case.id;route=$case.route;conversation=$case.conversation;turn=$case.turn;expected_answer=$case.answer;hard_thinking_requested=$true;stream=$false;truncate=$false;raw_json_correct=$true;non_thinking_observed=$true;completed=$true;input_tokens=$answer.input_tokens;output_tokens=$answer.output_tokens;decode_ns=$answer.decode_ns;wall_ms=[Math]::Round($clock.Elapsed.TotalMilliseconds,3);placement=$observation}
        $out+=@($row)
        if ($null -ne $Progress) {& $Progress "validated" $row | Out-Null}
    }
    @($out)
}
function New-MockD19Reply([string]$Route,[string]$Model,[int]$Answer) {
    $text='{"answer":'+$Answer+'}'
    $r=[ordered]@{model=$Model;done=$true;done_reason='stop';prompt_eval_count=10;eval_count=6;eval_duration=1000000}
    if ($Route -ceq '/api/chat') { $r.message=@{role='assistant';content=$text} } else { $r.response=$text }
    $r | ConvertTo-Json -Depth 5 | ConvertFrom-Json
}
function Expect-D19Reject([scriptblock]$Work) {
    $failed=$false
    try { & $Work | Out-Null } catch { $failed=$true }
    Assert-D19 $failed 'Expected D19 negative to fail'
}
function Invoke-D19SelfTest {
    $cases=@(New-D19Cases)
    $state=@{index=0;observed=0;started=@();validated=@()}
    $rows=@(Invoke-D19Corpus 'fixture' {
        param($route,$body)
        $case=$cases[$state.index]
        Assert-D19 ($route -ceq $case.route -and $body.think -is [bool] -and -not $body.think -and $body.stream -is [bool] -and -not $body.stream -and $body.truncate -is [bool] -and -not $body.truncate -and $body.expected_digest -ceq ('sha256:'+$chatPin)) 'Unexpected mock request'
        Assert-D19 ($body.options.num_gpu -eq -1 -and $body.options.num_predict -eq 128 -and $body.options.seed -eq 0 -and $body.options.temperature -eq 0 -and $body.options.num_ctx -eq 1024) 'D19 request bound differs'
        if ($route -ceq '/api/chat') {
            Assert-D19 ($body.messages.Count -eq ($case.turn*2-1) -and $body.messages[-1].content -ceq $case.prompt) 'D19 mock history differs'
            if ($case.turn -eq 2) {
                $first=if ($case.conversation -ceq 'en') {$cases[1]} else {$cases[2]}
                Assert-D19 ($body.messages[0].content -ceq $first.prompt -and $body.messages[1].role -ceq 'assistant' -and $body.messages[1].content -ceq ('{"answer":'+$first.answer+'}')) 'D19 alternating conversation history leaked'
            }
        } else { Assert-D19 ($body.prompt -ceq $case.prompt) 'D19 fixed prompt differs' }
        $state.index++
        Start-Sleep -Milliseconds 5
        New-MockD19Reply $route $body.model $case.answer
    } {
        param($id)
        $state.observed++
        @{scope='synthetic-only';id=$id}
    } {
        param($event,$value)
        if ($event -ceq 'start') {$state.started+=@($value)}
        elseif ($event -ceq 'validated') {$state.validated+=@($value.id)}
        else {throw 'Unexpected progress event'}
    })
    Assert-D19 ($rows.Count -eq 5 -and $state.index -eq 5 -and $state.observed -eq 5 -and ($rows.id -join ',') -ceq 'fixed-7x8,en-1,zh-1,en-2,zh-2' -and ($state.started -join ',') -ceq ($rows.id -join ',') -and ($state.validated -join ',') -ceq ($rows.id -join ',')) 'D19 complete synthetic sequence differs'
    $positive=1
    $badText=@('{"answer":55}','{"answer":"56"}','{"answer":56,"answer":56}','{"answer":56,"other":0}','{"answer":56} extra','<think>hidden</think>{"answer":56}','{"answer":56.0}','[{"answer":56}]','')
    foreach ($text in $badText) {
        $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
        $reply.response=$text
        Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 10}
    }
    $negative=$badText.Count
    foreach ($change in @(
        @{name='done';value=$false},@{name='done';value='true'},@{name='done_reason';value='length'},
        @{name='model';value='wrong:latest'},@{name='eval_count';value=129},@{name='eval_count';value=0},
        @{name='eval_count';value='6'},@{name='prompt_eval_count';value=1024},@{name='prompt_eval_count';value=1025},@{name='eval_duration';value=0},
        @{name='eval_duration';value=30000000001},@{name='eval_duration';value=20000000},@{name='eval_duration';value=1.1}
    )) {
        $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
        $reply.($change.name)=$change.value
        Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 10}
        $negative++
    }
    foreach ($field in @('thinking','reasoning','reasoning_content','analysis')) {
        $reply=New-MockD19Reply '/api/chat' 'fixture:latest' 56
        $reply.message | Add-Member -NotePropertyName $field -NotePropertyValue 'hidden'
        Expect-D19Reject {Read-D19Answer $reply '/api/chat' 'fixture:latest' 56 10}
        $negative++
        $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
        $reply | Add-Member -NotePropertyName $field -NotePropertyValue @('hidden')
        Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 10}
        $negative++
    }
    $reply=New-MockD19Reply '/api/chat' 'fixture:latest' 17
    $reply.message.role='user'
    Expect-D19Reject {Read-D19Answer $reply '/api/chat' 'fixture:latest' 17 10};$negative++
    $reply=New-MockD19Reply '/api/chat' 'fixture:latest' 23
    Expect-D19Reject {Read-D19Answer $reply '/api/chat' 'fixture:latest' 17 10};$negative++
    Expect-D19Reject {Invoke-D19Corpus 'fixture' {param($r,$b) New-MockD19Reply $r $b.model 56} {param($id) $null}};$negative++
    $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
    Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 ([double]::NaN)};$negative++
    $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
    $reply.PSObject.Properties.Remove('done')
    Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 10};$negative++
    $reply=New-MockD19Reply '/api/generate' 'fixture:latest' 56
    $reply | Add-Member -NotePropertyName thinking -NotePropertyValue @()
    Expect-D19Reject {Read-D19Answer $reply '/api/generate' 'fixture:latest' 56 10};$negative++
    Expect-D19Reject {Get-VerifiedPilotDefinitions $PSCommandPath};$negative++
    $fixture=[IO.File]::ReadAllBytes($pilot)
    Assert-D19 ((Get-PilotHelperHash $fixture $true) -ceq $script:observedHelperSha) 'D19 helper fixture changed'
    $encoding=New-Object Text.UTF8Encoding($false,$true)
    $lfText=$encoding.GetString($fixture).Replace("`r`n","`n")
    $lf=$encoding.GetBytes($lfText)
    $crlf=$encoding.GetBytes($lfText.Replace("`n","`r`n"))
    Assert-D19 ((Get-PilotHelperHash $lf $false) -ceq $helperSha -and (Get-PilotHelperHash $lf $true) -ceq $helperSha -and (Get-PilotHelperHash $crlf $true) -ceq $helperSelfTestCrlfSha) 'Exact D19 helper byte-variant policy failed'
    Expect-D19Reject {Get-PilotHelperHash $crlf $false};$negative++
    $editedLf=[byte[]]$lf.Clone();$editedLf[0]=$editedLf[0] -bxor 1
    $editedCrlf=[byte[]]$crlf.Clone();$editedCrlf[0]=$editedCrlf[0] -bxor 1
    $mixed=$encoding.GetBytes(([regex]::new("`r`n")).Replace($encoding.GetString($crlf),"`n",1))
    foreach ($invalid in @($editedLf,$editedCrlf,$mixed)) {
        Expect-D19Reject {Get-PilotHelperHash $invalid $true};$negative++
        Expect-D19Reject {Get-PilotHelperHash $invalid $false};$negative++
    }
    $failedState=@{starts=@();validated=@()}
    Expect-D19Reject {Invoke-D19Corpus 'fixture' {
        param($route,$body)
        Start-Sleep -Milliseconds 5
        New-MockD19Reply $route $body.model 56
    } {param($id) @{scope='synthetic-only'}} {
        param($event,$value)
        if ($event -ceq 'start') {$failedState.starts+=@($value)} else {$failedState.validated+=@($value.id)}
    }}
    Assert-D19 (($failedState.starts -join ',') -ceq 'fixed-7x8,en-1' -and ($failedState.validated -join ',') -ceq 'fixed-7x8') 'D19 failure must stop further cases and preserve prior validated progress';$negative++
    [ordered]@{result='synthetic-controls-pass';scope='mock responses and local parser only; no model, physical GPU, signed delivery or production claim';cases=$rows.Count;positive=$positive;negative=$negative;helper_sha256=$script:observedHelperSha;canonical_helper_sha256=$helperSha} | ConvertTo-Json -Compress
}
if ($SelfTest) { Invoke-D19SelfTest; return }

Assert-D19 ($ConfirmOwnerReady -and $env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Explicit owner-approved native Windows D19 only'
Assert-D19 ($SourceSha -cmatch '^[0-9a-f]{40}$' -and $BinarySha256 -cmatch '^[0-9a-f]{64}$') 'Independent lowercase candidate pins required'
$exe=Exact-File $Binary $BinarySha256
$chatFile=Exact-File $Chat $chatPin
$parent=Get-Item -LiteralPath $WorkParent
Assert-D19 ($parent.PSIsContainer -and -not ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $parent.FullName -match '^[A-Za-z]:\\' -and $parent.FullName.Length -le 80) 'Use an existing short local non-reparse test parent'
Assert-D19 ([IO.Path]::IsPathRooted($EngineDirectory)) 'Absolute installed engine directory required'
$engine=[IO.Path]::GetFullPath($EngineDirectory)
$engineItem=Get-Item -LiteralPath $engine
Assert-D19 ($engineItem.PSIsContainer -and -not ($engineItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Already installed regular official bundle directory required'
$serverExe=Exact-File (Join-Path $engine 'llama-server.exe') $enginePin
Assert-D19 (@(Get-Process -Name burncloud,llama-server -ErrorAction SilentlyContinue).Count -eq 0) 'Existing Node or model process; do not interfere'
$settings=[ordered]@{BURNCLOUD_HOST='127.0.0.1:0';BURNCLOUD_REGISTRY='off';BURNCLOUD_P2P='off';BURNCLOUD_LLAMA_ENGINE_DIR=$engine;BURNCLOUD_LLAMA_BACKEND='cuda13';BURNCLOUD_MAX_LOADED_MODELS='1';BURNCLOUD_NUM_THREAD='1'}
foreach ($key in @($settings.Keys)+@($settings.Keys | ForEach-Object {$_.Replace('BURNCLOUD_','OLAMA_')})+@('BURNCLOUD_MODELS','BURNCLOUD_REGISTRY_TOKEN','BURNCLOUD_P2P_SOURCES','OLAMA_REGISTRY_TOKEN','OLAMA_P2P_SOURCES')) {
    Assert-D19 (-not (Test-Path -LiteralPath ('Env:'+$key))) 'Use a clean shell without existing Node settings'
}
foreach ($prefix in @('BURNCLOUD','OLAMA')) {
    foreach ($suffix in @('PORT','MODEL','SHA256','KEY_FILE','MAX_TOKENS','MODE','EMBED_DIMENSIONS','EMBED_PROFILE_SHA256','EMBED_RECOVERY','REQUIRE_MODEL_PIN','REQUIRE_FULL_GPU','SERVING_PROFILE_SHA256','ATTEMPT_LIMIT','CUDA_THERMAL_LIMIT_C')) {
        Assert-D19 (-not (Test-Path -LiteralPath ('Env:'+$prefix+'_WORKER_'+$suffix))) 'Use a clean shell without Worker configuration'
    }
}
$work=Join-Path $parent.FullName ('d19-'+[Guid]::NewGuid().ToString('N'))
Assert-D19 (-not (Test-Path -LiteralPath $work)) 'Fresh isolated D19 directory required'
[IO.Directory]::CreateDirectory($work)|Out-Null
$settings.BURNCLOUD_MODELS=Join-Path $work 'models'
$report=[ordered]@{schema=1;result='fail';scope='owner-authorized isolated native Windows D19 semantic pilot; no signed delivery, WAN, endurance, production or tenant claim';source_sha=$SourceSha;binary_sha256=$BinarySha256;helper_sha256=$helperSha;corpus_id='d19-local-bilingual-v1';script_sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant();weights=@{chat=$chatPin};engine=@{kind='official-llama.cpp';backend='cuda13';tag='b13799';executable_sha256=$enginePin};thermal_limit_c=$ThermalLimitC;start_utc=[DateTime]::UtcNow.ToString('o')}
$node=$null;$http=$null;$script:durabilityJob=$null;$script:durabilityWatchdog=$null
$changed=@();$stage='engine-bundle';$alias='d19-pinned-chat'
try {
    $proof=& $exe engine verify --backend cuda13 --directory $engine | ConvertFrom-Json
    Assert-D19 ($LASTEXITCODE -eq 0 -and $proof.verified -eq $true -and $proof.tag -ceq 'b13799' -and $proof.backend -ceq 'cuda13') 'Official GPU bundle verification failed'
    $report.engine.verified_cuda_members=@()
    foreach ($member in @(
        @{name='ggml-cuda.dll';bytes=218930688;sha256='1be63182a925a81e41cd1d42a511ede77665905c23e105f5b99e86519f0be605'},
        @{name='cudart64_13.dll';bytes=551024;sha256='16ab35d8150b6105b7e49da264d360db4ece090157ad48d226c1dc7254136008'}
    )) {
        $path=Exact-File (Join-Path $engine $member.name) $member.sha256
        Assert-D19 ((Get-Item -LiteralPath $path).Length -eq $member.bytes) 'CUDA member length mismatch'
        $report.engine.verified_cuda_members+=@($member)
    }
    $report.engine.bundle_verified=$true
    $stage='gpu-device'
    $smi=@("$env:SystemRoot\System32\nvidia-smi.exe","$env:ProgramFiles\NVIDIA Corporation\NVSMI\nvidia-smi.exe") | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
    Assert-D19 (-not [string]::IsNullOrEmpty($smi)) 'Trusted local GPU telemetry missing'
    $report.device_before=Device
    $report.thermal_preflight=Read-DurabilityThermal $ThermalLimitC
    foreach ($key in $settings.Keys) {
        [Environment]::SetEnvironmentVariable($key,$settings[$key],'Process')
        $changed+=@($key)
    }
    $stage='owned-thermal-guard'
    Initialize-DurabilityGuard
    $script:durabilityJob=New-Object BurnCloudPilot.DurabilityJob
    $stdout=Join-Path $work 'node-stdout.log';$stderr=Join-Path $work 'node-stderr.log'
    $node=$script:durabilityJob.StartOwned($exe,'serve',$work,$stdout,$stderr)
    Assert-D19 ($script:durabilityJob.Contains($node)) 'Owned Node job membership not proven'
    $stopPath=Join-Path $work 'stop-d19.request'
    Assert-D19 (-not (Test-Path -LiteralPath $stopPath)) 'Existing stop marker refuses workload'
    $script:durabilityWatchdog=[BurnCloudPilot.ThermalGuard]::StartNvidia($smi,$stopPath,$script:durabilityJob,$ThermalLimitC)
    Assert-D19 ($script:durabilityWatchdog.WaitReady(8000) -and -not $script:durabilityWatchdog.Token.IsCancellationRequested) 'Independent thermal guard not ready'
    $stage='isolated-service'
    $deadline=[DateTime]::UtcNow.AddSeconds(45);$base=''
    while ([DateTime]::UtcNow -lt $deadline) {
        Assert-D19 (-not $node.HasExited -and -not $script:durabilityWatchdog.Token.IsCancellationRequested) 'Owned startup stopped'
        $line=(Read-StartupLog $stdout)+(Read-StartupLog $stderr)
        if ($line -match 'BurnCloud Node [^\r\n]*?(http://127\.0\.0\.1:[1-9][0-9]{0,4})/ui') {$base=$Matches[1];break}
        Start-Sleep -Milliseconds 200
    }
    Assert-D19 ($base.Length -gt 0) 'Owner-isolated loopback listener missing'
    $env:BURNCLOUD_HOST=$base
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $http=New-Object System.Net.Http.HttpClient($handler)
    $http.Timeout=[TimeSpan]::FromSeconds(30)
    $runtime=Json-Api '/api/runtime' -DeadlineMilliseconds 10000
    Assert-D19 ($runtime.runtime -ceq 'burncloud-node' -and $runtime.inference -eq $true -and $runtime.gpu_offload_supported -eq $true -and $runtime.engine.kind -ceq 'official-llama.cpp' -and $runtime.engine.tag -ceq 'b13799' -and $runtime.engine.backend -ceq 'cuda13' -and $runtime.engine.bundle_verified -eq $true -and $runtime.engine.gpu_device_enumerated -eq $true) 'Official native GPU runtime not ready'
    $report.version=$runtime.version
    $hardware=(Json-Api '/api/recommendations' -DeadlineMilliseconds 10000).hardware
    Assert-D19 ($hardware.os -ceq 'windows' -and $hardware.architecture -ceq 'x86_64' -and $hardware.gpu_visibility_filtered -eq $false -and @(Children).Count -eq 0) 'Unexpected native environment or initial model process'
    $stage='verified-weights'
    Install-Model $alias $chatFile $chatPin
    $report.weights_verified=$true
    $stage='d19-semantic-corpus'
    $placementState=@{initial=$null}
    $report.cases=@()
    $allCases=@(Invoke-D19Corpus $alias {
        param($route,$body)
        Json-Api $route $body -DeadlineMilliseconds 30000
    } {
        param($id)
        if ($null -eq $placementState.initial) {
            $placementState.initial=Model-Placement $alias $chatPin @()
            Assert-D19 ($placementState.initial.gpu_layers -eq 37 -and $placementState.initial.total_layers -eq 37) 'Full 37-layer GPU offload not proven'
        }
        Check-Resident $alias $chatPin 37 -DeadlineMilliseconds 10000
        $children=@(Children)
        Assert-D19 ($children.Count -eq 1 -and $children[0] -eq $placementState.initial.process_id) 'D19 actual engine instance changed'
        $memory=GpuMemory $children[0];$device=Device
        Check-DurabilityDevice $report.device_before $device
        $thermal=Read-DurabilityThermal $ThermalLimitC
        Assert-D19 ($memory.dedicated_bytes -gt 0 -and $memory.source -cin @('nvidia-smi-process','windows-wddm-process-dedicated')) 'D19 independent GPU memory missing'
        [ordered]@{gpu_layers=37;total_layers=37;process_id=$children[0];gpu_memory=$memory;device_used_mib=$device.used_mib;temperature_c=$thermal.temperature_c}
    } {
        param($event,$value)
        if ($event -ceq 'start') {$report.current_case=$value}
        elseif ($event -ceq 'validated') {$report.cases+=@($value)}
    })
    Assert-D19 ($report.cases.Count -eq 5 -and $allCases.Count -eq 5) 'Incomplete D19 semantic corpus'
    $report.chat=$placementState.initial
    $stage='unload'
    $null=Json-Api '/api/generate' @{model=$alias;keep_alive=0;stream=$false} -DeadlineMilliseconds 10000
    $deadline=[DateTime]::UtcNow.AddSeconds(10)
    do {
        if (@(Children).Count -eq 0 -and @((Json-Api '/api/ps' -DeadlineMilliseconds 5000).models).Count -eq 0) {break}
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    Assert-D19 (@(Children).Count -eq 0 -and @((Json-Api '/api/ps' -DeadlineMilliseconds 5000).models).Count -eq 0 -and -not (Get-Process -Id $report.chat.process_id -ErrorAction SilentlyContinue)) 'Owned model unload not proven'
    $report.device_after=Device
    Check-DurabilityDevice $report.device_before $report.device_after -RequireRestored
    $report.unload_proven=$true
    $report.result='pass'
} catch {
    $report.failure_stage=$stage
    $report.failure_type=$_.Exception.GetType().Name
} finally {
    if ($null -ne $http) {try {$http.Dispose()} catch {$report.result='fail';$report.failure_stage='http-cleanup'}}
    if ($report.result -ne 'pass' -and $null -ne $script:durabilityJob) {try {$null=$script:durabilityJob.Terminate()} catch {}}
    if ($null -ne $script:durabilityWatchdog) {
        try {
            $finished=$script:durabilityWatchdog.Finish(8000);$watch=$script:durabilityWatchdog.Snapshot()
            $report.independent_watchdog=[ordered]@{samples=$watch.samples;elapsed_ms=$watch.elapsed_ms;max_gap_ms=$watch.max_gap_ms;last_sample_age_ms=$watch.last_sample_age_ms;peak_c=$watch.peak_c;limit_c=$watch.limit_c;ready=$watch.ready;stopped=$watch.stopped;tripped=$watch.tripped;reason=$watch.reason;termination_succeeded=$watch.termination_succeeded}
            Assert-D19 ($finished -and $watch.ready -and -not $watch.tripped -and $watch.samples -ge 1 -and $watch.last_sample_age_ms -le 30000 -and $watch.max_gap_ms -le 30000 -and $watch.peak_c -lt $ThermalLimitC) 'Independent D19 thermal guard failed'
        } catch {$report.result='fail';$report.failure_stage='thermal-guard'}
        finally {try {$script:durabilityWatchdog.Dispose()} catch {$report.result='fail';$report.failure_stage='thermal-guard-cleanup'};$script:durabilityWatchdog=$null}
    }
    if ($null -ne $script:durabilityJob) {
        try {$report.owned_job_empty=$script:durabilityJob.TerminateAndWait(10000);Assert-D19 $report.owned_job_empty 'D19 owned cleanup failed'}
        catch {$report.result='fail';$report.failure_stage='owned-cleanup'}
        finally {try {$script:durabilityJob.Dispose()} catch {$report.result='fail';$report.failure_stage='owned-cleanup'};$script:durabilityJob=$null}
    }
    foreach ($key in $changed) {try {[Environment]::SetEnvironmentVariable($key,$null,'Process')} catch {$report.result='fail';$report.failure_stage='environment-cleanup'}}
    if ($report.Contains('http_failure')) {$report.Remove('http_failure')}
    if ($report.Contains('last_child_observation')) {$report.Remove('last_child_observation')}
    if ($report.result -eq 'pass' -and (-not $report.owned_job_empty -or -not $report.unload_proven)) {$report.result='fail';$report.failure_stage='final-proof'}
    $report.end_utc=[DateTime]::UtcNow.ToString('o')
    $reportPath=Join-Path $work 'd19-product-corpus-report.json'
    $file=[IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($report | ConvertTo-Json -Depth 12));$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}
    finally {$file.Dispose()}
    Write-Output "D19 report: $reportPath"
}
if ($report.result -ne 'pass') {throw ('D19 failed: '+$report.failure_stage)}
