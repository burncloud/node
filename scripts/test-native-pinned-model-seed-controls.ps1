# Synthetic parser and receipt controls. No real model, ticket, network or GPU.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'start-native-pinned-model-seed.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) {throw ($errors|Out-String)}
$wanted=@('Require','Exact-Count','Check-CompletedAcquisition','Check-SeedRoute','Quote-LocalArg','Decode-RelayMap','Check-SeedReady','Write-NewJson')
$defs=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $wanted})
if ($defs.Count -ne $wanted.Count) {throw 'Missing lease controls'}
. ([ScriptBlock]::Create(($defs|ForEach-Object {$_.Extent.Text}) -join [Environment]::NewLine))
$passed=0
function Expect-Failure([scriptblock]$Action,[string]$Message) {
    $failed=$false
    try {& $Action|Out-Null} catch {if ($_.Exception.Message -notlike "*$Message*") {throw};$failed=$true}
    Require $failed "Expected refusal: $Message";$script:passed++
}
$exePin='a'*64;$sourcePin='b'*40;$pin='c'*64;$n=2497280256L;$model='synthetic:q4_k_m'
$r=[pscustomobject]@{result='pass';verified=$true;binary_sha256=$exePin;source_sha=$sourcePin;model=$model;sha256=$pin;bytes=$n}
Check-CompletedAcquisition $r $exePin $sourcePin $model $pin $n;$passed++
$r.result='probe-pass';Expect-Failure {Check-CompletedAcquisition $r $exePin $sourcePin $model $pin $n} 'not a probe'
$r.result='pass';$r.verified='true';Expect-Failure {Check-CompletedAcquisition $r $exePin $sourcePin $model $pin $n} 'not a probe'
$r.verified=$true;Expect-Failure {Check-CompletedAcquisition $r ('d'*64) $sourcePin $model $pin $n} 'candidate identity mismatch'
Expect-Failure {Check-CompletedAcquisition $r $exePin $sourcePin $model ('e'*64) $n} 'model pin mismatch'
Expect-Failure {Check-CompletedAcquisition $r $exePin $sourcePin $model $pin ($n+1)} 'model pin mismatch'
$r.bytes='2497280256';Expect-Failure {Check-CompletedAcquisition $r $exePin $sourcePin $model $pin $n} 'integer receipt metric'
Check-SeedRoute '127.0.0.1' $false $false $false $false 900 420;$passed++
Check-SeedRoute '192.168.0.10' $false $false $false $false 900 420;$passed++
Check-SeedRoute '' $true $true $true $true 900 420;$passed++
Expect-Failure {Check-SeedRoute '8.8.8.8' $false $false $false $false 900 420} 'Public bind refused'
Expect-Failure {Check-SeedRoute '127.0.0.1' $true $true $true $true 900 420} 'Choose exactly one'
Expect-Failure {Check-SeedRoute '' $true $true $true $false 900 420} 'explicit owned configuration'
Expect-Failure {Check-SeedRoute '127.0.0.1' $false $true $false $false 900 420} 'explicit owned configuration'
Expect-Failure {Check-SeedRoute '127.0.0.1' $false $false $false $false 900 900} 'Invalid bounded source lease'
Require ((Quote-LocalArg 'C:\isolated folder\test.exe') -ceq '"C:\isolated folder\test.exe"') 'Windows argument quoting mismatch';$passed++
Expect-Failure {Quote-LocalArg 'C:\unsafe"arg'} 'Unsafe local'
Expect-Failure {Quote-LocalArg 'C:\trailing\'} 'Unsafe local'
Expect-Failure {Quote-LocalArg '\\server\share\file'} 'Unsafe local'
$raw=[Text.Encoding]::ASCII.GetBytes('https://example.invalid/')
$sha=[Security.Cryptography.SHA256]::Create()
try {$configPin=([BitConverter]::ToString($sha.ComputeHash($raw))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
Require ((Decode-RelayMap $raw $configPin) -ceq 'https://example.invalid/') 'Relay map mismatch';$passed++
Expect-Failure {Decode-RelayMap $raw ('0'*64)} 'pin mismatch'
$ready=[pscustomobject]@{seed_ready=$true;sha256=('sha256:'+$pin);bytes=$n;relay_only=$false;ticket_count=1;remaining_lease_ms=500000;process_limit_seconds=900;minimum_ready_seconds=420;workspace_required_bytes=($n+100);workspace_available_bytes_at_preflight=($n+1000);workspace_space_is_snapshot=$true;ticket_file='synthetic-private-path-never-return'}
$safe=Check-SeedReady $ready $pin $n $false 900 420
Require ($safe.seed_ready -and -not $safe.Contains('ticket_file')) 'Readiness sanitizer leaked private path';$passed++
Expect-Failure {Check-SeedReady $ready ('d'*64) $n $false 900 420} 'identity mismatch'
Expect-Failure {Check-SeedReady $ready $pin ($n+1) $false 900 420} 'identity mismatch'
Expect-Failure {Check-SeedReady $ready $pin $n $true 900 420} 'route mismatch'
$ready.remaining_lease_ms=419999;Expect-Failure {Check-SeedReady $ready $pin $n $false 900 420} 'window mismatch'
$ready.remaining_lease_ms=500000;$ready.workspace_available_bytes_at_preflight=$n;Expect-Failure {Check-SeedReady $ready $pin $n $false 900 420} 'workspace proof mismatch'
$ready.workspace_available_bytes_at_preflight=($n+1000);$ready.ticket_count=2;Expect-Failure {Check-SeedReady $ready $pin $n $false 900 420} 'route mismatch'
Write-Output "Verified synthetic native model seed controls: $passed"
