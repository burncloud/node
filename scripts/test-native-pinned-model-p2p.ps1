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
    [switch]$RelayOnly,
    [string]$OwnedRelayConfig,
    [string]$OwnedRelaySha256,
    [string]$OwnedRelayAuthFile,
    [switch]$ProbeOnly,
    [switch]$LongDirectProbe,
    [ValidateSet('Resume','Cold')][string]$ProbeProfile='Resume',
    [switch]$RequireTwoRelayEndpoints,
    [ValidateRange(1,6)][int]$ReceiverParallelism=1,
    [ValidateRange(60,14400)][int]$MaxTransferSeconds=7200,
    [switch]$SeedOnceAfterVerified,
    [string]$SeedWorkDirectory,
    [string]$SeedBindIp,
    [switch]$SeedViaRelay,
    [ValidateRange(16384,1099511627776)][long]$SeedUploadBps=2097152,
    [ValidateRange(60,3600)][int]$SeedSeconds=900,
    [ValidateRange(1,3599)][int]$SeedMinReadySeconds=420
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$model='qwen3-4b-pilot:q4_k_m'
$pin='7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5'
$bytes=[long]2497280256
function Require([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}
# PowerShell 7/.NET 9+ can bind a null string as an empty environment
# value. An empty BURNCLOUD_P2P_PARALLELISM is not the same as absence.
# Remove via the Env provider; preserve actual previous empty values on a
# runtime where they are supported. Never print environment contents.
function Set-PilotProcessEnvironment([string]$Name,[AllowNull()][object]$Value) {
    if ($null -eq $Value) {
        $entry='Env:'+$Name
        if (Test-Path -LiteralPath $entry) {Remove-Item -LiteralPath $entry -ErrorAction Stop}
        Require (-not [Environment]::GetEnvironmentVariables('Process').Contains($Name)) 'Pilot environment entry was not removed'
    } else {
        [Environment]::SetEnvironmentVariable($Name,[string]$Value,'Process')
    }
}
# A WAN probe never publishes a source. Follow-on sharing is a separate
# explicitly requested lease, only after independent model verification and
# the receiver's acquisition receipt has been written.
function Check-FollowOnOptIn([bool]$Enabled,[bool]$OnlyProbe,[bool]$AnyOption,[string]$Work,[string]$Bind,[bool]$ViaRelay,[int]$Seconds,[int]$Min,[bool]$HaveRelayAuth) {
    if (-not $Enabled) {Require (-not $AnyOption) 'Seed options require explicit SeedOnceAfterVerified';return}
    Require (-not $OnlyProbe) 'Bounded probe cannot start a source'
    Require (-not [string]::IsNullOrWhiteSpace($Work) -and $Work -cmatch '^[A-Za-z]:\\') 'Seed work directory must be explicit and local'
    Require ($ViaRelay -ne (-not [string]::IsNullOrWhiteSpace($Bind))) 'Choose one explicit private bind or owned relay'
    Require (-not $ViaRelay -or $HaveRelayAuth) 'Follow-on relay requires an explicit owner relay and protected authorization'
    Require ($Seconds -ge 60 -and $Seconds -le 3600 -and $Min -gt 0 -and $Min -lt $Seconds) 'Invalid seed lease'
    if (-not $ViaRelay) {
        Require ($Bind -cmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$') 'Seed source requires private IPv4'
        $p=$null;Require ([Net.IPAddress]::TryParse($Bind,[ref]$p) -and $p.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) 'Invalid seed IPv4'
        $b=$p.GetAddressBytes();Require ($b[0] -eq 10 -or $b[0] -eq 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) 'Public seed bind refused'
    }
}
# Local private envelope only. Never print, return, or persist contents.
function Check-TicketEnvelope([IO.Stream]$Reader) {
    Require ($Reader.CanRead -and $Reader.CanSeek -and $Reader.Length -gt 0 -and $Reader.Length -le 1048576) 'Invalid private ticket file length'
    $mem=New-Object IO.MemoryStream
    try {
        $Reader.Position=0
        $Reader.CopyTo($mem)
        $raw=$mem.ToArray()
        try {
            foreach ($b in $raw) {
                Require ($b -eq 9 -or $b -eq 10 -or $b -eq 13 -or ($b -ge 32 -and $b -le 126)) 'Private ticket file must be ASCII without a BOM'
            }
            $lines=@([Text.Encoding]::ASCII.GetString($raw).Split([char]10) | ForEach-Object {$_.Trim()} | Where-Object {$_.Length -gt 0})
            Require ($lines.Count -ge 1 -and $lines.Count -le 32) 'Invalid private ticket line count'
            foreach ($line in $lines) {
                Require ($line.Length -le 8192 -and $line -cmatch '^(burncloud1_|olama1_)[A-Za-z0-9_-]+$') 'Private ticket envelope prefix or encoding is invalid'
            }
        } finally { [Array]::Clear($raw,0,$raw.Length) }
    } finally {
        $Reader.Position=0
        $mem.Dispose()
    }
}
# .NET Framework's redirected Process stdin writer uses Console.InputEncoding
# and AutoFlush may write a BOM before BaseStream copying. Framework lacks
# StandardInputEncoding; set the no-preamble encoding for this dedicated
# child launch and immediately restore the previous encoding.
function Start-NoBomTicketChild([Diagnostics.Process]$Process) {
    $encoding=New-Object Text.UTF8Encoding($false)
    $info=$Process.StartInfo
    Require ($info.RedirectStandardInput -and -not $info.UseShellExecute) 'Expected redirected private child input'
    if ($null -ne $info.PSObject.Properties['StandardInputEncoding']) {
        $info.StandardInputEncoding=$encoding
        Require ($Process.Start()) 'Cannot launch owned P2P CLI'
    } else {
        $original=[Console]::InputEncoding
        try {
            [Console]::InputEncoding=$encoding
            Require ([Console]::InputEncoding.GetPreamble().Length -eq 0) 'Cannot configure no-BOM private child input'
            Require ($Process.Start()) 'Cannot launch owned P2P CLI'
        } finally { [Console]::InputEncoding=$original }
    }
    Require ($Process.StandardInput.Encoding.GetPreamble().Length -eq 0) 'Private child stdin has an unexpected preamble'
}
function Count-Exact([object]$Value) {
    Require ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) 'Expected integer metric'
    Require ($Value -ge 0 -and $Value -le [long]::MaxValue) 'Invalid metric range'
    return [long]$Value
}
# Configuration is deliberately supplied through a local file, never argv URLs,
# ambient settings, a ticket-selected relay, or an implicit public fallback.
function Expected-RelayPolicy([bool]$AllowRelay,[bool]$HaveConfig,[bool]$HavePin,[bool]$ForceRelay=$false) {
    Require ($HaveConfig -eq $HavePin) 'Owned relay configuration and SHA-256 must be supplied together'
    Require (-not $HaveConfig -or $AllowRelay) 'Owned relay configuration requires explicit Relay'
    Require (-not $ForceRelay -or ($AllowRelay -and $HaveConfig -and $HavePin)) 'RelayOnly requires explicit Relay and an owned relay configuration pin'
    if ($HaveConfig) { return 'custom' }
    if ($AllowRelay) { return 'public' }
    return 'disabled'
}
function Decode-OwnedRelayConfig([byte[]]$Raw,[string]$Pin) {
    Require ($Pin -cmatch '^[0-9a-f]{64}$') 'Invalid owned relay SHA-256'
    Require ($null -ne $Raw -and $Raw.Length -gt 0 -and $Raw.Length -le 4096) 'Invalid owned relay configuration length'
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $actual=([BitConverter]::ToString($sha.ComputeHash($Raw))).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
    Require ($actual -ceq $Pin) 'Owned relay configuration SHA-256 mismatch'
    foreach ($b in $Raw) {
        Require ($b -ge 32 -and $b -le 126) 'Owned relay configuration must be one printable ASCII line'
    }
    # The actual Rust Node validates URL scheme, credentials, host, path,
    # port, duplicates, allowlist size and transport policy.
    return [Text.Encoding]::ASCII.GetString($Raw)
}
# Explicit direct-only tuning is confined to this single receiver. Omission
# preserves the exact candidate default, and never changes a relay fixture.
function Requested-DirectParallelism([bool]$Explicit,[int]$Value,[bool]$AllowRelay,[bool]$DualLimits,[bool]$FollowOn=$false) {
    if (-not $Explicit) {return 0}
    Require (-not $AllowRelay -and -not $DualLimits -and -not $FollowOn) 'Explicit receiver parallelism requires direct-only acquisition without follow-on serving'
    Require ($Value -ge 1 -and $Value -le 6) 'Invalid explicit receiver parallelism'
    return $Value
}
function Check-ReceiverStatus([object]$State,[bool]$AllowRelay,[string]$ExpectedPolicy,[bool]$ForceRelay=$false,[bool]$DualLimits=$false,[bool]$ExpectAuth=$false,[int]$ExpectedParallelism=0) {
    Require ($State.enabled -is [bool] -and $State.enabled -and $State.receive_only -is [bool] -and $State.receive_only) 'Not receiver-only'
    Require ($State.relay -is [bool] -and $State.relay -eq $AllowRelay) 'Unexpected relay policy'
    Require ($State.relay_policy -is [string] -and $State.relay_policy -ceq $ExpectedPolicy) 'Actual receiver relay policy differs from requested policy'
    $auth=$State.PSObject.Properties['relay_auth_configured']
    if ($ExpectAuth) {
        Require ($ExpectedPolicy -ceq 'custom' -and $null -ne $auth -and $auth.Value -is [bool] -and $auth.Value) 'Explicit owner relay authorization is not confirmed'
    } elseif ($null -ne $auth) {
        Require ($auth.Value -is [bool] -and -not $auth.Value) 'Unexpected owner relay authorization configuration'
    }
    $flag=$State.PSObject.Properties['relay_only']
    if ($ForceRelay) {
        Require ($null -ne $flag -and $flag.Value -is [bool] -and $flag.Value) 'Explicit relay-only mode is not confirmed'
    } elseif ($null -ne $flag) {
        Require ($flag.Value -is [bool] -and -not $flag.Value) 'Unexpected relay-only mode'
    }
    if ($ForceRelay) {
        $obs=Network-Observation $State
        if ($null -ne $obs) {
            Require (-not $obs.bound_ipv4 -and -not $obs.bound_ipv6) 'Forced relay receiver bound a direct IP socket'
        }
    }
    if ($DualLimits) {
        Require ($ForceRelay -and $ExpectedPolicy -ceq 'custom') 'Dual-stream limits require forced owner relay'
        Require ($null -ne $State.PSObject.Properties['parallelism'] -and
                 $null -ne $State.PSObject.Properties['download_limit_bps']) 'Missing actual dual-stream limit observation'
        Require ((Count-Exact $State.parallelism) -eq 2L -and
                 (Count-Exact $State.download_limit_bps) -eq 2097152L) 'Actual dual-stream limits differ from controlled fixture'
    }
    if ($ExpectedParallelism -ne 0) {
        Require ($ExpectedParallelism -ge 1 -and $ExpectedParallelism -le 6 -and -not $AllowRelay -and -not $ForceRelay -and -not $DualLimits -and $ExpectedPolicy -ceq 'disabled') 'Explicit receiver parallelism requires direct-only acquisition'
        Require ($null -ne $State.PSObject.Properties['parallelism']) 'Missing actual receiver parallelism'
        Require ((Count-Exact $State.parallelism) -eq $ExpectedParallelism) 'Actual receiver parallelism differs from request'
    }
    Require ($State.source_file -is [bool] -and -not $State.source_file) 'Unexpected persisted source configuration'
    Require ((Count-Exact $State.uploaded) -eq 0 -and @($State.shares).Count -eq 0 -and @($State.peers).Count -eq 0) 'Receiver shared data or saved peers'
}
# Only known booleans/enums/integers enter the report. No address, relay URL,
# peer identity, path identifier, capabilities or raw transport error.
function Network-Observation([object]$State) {
    if ($null -eq $State.PSObject.Properties['network_observation'] -or $null -eq $State.network_observation) { return $null }
    $n=$State.network_observation
    Require ($n.report_status -is [string] -and $n.report_status -cin @('disabled','pending','available')) 'Invalid network report state'
    Require ($n.bound_ipv4 -is [bool] -and $n.bound_ipv6 -is [bool]) 'Invalid bound-family observation'
    $safe=[ordered]@{report_status=$n.report_status;bound_ipv4=$n.bound_ipv4;bound_ipv6=$n.bound_ipv6}
    if ($n.report_status -ceq 'available') {
        foreach ($k in @('udp_ipv4_roundtrip','udp_ipv6_roundtrip','global_ipv4_observed','global_ipv6_observed','preferred_relay_observed')) {
            Require ($n.$k -is [bool]) 'Invalid network observation boolean'
            $safe[$k]=$n.$k
        }
        foreach ($k in @('mapping_varies_ipv4','mapping_varies_ipv6')) {
            Require ($null -ne $n.PSObject.Properties[$k]) 'Missing NAT mapping observation'
            Require ($null -eq $n.$k -or $n.$k -is [bool]) 'Invalid NAT mapping observation'
            $safe[$k]=$n.$k
        }
        foreach ($k in @('https_relay_min_ms','qad_ipv4_min_ms','qad_ipv6_min_ms')) {
            Require ($null -ne $n.PSObject.Properties[$k]) 'Missing relay latency observation'
            $safe[$k]=if ($null -eq $n.$k) {$null} else {Count-Exact $n.$k}
        }
    }
    return $safe
}
function Transport-Observation([object]$Raw,[long]$Elapsed) {
    Require ($null -ne $Raw) 'Missing transport observation'
    $dial=Count-Exact $Raw.dial_attempts;$failed=Count-Exact $Raw.dial_failures;$table=Count-Exact $Raw.table_failures
    $hasTableRetries=$null -ne $Raw.PSObject.Properties['table_retries']
    $tableRetries=if ($hasTableRetries) {Count-Exact $Raw.table_retries} else {0L}
    Require ($dial -le 32 -and $failed -le $dial -and $tableRetries -le $dial-$failed -and
        $tableRetries -le $table -and $failed+$table -le $dial+$tableRetries) 'Invalid discovery accounting'
    $seen=@{};$peers=@()
    foreach ($p in @($Raw.peers)) {
        $attempt=Count-Exact $p.attempt
        Require ($attempt -lt $dial -and -not $seen.ContainsKey($attempt) -and $p.fresh -is [bool]) 'Invalid anonymous peer observation'
        $seen[$attempt]=$true
        $row=[ordered]@{attempt=$attempt;fresh=$p.fresh;sample_elapsed_ms=$null;observation=$null}
        if ($null -ne $p.sample_elapsed_ms) {
            $row.sample_elapsed_ms=Count-Exact $p.sample_elapsed_ms
            Require ($row.sample_elapsed_ms -le $Elapsed -and $null -ne $p.observation) 'Invalid transport sample time'
        } else {Require ($null -eq $p.observation -and -not $p.fresh) 'Observation without sample time'}
        if ($null -ne $p.observation) {
            $o=$p.observation;$safe=[ordered]@{}
            foreach ($k in @('direct_ipv4_paths','direct_ipv6_paths','relay_paths','connection_quic_rx_bytes','connection_quic_tx_bytes','connection_sent_packets','connection_lost_packets')) {
                $safe[$k]=Count-Exact $o.$k
            }
            # Backward compatible: old clients do not report redials.
            if ($null -ne $o.PSObject.Properties['reconnect']) {
                $r=$o.reconnect;$redial=[ordered]@{}
                Require ($null -ne $r -and $r.closed -is [bool]) 'Invalid reconnect observation'
                foreach ($k in @('connection_generation','attempts','successes','failures','incomplete')) {
                    $redial[$k]=Count-Exact $r.$k
                }
                Require ($redial.attempts -le 1000000L -and $redial.connection_generation -eq $redial.successes -and
                    $redial.successes -le $redial.attempts -and $redial.failures -le $redial.attempts -and $redial.incomplete -le $redial.attempts -and
                    $redial.successes+$redial.failures+$redial.incomplete -eq $redial.attempts) 'Invalid reconnect accounting'
                $redial.closed=$r.closed
                $safe.reconnect=$redial
            }
            $safe.selected=$null
            if ($null -ne $o.selected) {
                $x=$o.selected
                Require ($x.kind -is [string] -and $x.kind -cin @('direct_ipv4','direct_ipv6','relay','unknown')) 'Invalid sampled path kind'
                $v=[ordered]@{kind=$x.kind}
                foreach ($k in @('rtt_ms','cwnd_bytes','mtu_bytes','congestion_events','sent_packets','lost_packets','quic_rx_bytes','quic_tx_bytes')) {$v[$k]=Count-Exact $x.$k}
                Require ($null -ne $x.PSObject.Properties['bandwidth_estimate_bps']) 'Missing congestion estimate'
                $v.bandwidth_estimate_bps=if ($null -eq $x.bandwidth_estimate_bps) {$null} else {Count-Exact $x.bandwidth_estimate_bps}
                if ($null -ne $x.PSObject.Properties['relay_endpoint_slot'] -and $null -ne $x.relay_endpoint_slot) {
                    $slot=Count-Exact $x.relay_endpoint_slot
                    Require ($x.kind -ceq 'relay' -and $slot -lt 64L) 'Invalid anonymous relay endpoint slot'
                    $v.relay_endpoint_slot=$slot
                }
                $safe.selected=$v
            }
            $row.observation=$safe
        }
        $peers+=,$row
    }
    Require ($peers.Count+$failed -le $dial) 'Invalid peer sample accounting'
    $safeTransport=[ordered]@{dial_attempts=$dial;dial_failures=$failed;table_failures=$table;peers=$peers}
    if ($hasTableRetries) {$safeTransport.table_retries=$tableRetries}
    return $safeTransport
}
function Check-ModelProof([object]$Proof,[string]$Name,[string]$Hash,[long]$Length) {
    Require ($Proof.verified -is [bool] -and $Proof.verified -and $Proof.model -ceq $Name) 'Exact local model proof absent'
    Require ($Proof.digest -ceq ('sha256:'+$Hash) -and (Count-Exact $Proof.size) -eq $Length) 'Independent model identity mismatch'
}
# Older candidates can still resume the verified cache. Only a newer runtime
# that actually supplies validated phase observations may claim these metrics.
# Anonymous scheduler outcomes only; never copy raw peer errors or identities.
function Recovery-Observation([object]$Raw,[object]$Transport,[long]$Retries) {
    Require ($null -ne $Raw -and (Count-Exact $Raw.schema) -eq 1 -and $null -ne $Transport) 'Invalid peer recovery observation'
    $seen=@{};$known=@{};$sources=@();$failures=0L
    foreach ($p in @($Transport.peers)) {$known[[long]$p.attempt]=$true}
    Require (@($Raw.sources).Count -le 32) 'Excessive peer recovery rows'
    $outcomes=@('serial_recovery_started','serial_retry','old_epoch_ignored','already_retired',
        'retired_nonrecoverable','retired_consecutive_budget','retired_lifetime_budget')
    $retired=@('retired_nonrecoverable','retired_consecutive_budget','retired_lifetime_budget')
    foreach ($row in @($Raw.sources)) {
        $a=Count-Exact $row.attempt
        Require ($a -lt 32L -and $known.ContainsKey($a) -and -not $seen.ContainsKey($a)) 'Invalid peer recovery ordinal'
        $seen[$a]=$true;$safe=[ordered]@{attempt=$a}
        foreach($k in @('failures','recoverable_failures','body_deadlines','nonrecoverable_failures','consecutive_interruptions','lifetime_interruptions')){
            $safe[$k]=Count-Exact $row.$k
            Require ($safe[$k] -le 1000000L) 'Peer recovery metric out of bounds'
        }
        Require ($safe.failures -gt 0 -and $safe.recoverable_failures+$safe.nonrecoverable_failures -eq $safe.failures -and
            $safe.body_deadlines -le $safe.recoverable_failures -and $safe.consecutive_interruptions -le 3 -and
            $safe.lifetime_interruptions -le 24 -and $safe.consecutive_interruptions -le $safe.lifetime_interruptions -and
            $safe.lifetime_interruptions -le $safe.recoverable_failures) 'Peer recovery counters do not reconcile'
        Require ($row.last_disposition -is [string] -and $row.last_disposition -cin $outcomes) 'Invalid peer recovery disposition'
        $reason=$row.retired_reason
        if ($null -ne $reason) {
            Require ($reason -is [string] -and $reason -cin $retired -and
                ($row.last_disposition -ceq $reason -or $row.last_disposition -ceq 'already_retired')) 'Invalid peer retirement reason'
            if ($reason -ceq 'retired_consecutive_budget') { Require ($safe.consecutive_interruptions -eq 3) 'Consecutive retry budget not exhausted' }
            if ($reason -ceq 'retired_lifetime_budget') { Require ($safe.lifetime_interruptions -eq 24) 'Lifetime retry budget not exhausted' }
            if ($reason -ceq 'retired_nonrecoverable') { Require ($safe.nonrecoverable_failures -gt 0) 'Missing nonrecoverable failure' }
        } else {
            Require ($row.last_disposition -cnotin ($retired+@('already_retired'))) 'Retired peer lacks first retirement reason'
        }
        $safe.last_disposition=$row.last_disposition;$safe.retired_reason=$reason
        $failures+=$safe.failures
        $sources+=,$safe
    }
    Require ($failures -le $Retries) 'Peer recovery failures exceed scheduler retry count'
    return [ordered]@{schema=1;sources=$sources}
}
function Phase-Observation([object]$Last,[long]$PeerBytes,[long]$Contributors) {
    if ($null -eq $Last.PSObject.Properties['phases']) { return $null }
    $phase=$Last.phases
    Require ($null -ne $phase) 'Missing phase observation object'
    $fields=@('observed_elapsed_ms','first_handshake_ms','first_verified_table_ms',
              'verified_table_sources','cache_scan_complete_ms','first_peer_payload_ms','first_verified_peer_piece_ms')
    foreach ($key in $fields) { Require ($null -ne $phase.PSObject.Properties[$key]) 'Missing phase metric' }
    $elapsed=Count-Exact $phase.observed_elapsed_ms
    $tables=Count-Exact $phase.verified_table_sources
    Require ($tables -le 32 -and $tables -ge $Contributors) 'Invalid phase source accounting'
    # Only allow the enumerated numerical observations to leave the receipt.
    $safe=[ordered]@{observed_elapsed_ms=$elapsed;verified_table_sources=$tables}
    foreach ($key in @('first_handshake_ms','first_verified_table_ms','cache_scan_complete_ms','first_peer_payload_ms','first_verified_peer_piece_ms')) {
        $value=$phase.$key
        if ($null -ne $value) {
            $value=Count-Exact $value
            Require ($value -le $elapsed) 'Phase time exceeds sampled elapsed'
        }
        $safe[$key]=$value
    }
    $h=$safe.first_handshake_ms;$t=$safe.first_verified_table_ms;$c=$safe.cache_scan_complete_ms
    $payload=$safe.first_peer_payload_ms;$verified=$safe.first_verified_peer_piece_ms
    Require (($tables -gt 0) -eq ($null -ne $t)) 'Verified-table phase/source mismatch'
    if ($null -ne $t) { Require ($null -ne $h -and $h -le $t) 'Phase timing sequence mismatch' }
    if ($null -ne $c) { Require ($null -ne $t -and $t -le $c) 'Phase timing sequence mismatch' }
    if ($null -ne $payload) { Require ($null -ne $c -and $c -le $payload) 'Phase timing sequence mismatch' }
    Require (($PeerBytes -gt 0) -eq ($null -ne $verified)) 'Verified piece phase/byte mismatch'
    if ($null -ne $verified) { Require ($null -ne $payload -and $payload -le $verified) 'Phase timing sequence mismatch' }
    # Optional raw observations are a separate diagnostic, never credited as
    # valid bytes. Only whitelisted numerical fields are copied.
    if ($null -ne $phase.PSObject.Properties['peer_payload_observation']) {
        $raw=$phase.peer_payload_observation
        Require ($null -ne $raw) 'Missing peer payload observation'
        foreach ($key in @('raw_body_bytes','last_payload_ms','active_piece_requests','peak_piece_requests','peak_piece_requests_per_source','body_deadlines')) {
            Require ($null -ne $raw.PSObject.Properties[$key]) 'Missing peer payload observation metric'
        }
        $bytes=Count-Exact $raw.raw_body_bytes
        $active=Count-Exact $raw.active_piece_requests
        $peak=Count-Exact $raw.peak_piece_requests
        $sourcePeak=Count-Exact $raw.peak_piece_requests_per_source
        $deadlines=Count-Exact $raw.body_deadlines
        $lastPayload=$raw.last_payload_ms
        Require ($bytes -ge $PeerBytes -and $active -le $peak -and $sourcePeak -le $peak -and (($peak -gt 0) -eq ($sourcePeak -gt 0))) 'Invalid peer payload observation accounting'
        Require (($bytes -gt 0) -eq ($null -ne $lastPayload) -and ($bytes -gt 0) -eq ($null -ne $payload)) 'Raw payload timing mismatch'
        if ($null -ne $lastPayload) {
            $lastPayload=Count-Exact $lastPayload
            Require ($payload -le $lastPayload -and $lastPayload -le $elapsed -and $peak -gt 0) 'Raw payload timing mismatch'
        }
        if ($deadlines -gt 0) { Require ($peak -gt 0) 'Invalid peer payload observation accounting' }
        $safe['peer_payload_observation']=[ordered]@{raw_body_bytes=$bytes;last_payload_ms=$lastPayload;active_piece_requests=$active;peak_piece_requests=$peak;peak_piece_requests_per_source=$sourcePeak;body_deadlines=$deadlines}
    }
    $tableRetries=0L
    if ($null -ne $phase.PSObject.Properties['transport_observation']) {
        $safe['transport_observation']=Transport-Observation $phase.transport_observation $elapsed
        if ($safe.transport_observation.Contains('table_retries')) {
            $tableRetries=$safe.transport_observation.table_retries
            $available=$safe.transport_observation.dial_attempts-$safe.transport_observation.dial_failures
            Require ($tables -le $available -and $tables+$safe.transport_observation.table_failures -le $available+$tableRetries) 'Invalid verified table accounting'
            Require ($tableRetries -le (Count-Exact $Last.retries)) 'Table retries exceed transfer retry count'
        }
    }
    if ($null -ne $phase.PSObject.Properties['peer_recovery_observation']) {
        Require ($safe.Contains('transport_observation')) 'Peer recovery requires anonymous transport observations'
        $safe['peer_recovery_observation']=Recovery-Observation $phase.peer_recovery_observation $safe.transport_observation ((Count-Exact $Last.retries)-$tableRetries)
    }
    return $safe
}
function Transfer-Totals([object]$Last,[string]$Name,[string]$Hash,[long]$Length,[System.Collections.Generic.Dictionary[string,long]]$SourceSlots=$null,[bool]$ExpectAuth=$false) {
    Require ($Last.model -ceq $Name -and $Last.digest -ceq ('sha256:'+$Hash)) 'Transfer model identity mismatch'
    $completed=Count-Exact $Last.completed
    Require ((Count-Exact $Last.total) -eq $Length -and $completed -le $Length) 'Transfer length mismatch'
    $peer=Count-Exact $Last.peer_bytes
    $reused=Count-Exact $Last.reused_bytes
    $origin=Count-Exact $Last.origin_bytes
    Require ($origin -eq 0 -and $peer -le $Length -and $reused -le $Length -and $peer+$reused -eq $completed) 'Non-peer origin or incomplete byte accounting'
    $direct=0L; $relayBytes=0L; $unknown=0L
    $contributions=@();$sourceProgress=@();$seenSlots=@{};$sourceAttempts=@();$seenAttempts=@{}
    Require (@($Last.sources).Count -le 32) 'Excessive source contribution rows'
    foreach ($source in @($Last.sources)) {
        $d=Count-Exact $source.sampled_route_bytes.direct
        $r=Count-Exact $source.sampled_route_bytes.relay
        $u=Count-Exact $source.sampled_route_bytes.unknown
        Require ($d -le $Length -and $r -le $Length -and $u -le $Length) 'Invalid route contribution'
        $sourceBytes=Count-Exact $source.bytes
        Require ($d+$r+$u -eq $sourceBytes) 'Route contribution mismatch'
        $direct+=$d; $relayBytes+=$r; $unknown+=$u
        if ($sourceBytes -gt 0L) {
            $contributions+=,[ordered]@{verified_bytes=$sourceBytes;direct_bytes=$d;relay_bytes=$r;unknown_bytes=$u}
            # New clients attach the same anonymous dial ordinal used by
            # transport observations; older clients cannot correlate these.
            if ($null -ne $source.PSObject.Properties['attempt']) {
                $attempt=Count-Exact $source.attempt
                Require ($attempt -lt 32L -and -not $seenAttempts.ContainsKey($attempt)) 'Invalid verified source attempt'
                $seenAttempts[$attempt]=$true
                $sourceAttempts+=,[ordered]@{attempt=$attempt;verified_bytes=$sourceBytes;direct_bytes=$d;relay_bytes=$r;unknown_bytes=$u}
            }
            if ($null -ne $SourceSlots) {
                # Use the identity only in a private, process-local ordinal
                # map for this probe, never in any serialized receipt.
                Require ($source.node_id -is [string] -and $source.node_id -cmatch '^[0-9a-f]{64}$') 'Invalid local source identity'
                if (-not $SourceSlots.ContainsKey($source.node_id)) {
                    Require ($SourceSlots.Count -lt 32) 'Too many local source ordinals'
                    $SourceSlots.Add($source.node_id,[long]$SourceSlots.Count)
                }
                $slot=$SourceSlots[$source.node_id]
                Require (-not $seenSlots.ContainsKey($slot)) 'Duplicate local source ordinal'
                $seenSlots[$slot]=$true
                $sourceProgress+=,[ordered]@{slot=$slot;verified_bytes=$sourceBytes}
            }
        }
    }
    Require ($direct+$relayBytes+$unknown -eq $peer) 'Sampled route totals mismatch'
    Require ((Count-Exact $Last.peers) -eq @($Last.sources).Count) 'Peer count differs from receipt'
    $phases=Phase-Observation $Last $peer (Count-Exact $Last.peers)
    $attemptsAvailable=$sourceAttempts.Count -gt 0
    if ($attemptsAvailable) {
        Require ($sourceAttempts.Count -eq $contributions.Count -and $null -ne $phases -and $phases.Contains('transport_observation')) 'Incomplete verified source attempt attribution'
        $observed=@{}
        foreach ($p in $phases.transport_observation.peers) {$observed[$p.attempt]=$true}
        foreach ($a in $sourceAttempts) {Require ($observed.ContainsKey($a.attempt)) 'Verified source attempt lacks transport observation'}
    }
    # No node IDs, addresses, capabilities or local file paths enter the receipt.
    [ordered]@{phase_observation_status=$(if ($null -eq $phases) {'unavailable'} else {'available'});phases=$phases;peer_bytes=$peer;reused_bytes=$reused;origin_bytes=$origin;direct_bytes=$direct;relay_bytes=$relayBytes;unknown_bytes=$unknown;
        peers=(Count-Exact $Last.peers);contributing_sources=$contributions.Count;source_contributions=@($contributions|Sort-Object -Property {$_.verified_bytes} -Descending);source_attempts_available=$attemptsAvailable;source_attempts=@($sourceAttempts|Sort-Object -Property {$_.attempt});source_progress_available=($null -ne $SourceSlots);source_progress=@($sourceProgress|Sort-Object -Property {$_.slot});elapsed_ms=(Count-Exact $Last.elapsed_ms);speed_bps=(Count-Exact $Last.speed_bps);
        retries=(Count-Exact $Last.retries);hedges=(Count-Exact $Last.hedges)}
}
function Transfer-Receipt([object]$Last,[string]$Name,[string]$Hash,[long]$Length) {
    Require ($Last.status -ceq 'success' -and $Last.model -ceq $Name -and $Last.digest -ceq ('sha256:'+$Hash)) 'Exact completed transfer absent'
    Require ((Count-Exact $Last.completed) -eq $Length) 'Transfer length mismatch'
    Transfer-Totals $Last $Name $Hash $Length
}
function Check-ForcedRoute([object]$Totals,[object]$State,[bool]$ForceRelay=$false) {
    if (-not $ForceRelay) { return }
    Require ($Totals.origin_bytes -eq 0L -and $Totals.direct_bytes -eq 0L -and $Totals.unknown_bytes -eq 0L -and $Totals.relay_bytes -eq $Totals.peer_bytes) 'Forced relay transfer used non-relay or unknown route bytes'
    if ($Totals.peer_bytes -gt 0L) {
        $obs=Network-Observation $State
        Require ($null -ne $obs -and -not $obs.bound_ipv4 -and -not $obs.bound_ipv6) 'Successful forced relay bytes require no direct IP socket observation'
    }
}
function Partial-Observation([object]$State,[string]$Name,[string]$Hash,[long]$Length,[bool]$AllowRelay,[string]$ExpectedPolicy,[bool]$ForceRelay=$false,[System.Collections.Generic.Dictionary[string,long]]$SourceSlots=$null,[bool]$ExpectAuth=$false) {
    Check-ReceiverStatus $State $AllowRelay $ExpectedPolicy $ForceRelay $false $ExpectAuth
    $active=@($State.active)
    Require ($active.Count -le 1) 'Ambiguous isolated receiver transfer'
    if ($active.Count -eq 1) {
        $snapshot=$active[0];$where='active'
    } else {
        $snapshot=$State.last;$where='last'
    }
    Require ($null -ne $snapshot) 'No transfer observation'
    $allowed=@('finding peers','verified piece table','checking saved pieces','downloading verified pieces',
        'retrying interrupted peer stream serially','retrying piece on another source','using verified local weight',
        'verifying sha256 digest','writing manifest','interrupted','success')
    Require ($snapshot.status -is [string] -and $snapshot.status -cin $allowed) 'Unknown transfer snapshot status'
    $totals=Transfer-Totals $snapshot $Name $Hash $Length $SourceSlots
    Require ($AllowRelay -or $totals.relay_bytes -eq 0L) 'Unexpected relay bytes'
    Check-ForcedRoute $totals $State $ForceRelay
    # Observed progress is not a completed model or final disk identity proof.
    # Count only the Node's previously verified pieces, not sparse file length.
    [ordered]@{scope='sampled verified piece accounting; NOT final model verification';snapshot=$where;
        status=$snapshot.status;completed_bytes=(Count-Exact $snapshot.completed);total_bytes=$Length;
        peer_bytes=$totals.peer_bytes;reused_bytes=$totals.reused_bytes;origin_bytes=$totals.origin_bytes;
        direct_bytes=$totals.direct_bytes;relay_bytes=$totals.relay_bytes;unknown_bytes=$totals.unknown_bytes;
        peers=$totals.peers;contributing_sources=$totals.contributing_sources;source_contributions=$totals.source_contributions;source_attempts_available=$totals.source_attempts_available;source_attempts=$totals.source_attempts;source_progress_available=$totals.source_progress_available;source_progress=$totals.source_progress;sample_elapsed_ms=$totals.elapsed_ms;sample_speed_bps=$totals.speed_bps;
        retries=$totals.retries;hedges=$totals.hedges;phase_observation_status=$totals.phase_observation_status;phases=$totals.phases}
}
# Bounded full-transfer diagnostics. The caller supplies a monotonic wall time;
# only validated, independently accounted peer pieces contribute interval rate.
# Receiver transport counters are not sender congestion or loss measurements.
function Full-Transfer-Sample([object]$State,[string]$Name,[string]$Hash,[long]$Length,[bool]$AllowRelay,[string]$ExpectedPolicy,[bool]$ForceRelay,[bool]$ExpectAuth,[long]$Elapsed,[object]$Prior) {
    $ob=Partial-Observation $State $Name $Hash $Length $AllowRelay $ExpectedPolicy $ForceRelay $null $ExpectAuth
    Require ($Elapsed -gt 0L) 'Invalid full-transfer wall time'
    $row=[ordered]@{wall_elapsed_ms=$Elapsed;observation='available';status=$ob.status;
        completed_bytes=$ob.completed_bytes;peer_bytes=$ob.peer_bytes;reused_bytes=$ob.reused_bytes;origin_bytes=$ob.origin_bytes;
        direct_bytes=$ob.direct_bytes;relay_bytes=$ob.relay_bytes;unknown_bytes=$ob.unknown_bytes;
        sample_elapsed_ms=$ob.sample_elapsed_ms;sample_lifetime_speed_bps=$ob.sample_speed_bps;
        retries=$ob.retries;hedges=$ob.hedges;contributing_sources=$ob.contributing_sources;
        interval_elapsed_ms=$null;interval_peer_bytes=$null;interval_goodput_bps=$null;
        raw_body_bytes=$null;last_payload_ms=$null;active_piece_requests=$null;peak_piece_requests=$null;body_deadlines=$null;
        receiver_transport=@();receiver_reconnect=@();receiver_recovery=$null;source_attempts_available=$ob.source_attempts_available;source_attempts=$ob.source_attempts}
    if ($null -ne $Prior) {
        Require ($Elapsed -gt $Prior.wall_elapsed_ms) 'Non-monotonic full-transfer wall time'
        foreach ($key in @('peer_bytes','reused_bytes','direct_bytes','relay_bytes','unknown_bytes')) {
            Require ($row[$key] -ge $Prior[$key]) 'Non-monotonic full-transfer byte accounting'
        }
        $row.interval_elapsed_ms=$Elapsed-$Prior.wall_elapsed_ms
        $row.interval_peer_bytes=$row.peer_bytes-$Prior.peer_bytes
        $row.interval_goodput_bps=[long][Math]::Floor(1000.0*$row.interval_peer_bytes/$row.interval_elapsed_ms)
        if ($Prior.source_attempts_available) {
            Require ($row.source_attempts_available) 'Verified source attempts disappeared'
            $cur=@{}
            foreach ($a in $row.source_attempts) {$cur[$a.attempt]=$a}
            foreach ($priorAttempt in $Prior.source_attempts) {
                Require ($cur.ContainsKey($priorAttempt.attempt)) 'Verified source attempt disappeared'
                foreach ($k in @('verified_bytes','direct_bytes','relay_bytes','unknown_bytes')) {
                    Require ($cur[$priorAttempt.attempt][$k] -ge $priorAttempt[$k]) 'Verified source attempt bytes regressed'
                }
            }
        }
    }
    if ($null -ne $ob.phases) {
        if ($ob.phases.Contains('peer_recovery_observation')) {
            $row.receiver_recovery=$ob.phases.peer_recovery_observation
        }
        if ($ob.phases.Contains('peer_payload_observation')) {
            $raw=$ob.phases.peer_payload_observation
            foreach ($k in @('raw_body_bytes','last_payload_ms','active_piece_requests','peak_piece_requests','body_deadlines')) { $row[$k]=$raw[$k] }
        }
        if ($ob.phases.Contains('transport_observation')) {
            foreach ($p in $ob.phases.transport_observation.peers) {
                if ($p.fresh -and $null -ne $p.observation -and $p.observation.Contains('reconnect')) {
                    $row.receiver_reconnect+=,[ordered]@{attempt=$p.attempt;sample_elapsed_ms=$p.sample_elapsed_ms;reconnect=$p.observation.reconnect}
                }
                if ($p.fresh -and $null -ne $p.observation -and $null -ne $p.observation.selected) {
                    $x=$p.observation.selected
                    $row.receiver_transport+=,[ordered]@{attempt=$p.attempt;sample_elapsed_ms=$p.sample_elapsed_ms;
                        path_kind=$x.kind;rtt_ms=$x.rtt_ms;receiver_cwnd_bytes=$x.cwnd_bytes;
                        receiver_congestion_events=$x.congestion_events;receiver_sent_packets=$x.sent_packets;receiver_lost_packets=$x.lost_packets}
                }
            }
        }
    }
    return $row
}
# Reuse the already-read final local state. Never fabricate a final frame
# when its monotonic timestamp, accounting or exact receipt cannot be proven.
function Finish-Full-Transfer-Trace([object]$Trace,[System.Collections.Generic.List[object]]$Samples,[object]$State,[string]$Name,[string]$Hash,[long]$Length,[bool]$AllowRelay,[string]$ExpectedPolicy,[bool]$ForceRelay,[bool]$ExpectAuth,[long]$Elapsed,[object]$Prior,[object]$Receipt) {
    $Trace.final_sample_proven=$false
    $lastWall=if ($Samples.Count -gt 0) {$Samples[$Samples.Count-1].wall_elapsed_ms} else {-1L}
    try {
        Require ($Elapsed -gt $lastWall) 'Final full observation timestamp not distinct'
        $row=Full-Transfer-Sample $State $Name $Hash $Length $AllowRelay $ExpectedPolicy $ForceRelay $ExpectAuth $Elapsed $Prior
        Require ($row.status -ceq 'success' -and $row.completed_bytes -eq $Length -and $row.peer_bytes -eq $Receipt.peer_bytes -and $row.reused_bytes -eq $Receipt.reused_bytes) 'Final full observation does not match completed receipt'
        $Samples.Add($row);$Trace.available_samples++;$Trace.final_sample_proven=$true
    } catch {
        if ($Elapsed -gt $lastWall) {
            $Samples.Add([ordered]@{wall_elapsed_ms=$Elapsed;observation='unavailable-or-rejected'})
            $Trace.unavailable_or_rejected_samples++
        }
    }
    $Trace.elapsed_ms=[long][Math]::Max($Trace.elapsed_ms,$Elapsed)
    $Trace.samples=$Samples.ToArray()
}
# Monotonic sampling schedule: target every 10 seconds without accumulating
# loopback HTTP latency. Report actual sample times; never invent missed frames.
function Next-SampleWait([long]$Elapsed,[long]$Limit) {
    Require ($Elapsed -ge 0L -and $Limit -gt 0L) 'Invalid sample wait'
    if ($Elapsed -ge $Limit) {return 0}
    $next=([long][Math]::Floor($Elapsed/10000.0)+1L)*10000L
    return [int][Math]::Max(1L,[Math]::Min($Limit,$next)-$Elapsed)
}
function Post300-ObservationGap([long]$Previous,[long]$Current) {
    if ($Current -le 300000L) {return 0L}
    return [long]($Current-[Math]::Max(300000L,$Previous))
}
# Do not reuse a previous short probe as evidence of sustained acquisition.
# This assessment is separate from the independent model SHA result; even a
# failed performance observation never deletes a verified or partial model.
function Full-Trace-Performance([object[]]$Samples,[long]$Elapsed,[long]$Length,[bool]$AllowRelay,[bool]$ForceRelay,[bool]$Complete,[bool]$FinalSampleProven) {
    Require ($Elapsed -ge 0L -and $Elapsed -le 14415000L -and $Length -gt 0L -and $Samples.Count -le 1450) 'Invalid full performance observation bounds'
    $available=New-Object 'System.Collections.Generic.List[object]'
    $lastWall=-1L;$lastAvailable=0L;$maxObservationGap=0L;$maxProgressGap=0L;$post300Gap=0L
    $firstProgress=$null;$lastProgress=$null;$previousPeer=0L;$missing=0L;$previous=$null
    $routeProven=(-not $ForceRelay -or $AllowRelay)
    $keys=@('peer_bytes','reused_bytes','direct_bytes','relay_bytes','unknown_bytes')
    foreach ($row in $Samples) {
        $wall=Count-Exact $row.wall_elapsed_ms
        Require ($wall -gt $lastWall -and $wall -le $Elapsed) 'Full observation wall time regressed or exceeded elapsed'
        $lastWall=$wall
        if ($row.observation -ceq 'unavailable-or-rejected') { $missing++;continue }
        Require ($row.observation -ceq 'available') 'Unknown full observation status'
        foreach ($key in $keys) {
            $n=Count-Exact $row.$key
            Require ($n -le $Length -and ($null -eq $previous -or $n -ge (Count-Exact $previous.$key))) 'Invalid or regressed full performance bytes'
        }
        $peer=Count-Exact $row.peer_bytes;$reuse=Count-Exact $row.reused_bytes
        $direct=Count-Exact $row.direct_bytes;$relayed=Count-Exact $row.relay_bytes;$unknown=Count-Exact $row.unknown_bytes
        Require ((Count-Exact $row.origin_bytes) -eq 0L -and $peer+$reuse -le $Length -and $direct+$relayed+$unknown -eq $peer -and (Count-Exact $row.completed_bytes) -eq $peer+$reuse) 'Invalid full performance byte accounting'
        $routeProven=$routeProven -and $unknown -eq 0L -and (-not $ForceRelay -or ($direct -eq 0L -and $relayed -eq $peer)) -and ($AllowRelay -or ($relayed -eq 0L -and $direct -eq $peer))
        $maxObservationGap=[Math]::Max($maxObservationGap,$wall-$lastAvailable)
        $post300Gap=[Math]::Max($post300Gap,(Post300-ObservationGap $lastAvailable $wall))
        $lastAvailable=$wall
        if ($peer -gt $previousPeer) {
            if ($null -eq $firstProgress) { $firstProgress=$wall }
            if ($null -ne $lastProgress) { $maxProgressGap=[Math]::Max($maxProgressGap,$wall-$lastProgress) }
            $lastProgress=$wall
        }
        $previousPeer=$peer;$previous=$row;$available.Add($row)
    }
    $maxObservationGap=[Math]::Max($maxObservationGap,$Elapsed-$lastAvailable)
    $post300Gap=[Math]::Max($post300Gap,(Post300-ObservationGap $lastAvailable $Elapsed))
    $post300Coverage=$post300Gap -le 13500L
    if ($null -ne $lastProgress) { $maxProgressGap=[Math]::Max($maxProgressGap,$Elapsed-$lastProgress) }
    $overall=if ($Elapsed -gt 0L) {[long][Math]::Floor(1000.0*$previousPeer/$Elapsed)} else {0L}
    $windowCount=0L;$minRolling=$null;$baseline=-1
    for ($i=0;$i -lt $available.Count;$i++) {
        $current=$available[$i];$now=Count-Exact $current.wall_elapsed_ms
        while ($baseline+1 -lt $i -and $available[$baseline+1].wall_elapsed_ms -le $now-120000L) { $baseline++ }
        if ($baseline -lt 0) { continue }
        $base=$available[$baseline];$span=$now-$base.wall_elapsed_ms
        $rate=if ($span -le 150000L) {[long][Math]::Floor(1000.0*($current.peer_bytes-$base.peer_bytes)/$span)} else {0L}
        if ($null -eq $minRolling -or $rate -lt $minRolling) { $minRolling=$rate }
        $windowCount++
    }
    $timing=($available.Count -gt 0 -and $maxObservationGap -le 30000L -and $post300Coverage -and $null -ne $firstProgress -and $firstProgress -le 60000L -and $maxProgressGap -le 60000L -and $overall -ge 524288L)
    $longProven=($windowCount -gt 0L -and $minRolling -ge 524288L -and $timing -and $routeProven)
    $finalProof=($Complete -and $FinalSampleProven -and $null -ne $previous -and $previous.wall_elapsed_ms -eq $Elapsed -and $previous.status -ceq 'success' -and $previous.completed_bytes -eq $Length)
    $passed=($timing -and $routeProven -and ($windowCount -eq 0L -or $longProven) -and ($Elapsed -lt 150000L -or $windowCount -gt 0L) -and $finalProof)
    $result=if (-not $Complete) {'incomplete'} elseif ($passed) {'pass'} else {'fail'}
    return [ordered]@{scope='sampled full acquisition only; independent model SHA, geographic route and production acceptance are separate';result=$result;complete_verified_model=$Complete;
        final_sample_proven=$finalProof;route_proven=($routeProven -and $previousPeer -gt 0L);timing_gate_passed=$timing;elapsed_ms=$Elapsed;
        verified_peer_bytes=$previousPeer;verified_goodput_bps=$overall;available_samples=[long]$available.Count;unavailable_samples=$missing;
        first_verified_progress_ms=$firstProgress;max_observation_gap_ms=$maxObservationGap;max_sampled_progress_gap_ms=$maxProgressGap;
        rolling_windows=$windowCount;minimum_rolling_verified_goodput_bps=$minRolling;long_window_proven=$longProven;
        interval_target_ms=10000L;post_300_max_observation_gap_ms=$post300Gap;post_300_coverage_proven=$post300Coverage}
}
# Short diagnostic only: a pass is NOT a complete model or GPU proof.
# Use monotonic wall time and newly verified peer bytes, never cached/raw bytes.
# Long WAN diagnostics use a fresh cache and explicit direct tuning. Do
# not broaden the ordinary 300–600 second probe or authorize sharing.
function Check-LongDirectProbe([bool]$Long,[bool]$OnlyProbe,[string]$Profile,[int]$Seconds,[bool]$HasRelayOptions,[bool]$HaveParallelism,[int]$Parallelism) {
    if ($Long) {
        Require ($OnlyProbe -and $Profile -ceq 'Cold' -and $Seconds -eq 900 -and -not $HasRelayOptions -and
            $HaveParallelism -and $Parallelism -in @(1,6)) 'Long direct probe requires explicit ProbeOnly, Cold, 900 seconds, direct-only ceiling 1 or 6'
    } elseif ($OnlyProbe) {
        Require ($Seconds -ge 300 -and $Seconds -le 600) 'ProbeOnly requires MaxTransferSeconds between 300 and 600'
    }
}
function Long-Direct-Window([object[]]$Samples) {
    $minimum=$null;$windows=0L;$baselineIndex=0;$prior=-1L;$maxObservationGap=0L;$missing=0L;$post300Gap=0L
    foreach ($s in $Samples) {
        $now=Count-Exact $s.elapsed_ms
        if ($prior -ge 0L) {
            $maxObservationGap=[Math]::Max($maxObservationGap,$now-$prior)
            $post300Gap=[Math]::Max($post300Gap,(Post300-ObservationGap $prior $now))
        }
        $prior=$now
        if ($now -lt 120000L) {continue}
        while ($baselineIndex+1 -lt $Samples.Count -and $Samples[$baselineIndex+1].elapsed_ms -le ($now-120000L)) {$baselineIndex++}
        $b=$Samples[$baselineIndex];$span=$now-$b.elapsed_ms
        if ($span -lt 120000L -or $span -gt 150000L) {$missing++;continue}
        $bps=[long][Math]::Floor(($s.peer_bytes-$b.peer_bytes)*1000.0/$span)
        $minimum=if ($null -eq $minimum) {$bps} else {[Math]::Min($minimum,$bps)}
        $windows++
    }
    $coverage=$maxObservationGap -le 30000L -and $post300Gap -le 13500L -and $missing -eq 0L -and $windows -ge 2L -and $null -ne $minimum
    return [ordered]@{minimum_rolling_verified_goodput_bps=$minimum;rolling_windows=$windows;missing_rolling_windows=$missing;
        maximum_observation_gap_ms=$maxObservationGap;post_300_max_observation_gap_ms=$post300Gap;coverage_proven=$coverage;
        result=$(if ($coverage -and $minimum -ge 524288L) {'pass'} else {'fail'})}
}
function Probe-Receipt([object[]]$Samples,[int]$RequestedSeconds,[string]$Profile='Resume',[bool]$RequireTwoEndpoints=$false,[bool]$LongDirect=$false) {
    Require ($Profile -cin @('Resume','Cold')) 'Invalid probe profile' 
    Require ($Samples.Count -ge 2 -and (($LongDirect -and $RequestedSeconds -eq 900 -and $Profile -ceq 'Cold' -and -not $RequireTwoEndpoints) -or (-not $LongDirect -and $RequestedSeconds -ge 300 -and $RequestedSeconds -le 600))) 'Invalid bounded probe'
    $priorTime=-1L;$priorBytes=0L;$firstProgress=$null;$lastProgress=$null;$maxGap=0L;$reused=0L;$post300Gap=0L
    $safeSamples=@();$maxRelayEndpoints=$null;$lastContributors=$null;$priorContributors=0L;$priorProgress=@{};$progressAvailable=$true;$priorRoute=@{direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L}
    foreach ($s in $Samples) {
        $ms=Count-Exact $s.elapsed_ms;$bytes=Count-Exact $s.peer_bytes;$reuse=Count-Exact $s.reused_bytes
        Require ((Count-Exact $s.origin_bytes) -eq 0 -and $ms -gt $priorTime -and $bytes -ge $priorBytes -and $reuse -ge $reused) 'Invalid monotonic probe accounting'
        if ($bytes -gt $priorBytes) {
            if ($null -eq $firstProgress) {$firstProgress=$ms}
            if ($null -ne $lastProgress) {$maxGap=[Math]::Max($maxGap,$ms-$lastProgress)}
            $lastProgress=$ms
        }
        $safe=[ordered]@{elapsed_ms=$ms;peer_bytes=$bytes;reused_bytes=$reuse;origin_bytes=0L}
        $routeTotal=0L
        foreach ($k in @('direct_bytes','relay_bytes','unknown_bytes')) {
            $v=Count-Exact $s.$k
            Require ($v -ge $priorRoute[$k] -and $v -le $bytes) 'Invalid sampled route progression'
            $safe[$k]=$v;$priorRoute[$k]=$v;$routeTotal+=$v
        }
        Require ($routeTotal -eq $bytes) 'Invalid sampled route total'
        $paths=@($s.selected_path_kinds)
        Require ($paths.Count -le 32) 'Too many sampled path kinds'
        foreach ($kind in $paths) { Require ($kind -is [string] -and $kind -cin @('direct_ipv4','direct_ipv6','relay','unknown')) 'Invalid path kind in probe sample' }
        $safe.selected_path_kinds=$paths
        $slots=@()
        if (($s -is [System.Collections.IDictionary] -and $s.Contains('selected_relay_endpoint_slots')) -or
            ($s -isnot [System.Collections.IDictionary] -and $null -ne $s.PSObject.Properties['selected_relay_endpoint_slots'])) {
            $slots=@($s.selected_relay_endpoint_slots)
        }
        Require ($slots.Count -le @($paths | Where-Object {$_ -ceq 'relay'}).Count) 'Invalid relay endpoint sample count'
        $safeSlots=@()
        foreach ($label in $slots) {
            $v=Count-Exact $label
            Require ($v -lt 64L) 'Invalid anonymous relay endpoint slot'
            $safeSlots+=,$v
        }
        if ($safeSlots.Count -gt 0) {
            $distinct=@($safeSlots | Sort-Object -Unique).Count
            $maxRelayEndpoints=if ($null -eq $maxRelayEndpoints) {$distinct} else {[Math]::Max($maxRelayEndpoints,$distinct)}
        }
        $safe.selected_relay_endpoint_slots=$safeSlots
        $contributorCount=$null
        if (($s -is [System.Collections.IDictionary] -and $s.Contains('contributing_sources')) -or
            ($s -isnot [System.Collections.IDictionary] -and $null -ne $s.PSObject.Properties['contributing_sources'])) {
            $contributorCount=Count-Exact $s.contributing_sources
            Require ($contributorCount -le 32L -and $contributorCount -ge $priorContributors -and
                (($bytes -gt 0L) -eq ($contributorCount -gt 0L))) 'Invalid sampled contributor count'
            $priorContributors=$contributorCount
        }
        $safe.contributing_sources=$contributorCount
        $lastContributors=$contributorCount
        $progress=@()
        if (($s -is [System.Collections.IDictionary] -and $s.Contains('source_progress')) -or
            ($s -isnot [System.Collections.IDictionary] -and $null -ne $s.PSObject.Properties['source_progress'])) {
            $rows=@($s.source_progress)
            Require ($rows.Count -le 32 -and ($null -eq $contributorCount -or $rows.Count -eq $contributorCount)) 'Invalid anonymous source progress row count'
            $current=@{};$progressTotal=0L
            foreach ($row in $rows) {
                $slot=Count-Exact $row.slot;$amount=Count-Exact $row.verified_bytes
                Require ($slot -lt 32L -and $amount -gt 0L -and -not $current.ContainsKey($slot)) 'Invalid anonymous source progress row'
                Require (-not $priorProgress.ContainsKey($slot) -or $amount -ge $priorProgress[$slot]) 'Anonymous source progress regressed'
                $current[$slot]=$amount;$progressTotal+=$amount
                $progress+=,[ordered]@{slot=$slot;verified_bytes=$amount}
            }
            foreach ($slot in $priorProgress.Keys) {Require ($current.ContainsKey($slot)) 'Anonymous source progress disappeared'}
            Require ($progressTotal -eq $bytes) 'Anonymous source progress total mismatch'
            $priorProgress=$current
        } else {$progressAvailable=$false}
        $safe.source_progress=$progress
        $safeSamples+=,$safe
        $post300Gap=[Math]::Max($post300Gap,(Post300-ObservationGap ([Math]::Max(0L,$priorTime)) $ms))
        $priorTime=$ms;$priorBytes=$bytes;$reused=$reuse
    }
    Require ($priorTime -ge $RequestedSeconds*1000L -and $priorTime -le ($RequestedSeconds+30)*1000L) 'Probe did not run requested duration'
    if ($null -ne $lastProgress) {$maxGap=[Math]::Max($maxGap,$priorTime-$lastProgress)}
    $rate=[long][Math]::Floor($priorBytes*1000.0/$priorTime)
    $baseline=@($safeSamples | Where-Object {$_.elapsed_ms -le ($priorTime-120000L)})[-1]
    $recentElapsed=$priorTime-$baseline.elapsed_ms
    Require ($recentElapsed -ge 120000L -and $recentElapsed -le 150000L) 'Missing recent two-minute observation window'
    $recentRate=[long][Math]::Floor(($priorBytes-$baseline.peer_bytes)*1000.0/$recentElapsed)
    Require ($priorBytes+$reused -le 2497280256L) 'Probe progress exceeds pinned model length'
    $remaining=2497280256L-$priorBytes-$reused
    $eta=if ($recentRate -gt 0) {[long][Math]::Ceiling($remaining/[double]$recentRate)} else {$null}
    $post300Coverage=$post300Gap -le 13500L
    $networkPass=$post300Coverage -and $rate -ge 524288L -and $recentRate -ge 524288L -and $maxGap -le 60000L -and $null -ne $firstProgress -and $firstProgress -le 60000L
    # Keep the existing warm resume criterion exactly. A cold run must
    # start in a new cache and have zero reuse, not bypass this criterion.
    $resumePass=$reused -ge 67108864L
    $profilePass=if ($Profile -ceq 'Resume') {$resumePass} else {$reused -eq 0L}
    # Both contribution count and simultaneously observed endpoint groups
    # are required in the explicit dual-relay diagnostic. They do not
    # establish that the underlying ISP/physical paths are independent.
    $pathPass=-not $RequireTwoEndpoints -or ($null -ne $lastContributors -and $lastContributors -ge 2L -and
        $null -ne $maxRelayEndpoints -and $maxRelayEndpoints -ge 2L -and $priorRoute.direct_bytes -eq 0L -and
        $priorRoute.unknown_bytes -eq 0L -and $priorRoute.relay_bytes -eq $priorBytes)
    $longWindow=$null;$longPathPass=$true
    if ($LongDirect) {
        $longWindow=Long-Direct-Window $safeSamples
        $longPathPass=$priorRoute.direct_bytes -eq $priorBytes -and $priorRoute.relay_bytes -eq 0L -and $priorRoute.unknown_bytes -eq 0L
    }
    $passes=$networkPass -and $profilePass -and $pathPass -and $longPathPass -and (-not $LongDirect -or $longWindow.result -ceq 'pass')
    # Separate read-only recent diagnostic: do the same two anonymous
    # contributors advance in both halves, and are two endpoint slots
    # actually observed in each half? No source-to-endpoint attribution
    # or physical path independence is inferred.
    $recentDual='unavailable';$recentRows=@();$firstGroup=$null;$secondGroup=$null
    if ($progressAvailable) {
        $mid=@($safeSamples | Where-Object {$_.elapsed_ms -le ($priorTime-60000L)})[-1]
        Require ($mid.elapsed_ms -gt $baseline.elapsed_ms -and $mid.elapsed_ms -lt $priorTime) 'Missing recent source midpoint'
        $bmap=@{};$mmap=@{}
        foreach ($row in $baseline.source_progress) {$bmap[$row.slot]=$row.verified_bytes}
        foreach ($row in $mid.source_progress) {$mmap[$row.slot]=$row.verified_bytes}
        foreach ($row in $safeSamples[-1].source_progress) {
            $slot=$row.slot
            $b=if ($bmap.ContainsKey($slot)) {$bmap[$slot]} else {0L}
            $m=if ($mmap.ContainsKey($slot)) {$mmap[$slot]} else {0L}
            $recentRows+=,[ordered]@{slot=$slot;first_window_verified_bytes=($m-$b);second_window_verified_bytes=($row.verified_bytes-$m)}
        }
        $firstGroup=0L;$secondGroup=0L
        foreach ($sample in $safeSamples) {
            if ($sample.elapsed_ms -gt $baseline.elapsed_ms -and $sample.elapsed_ms -le $mid.elapsed_ms) {
                $firstGroup=[Math]::Max($firstGroup,@($sample.selected_relay_endpoint_slots|Sort-Object -Unique).Count)
            } elseif ($sample.elapsed_ms -gt $mid.elapsed_ms) {
                $secondGroup=[Math]::Max($secondGroup,@($sample.selected_relay_endpoint_slots|Sort-Object -Unique).Count)
            }
        }
        $both=@($recentRows|Where-Object {$_.first_window_verified_bytes -gt 0L -and $_.second_window_verified_bytes -gt 0L}).Count
        $recentDual=if ($both -ge 2 -and $firstGroup -ge 2 -and $secondGroup -ge 2) {'pass'} else {'fail'}
    }
    return [ordered]@{scope='bounded verified-piece throughput only; NOT full-model verification';
        profile=$Profile;long_direct_probe=$LongDirect;long_direct_path_result=$(if (-not $LongDirect) {'not-applicable'} elseif ($longPathPass) {'pass'} else {'fail'});long_window=$longWindow;network_result=$(if ($networkPass) {'pass'} else {'fail'});
        resume_result=$(if ($Profile -ceq 'Cold') {'not-applicable'} elseif ($resumePass) {'pass'} else {'fail'});
        cache_profile_result=$(if ($profilePass) {'pass'} else {'fail'});
        dual_relay_observation_result=$(if (-not $RequireTwoEndpoints) {'not-applicable'} elseif ($pathPass) {'pass'} else {'fail'});
        final_contributing_sources=$lastContributors;required_contributing_sources=$(if ($RequireTwoEndpoints) {2L} else {$null});
        required_distinct_relay_endpoints=$(if ($RequireTwoEndpoints) {2L} else {$null});
        recent_dual_progress_observation_result=$recentDual;recent_source_progress=$recentRows;
        recent_first_window_max_endpoint_groups=$firstGroup;recent_second_window_max_endpoint_groups=$secondGroup;
        result=$(if ($passes) {'pass'} else {'fail'});elapsed_ms=$priorTime;
        peer_bytes=$priorBytes;reused_bytes=$reused;origin_bytes=0L;verified_goodput_bps=$rate;
        recent_window_ms=$recentElapsed;recent_verified_goodput_bps=$recentRate;remaining_bytes=$remaining;recent_rate_eta_seconds=$eta;
        interval_target_ms=10000L;post_300_max_observation_gap_ms=$post300Gap;post_300_coverage_proven=$post300Coverage;
        minimum_goodput_bps=524288L;minimum_reused_bytes=$(if ($Profile -ceq 'Resume') {67108864L} else {$null});required_cold_reused_bytes=$(if ($Profile -ceq 'Cold') {0L} else {$null});first_verified_progress_ms=$firstProgress;max_sampled_progress_gap_ms=$maxGap;
        path_scope='sampled routes at piece completion, not actual wire bytes';relay_endpoint_scope='process-local selected endpoint grouping, not physical path or ISP diversity';max_sampled_distinct_relay_endpoints=$maxRelayEndpoints;samples=$safeSamples}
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
# Only the private file's local path and metadata are validated here. A quoted
# absolute path pasted into a shell is accepted after removing one matching
# pair of double quotes. Never expose the file path, text, or grant in a report.
function Resolve-PrivateTicketFile([string]$Path) {
    Require (-not [string]::IsNullOrWhiteSpace($Path)) 'Private ticket file requires a local absolute path'
    $candidate=$Path.Trim()
    if ($candidate.Length -gt 2 -and $candidate.StartsWith('"') -and $candidate.EndsWith('"')) {
        $candidate=$candidate.Substring(1,$candidate.Length-2)
    }
    Require ($candidate -cmatch '^[A-Za-z]:\\' -and -not $candidate.Contains('"')) 'Private ticket file requires a local absolute path'
    try { $file=Local-File $candidate } catch { throw 'Private ticket local file unavailable or unsafe' }
    Require ($file.Length -gt 0 -and $file.Length -le 1048576) 'Invalid ticket file length'
    return $file
}
function Resolve-OwnerRelayAuthPath([string]$Path,[string]$Policy) {
    Require ($Policy -ceq 'custom' -and $Path -cmatch '^[A-Za-z]:\\') 'Owner relay authorization requires explicit custom policy and absolute local file'
    # Metadata only: never open, read, hash, copy, or print this private file.
    # Native Node validates the owner-only directory and file handle.
    try { $file=Local-File $Path } catch {throw 'Owner relay authorization local file unavailable or unsafe'}
    Require ($file.Length -gt 0 -and $file.Length -le 16384) 'Invalid relay authorization file size'
    return $file.FullName
}
function Read-OwnedRelayConfig([string]$Path,[string]$Pin) {
    $file=Local-File $Path
    $stream=[IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Require ($stream.Length -gt 0 -and $stream.Length -le 4096) 'Invalid owned relay configuration length'
        $raw=[byte[]]::new([int]$stream.Length)
        $offset=0
        while ($offset -lt $raw.Length) {
            $n=$stream.Read($raw,$offset,$raw.Length-$offset)
            Require ($n -gt 0) 'Owned relay configuration changed during read'
            $offset+=$n
        }
        Require ($stream.ReadByte() -eq -1) 'Owned relay configuration changed during read'
        return (Decode-OwnedRelayConfig $raw $Pin)
    } finally { $stream.Dispose() }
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
function Local-Json([string]$Path,[object]$Body=$null,[int]$TimeoutMs=0) {
    Require ($script:base -match '^http://127\.0\.0\.1:[1-9][0-9]{0,4}$' -and $Path -in @('/api/runtime','/api/p2p','/api/tags','/api/verify')) 'Unexpected loopback API'
    $response=$null;$content=$null;$cancel=$null
    try {
        if ($TimeoutMs -gt 0) {
            Require ($null -eq $Body -and $TimeoutMs -le 5000) 'Unexpected bounded diagnostic request'
            $cancel=New-Object System.Threading.CancellationTokenSource
            $cancel.CancelAfter($TimeoutMs)
            $response=$script:http.GetAsync($script:base+$Path,$cancel.Token).GetAwaiter().GetResult()
        } elseif ($null -eq $Body) { $response=$script:http.GetAsync($script:base+$Path).GetAwaiter().GetResult() }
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
        if ($null -ne $cancel) { $cancel.Dispose() }
    }
}
$anySeedOption=$false
foreach ($option in @('SeedWorkDirectory','SeedBindIp','SeedViaRelay','SeedUploadBps','SeedSeconds','SeedMinReadySeconds')) {if ($PSBoundParameters.ContainsKey($option)) {$anySeedOption=$true}}
Check-FollowOnOptIn ([bool]$SeedOnceAfterVerified) ([bool]$ProbeOnly) $anySeedOption $SeedWorkDirectory $SeedBindIp ([bool]$SeedViaRelay) $SeedSeconds $SeedMinReadySeconds ($Relay -and $PSBoundParameters.ContainsKey('OwnedRelayConfig') -and $PSBoundParameters.ContainsKey('OwnedRelaySha256') -and $PSBoundParameters.ContainsKey('OwnedRelayAuthFile'))
$ProbeProfile=if ($ProbeProfile -ieq 'Cold') {'Cold'} else {'Resume'}
$hasRelayOptions=[bool]($Relay -or $RelayOnly -or $RequireTwoRelayEndpoints -or $PSBoundParameters.ContainsKey('OwnedRelayConfig') -or $PSBoundParameters.ContainsKey('OwnedRelaySha256') -or $PSBoundParameters.ContainsKey('OwnedRelayAuthFile'))
Check-LongDirectProbe ([bool]$LongDirectProbe) ([bool]$ProbeOnly) $ProbeProfile $MaxTransferSeconds $hasRelayOptions ($PSBoundParameters.ContainsKey('ReceiverParallelism')) $ReceiverParallelism
Require ($ProbeProfile -ceq 'Resume' -or $ProbeOnly) 'Cold profile is for bounded probes only'
Require (-not $RequireTwoRelayEndpoints -or ($ProbeOnly -and $RelayOnly)) 'Two relay endpoint proof requires explicit forced-relay bounded probe'
$explicitParallelism=Requested-DirectParallelism ($PSBoundParameters.ContainsKey('ReceiverParallelism')) $ReceiverParallelism ([bool]$Relay) ([bool]$RequireTwoRelayEndpoints) ([bool]$SeedOnceAfterVerified)
Require ($env:OS -eq 'Windows_NT' -and [Environment]::Is64BitOperatingSystem) 'Native x64 Windows required'
$exe=(Local-File $Binary).FullName
Require ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $BinarySha256) 'Binary SHA mismatch'
$parent=Local-Directory $WorkParent
$relayPolicy=Expected-RelayPolicy ([bool]$Relay) ($PSBoundParameters.ContainsKey('OwnedRelayConfig')) ($PSBoundParameters.ContainsKey('OwnedRelaySha256')) ([bool]$RelayOnly)
$relayConfig=$null
$relayAuthPath=$null
$expectAuth=$PSBoundParameters.ContainsKey('OwnedRelayAuthFile')
if ($expectAuth) { $relayAuthPath=Resolve-OwnerRelayAuthPath $OwnedRelayAuthFile $relayPolicy }
if ($relayPolicy -ceq 'custom') {
    Require (-not [string]::IsNullOrWhiteSpace($OwnedRelayConfig)) 'Owned relay configuration file required'
    $relayConfig=Read-OwnedRelayConfig $OwnedRelayConfig $OwnedRelaySha256
}
$cache=if ($ProbeProfile -ceq 'Cold') {
    Join-Path $parent ('qwen3-4b-p2p-pilot-cold-'+[Guid]::NewGuid().ToString('N'))
} else {Join-Path $parent 'qwen3-4b-p2p-pilot-cache'}
if ($ProbeProfile -ceq 'Cold') {Require (-not (Test-Path -LiteralPath $cache)) 'Cold probe cache already exists'}
if ($SeedOnceAfterVerified) {
    Require (-not (Test-Path -LiteralPath $SeedWorkDirectory)) 'Seed work directory already exists'
    $seedWork=[IO.Path]::GetFullPath($SeedWorkDirectory);$null=Local-Directory ([IO.Path]::GetDirectoryName($seedWork))
    Require (-not $seedWork.StartsWith($cache+'\',[StringComparison]::OrdinalIgnoreCase) -and -not [String]::Equals($seedWork,$cache,[StringComparison]::OrdinalIgnoreCase)) 'Seed work must be outside the receiver cache'
    Require (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'start-native-pinned-model-seed.ps1') -PathType Leaf) 'Missing separate verified model source helper'
}
$marker=Join-Path $cache 'pilot-model.json'
if ($ProbeProfile -ceq 'Cold' -or -not (Test-Path -LiteralPath $cache)) {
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
$report=[ordered]@{result='fail';probe_profile=$ProbeProfile;require_two_relay_endpoints=[bool]$RequireTwoRelayEndpoints;scope='native pinned Qwen3-4B model acquisition only; no GPU or production claim';binary_sha256=$BinarySha256;source_sha=$SourceSha;model=$model;sha256=$pin;bytes=$bytes;relay_allowed=[bool]$Relay;requested_relay_policy=$relayPolicy;requested_relay_only=[bool]$RelayOnly;requested_relay_auth_configured=[bool]$expectAuth;relay_only_route_proven=$false;start_utc=[DateTime]::UtcNow.ToString('o')}
if ($relayPolicy -ceq 'custom') { $report.owned_relay_config_sha256=$OwnedRelaySha256 }
if ($explicitParallelism -gt 0) { $report.requested_parallelism=[long]$explicitParallelism }
if ($LongDirectProbe) { $report.long_direct_probe=$true }
$stage='isolated-receiver'
$probeStopped=$false
$node=$null;$fetch=$null;$http=$null
$changed=@{}
try {
    $report.receiver_startup_step='environment-isolation'
    # Do not inherit aliases, Worker credentials, prior sources or engine settings.
    foreach ($key in [Environment]::GetEnvironmentVariables('Process').Keys) {
        if ([string]$key -match '^(BURNCLOUD|OLAMA|OLLAMA)_') {
            $changed[[string]$key]=[Environment]::GetEnvironmentVariable([string]$key,'Process')
            Set-PilotProcessEnvironment ([string]$key) $null
        }
    }
    $settings=@{BURNCLOUD_HOST='127.0.0.1:0';BURNCLOUD_MODELS=$modelRoot;BURNCLOUD_REGISTRY='off';BURNCLOUD_P2P=$(if ($Relay) {'receive-relay'} else {'receive-direct'});BURNCLOUD_LLAMA_ENGINE_DIR='off'}
    if ($relayPolicy -ceq 'custom') { $settings['BURNCLOUD_P2P_RELAY_URLS']=$relayConfig }
    if ($expectAuth) { $settings['BURNCLOUD_P2P_RELAY_AUTH_FILE']=$relayAuthPath }
    if ($RelayOnly) { $settings['BURNCLOUD_P2P_RELAY_ONLY']='1' }
    if ($explicitParallelism -gt 0) { $settings['BURNCLOUD_P2P_PARALLELISM']=[string]$explicitParallelism }
    if ($RequireTwoRelayEndpoints) {
        $settings['BURNCLOUD_P2P_PARALLELISM']='2'
        $settings['BURNCLOUD_P2P_DOWNLOAD_BPS']='2097152'
        $report.requested_parallelism=2L
        $report.requested_download_limit_bps=2097152L
    }
    foreach ($key in $settings.Keys) {
        if (-not $changed.ContainsKey($key)) { $changed[$key]=$null }
        Set-PilotProcessEnvironment ([string]$key) $settings[$key]
    }
    $stdout=Join-Path $work 'node-stdout.log';$stderr=Join-Path $work 'node-stderr.log'
    $report.receiver_startup_step='process-launch'
    $node=Start-Process -FilePath $exe -ArgumentList 'serve' -WorkingDirectory $work -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $report.receiver_startup_step='startup-log'
    $deadline=[DateTime]::UtcNow.AddSeconds(45)
    $base=''
    while ([DateTime]::UtcNow -lt $deadline) {
        Require (-not $node.HasExited) 'Owned Node exited before readiness'
        $log=(Read-StartupLog $stdout)+(Read-StartupLog $stderr)
        if ($log -match 'http://127\.0\.0\.1:[1-9][0-9]{0,4}') { $base=$Matches[0];break }
        Start-Sleep -Milliseconds 200
    }
    Require ($base.Length -gt 0 -and -not $node.HasExited) 'Owned Node not ready'
    $report.receiver_startup_step='local-http-setup'
    $env:BURNCLOUD_HOST=$base
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $http=New-Object System.Net.Http.HttpClient($handler)
    $http.Timeout=[TimeSpan]::FromSeconds(180)
    $report.receiver_startup_step='runtime-readiness'
    # The startup log can precede the initial HTTP connection, especially on
    # faster shells. Retry only local connect/cancel errors within the existing
    # readiness budget; a wrong runtime or policy remains a hard failure.
    $runtime=$null
    while ([DateTime]::UtcNow -lt $deadline) {
        Require (-not $node.HasExited) 'Owned Node exited before HTTP readiness'
        try { $runtime=Local-Json '/api/runtime' $null 3000;break } catch {
            $cause=$_.Exception
            while ($null -ne $cause.InnerException) { $cause=$cause.InnerException }
            if ($cause -isnot [Net.Sockets.SocketException] -and $cause -isnot [Net.Http.HttpRequestException] -and $cause -isnot [OperationCanceledException]) {throw}
            Start-Sleep -Milliseconds 100
        }
    }
    Require ($null -ne $runtime -and $runtime.runtime -ceq 'burncloud-node' -and -not $runtime.inference) 'Expected Node without inference engine'
    $report.receiver_startup_step='receiver-policy'
    $initialReceiver=Local-Json '/api/p2p'
    Check-ReceiverStatus $initialReceiver ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$RequireTwoRelayEndpoints) ([bool]$expectAuth) $explicitParallelism
    if ($explicitParallelism -gt 0) { $report.confirmed_parallelism=Count-Exact $initialReceiver.parallelism }
    if ($RequireTwoRelayEndpoints) {
        $report.confirmed_parallelism=Count-Exact $initialReceiver.parallelism
        $report.confirmed_download_limit_bps=Count-Exact $initialReceiver.download_limit_bps
    }
    $report.confirmed_relay_policy=$relayPolicy
    $report.confirmed_relay_only=[bool]$RelayOnly
    $report.confirmed_relay_auth_configured=if ($null -ne $initialReceiver.PSObject.Properties['relay_auth_configured']) { [bool]$initialReceiver.relay_auth_configured } else { $null }
    $report.receiver_startup_step='confirmed'
    $stage='model-acquisition'
    $tags=Local-Json '/api/tags'
    $existing=@($tags.models | Where-Object {$_.name -ceq $model})
    Require ($existing.Count -le 1) 'Ambiguous model name'
    if ($existing.Count -eq 0) {
        $stage='ticket-path-preflight'
        $ticket=Resolve-PrivateTicketFile $TicketFile
        $report.ticket_path_validated=$true
        $info=New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName=$exe;$info.WorkingDirectory=$work
        $info.Arguments="p2p fetch $model --sha256 $pin --bytes $bytes -"
        $info.UseShellExecute=$false;$info.RedirectStandardInput=$true
        # Validate only local framing; exact bytes flow from the same locked
        # handle through a preamble-free child stdin, never argv or reports.
        $stage='ticket-input-preflight'
        $reader=[IO.File]::Open($ticket.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            Check-TicketEnvelope $reader
            $report.ticket_envelope_validated=$true
            $fetch=New-Object System.Diagnostics.Process
            $fetch.StartInfo=$info
            Start-NoBomTicketChild $fetch
            $report.ticket_stdin_no_preamble=$true
            $stage='model-acquisition'
            $reader.CopyTo($fetch.StandardInput.BaseStream)
            $fetch.StandardInput.Close()
        } finally { $reader.Dispose() }
        if ($ProbeOnly) {
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $samples=New-Object 'System.Collections.Generic.List[object]'
            $sourceSlots=[System.Collections.Generic.Dictionary[string,long]]::new()
            $samples.Add([ordered]@{elapsed_ms=0L;peer_bytes=0L;reused_bytes=0L;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@();selected_relay_endpoint_slots=@();contributing_sources=0L;source_progress=@()})
            $exited=$false
            while ($timer.ElapsedMilliseconds -lt $MaxTransferSeconds*1000L) {
                $exited=$fetch.WaitForExit((Next-SampleWait $timer.ElapsedMilliseconds ($MaxTransferSeconds*1000L)))
                if ($exited) {break}
                $state=Local-Json '/api/p2p' $null 3000
                Check-ReceiverStatus $state ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$RequireTwoRelayEndpoints) ([bool]$expectAuth) $explicitParallelism
                if (@($state.active).Count -gt 0 -or $null -ne $state.last) {
                    $ob=Partial-Observation $state $model $pin $bytes ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) $sourceSlots ([bool]$expectAuth)
                    $paths=@();$slots=@()
                    if ($null -ne $ob.phases -and $ob.phases.Contains('transport_observation')) {
                        $selected=@($ob.phases.transport_observation.peers | Where-Object {$_.fresh -and $null -ne $_.observation -and $null -ne $_.observation.selected} | ForEach-Object {$_.observation.selected})
                        $paths=@($selected | ForEach-Object {$_.kind})
                        $slots=@($selected | Where-Object {$_.Contains('relay_endpoint_slot')} | ForEach-Object {$_.relay_endpoint_slot})
                    }
                    $samples.Add([ordered]@{elapsed_ms=[long]$timer.ElapsedMilliseconds;peer_bytes=$ob.peer_bytes;reused_bytes=$ob.reused_bytes;origin_bytes=$ob.origin_bytes;direct_bytes=$ob.direct_bytes;relay_bytes=$ob.relay_bytes;unknown_bytes=$ob.unknown_bytes;selected_path_kinds=$paths;selected_relay_endpoint_slots=$slots;contributing_sources=$ob.contributing_sources;source_progress=$ob.source_progress})
                    if ($RelayOnly -and $ob.peer_bytes -gt 0L) { $report.relay_only_route_proven=$true }
                    $report.partial_observation=$ob
                    $report.network_observation=Network-Observation $state
                } else {
                    $samples.Add([ordered]@{elapsed_ms=[long]$timer.ElapsedMilliseconds;peer_bytes=0L;reused_bytes=0L;origin_bytes=0L;direct_bytes=0L;relay_bytes=0L;unknown_bytes=0L;selected_path_kinds=@();selected_relay_endpoint_slots=@();contributing_sources=0L;source_progress=@()})
                }
            }
            if (-not $exited -and -not $fetch.HasExited) {
                $report.probe=Probe-Receipt $samples.ToArray() $MaxTransferSeconds $ProbeProfile ([bool]$RequireTwoRelayEndpoints) ([bool]$LongDirectProbe)
                if ($RelayOnly -and $report.probe.result -ceq 'pass') { Require $report.relay_only_route_proven 'Forced relay proof absent' }
                $report.result=if ($report.probe.result -ceq 'pass') {'probe-pass'} else {'probe-fail'}
                $report.verified=$false
                $probeStopped=$true
                Write-Output ("Bounded probe: "+$report.probe.verified_goodput_bps+" verified bytes/s; preserved cache.")
            } else {
                $exited=$true
                if ($LongDirectProbe) { $report.long_probe_early_exit=$true;Require $false 'Long direct probe ended before full observation duration' }
            }
        } else {
            # Preserve the original hard wait budget. A bounded loopback sample
            # is diagnostic only and never restarts or changes the active fetch.
            $fullTransferStartedUtc=[DateTime]::UtcNow.ToString('o')
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $fullSamples=New-Object 'System.Collections.Generic.List[object]'
            $prior=$null;$exited=$false
            $report.full_transfer_trace=[ordered]@{scope='sampled receiver diagnostics; full-speed assessment and final SHA are separate';
                transfer_started_utc=$fullTransferStartedUtc;interval_target_ms=10000L;elapsed_ms=0L;available_samples=0L;unavailable_or_rejected_samples=0L;final_sample_proven=$false;samples=@()}
            try {
                while ($timer.ElapsedMilliseconds -lt $MaxTransferSeconds*1000L) {
                    $exited=$fetch.WaitForExit((Next-SampleWait $timer.ElapsedMilliseconds ($MaxTransferSeconds*1000L)))
                    if ($exited) {break}
                    # Do not issue even a local request in the last 3.1 seconds.
                    if ($MaxTransferSeconds*1000L-$timer.ElapsedMilliseconds -lt 3100L) {continue}
                    try {
                        $state=Local-Json '/api/p2p' $null 3000
                        if ($explicitParallelism -gt 0) { Check-ReceiverStatus $state ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$RequireTwoRelayEndpoints) ([bool]$expectAuth) $explicitParallelism }
                        $row=Full-Transfer-Sample $state $model $pin $bytes ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$expectAuth) ([long]$timer.ElapsedMilliseconds) $prior
                        $prior=$row
                        $report.full_transfer_trace.available_samples++
                    } catch {
                        # No unvalidated fields or exception text. Missing
                        # observations are not fabricated zero-byte samples.
                        $row=[ordered]@{wall_elapsed_ms=[long]$timer.ElapsedMilliseconds;observation='unavailable-or-rejected'}
                        $report.full_transfer_trace.unavailable_or_rejected_samples++
                    }
                    $fullSamples.Add($row)
                }
            } finally {
                $report.full_transfer_trace.elapsed_ms=[long]$timer.ElapsedMilliseconds
                $report.full_transfer_trace.samples=$fullSamples.ToArray()
            }
        }
        if (-not $probeStopped) {
            if (-not $exited) { $report.transfer_timeout=$true }
            Require $exited 'P2P transfer timed out; rerun the same dedicated cache to resume'
            Require ($fetch.ExitCode -eq 0 -and -not $node.HasExited) 'P2P fetch failed; no origin fallback'
            $state=Local-Json '/api/p2p'
            Check-ReceiverStatus $state ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$RequireTwoRelayEndpoints) ([bool]$expectAuth) $explicitParallelism
            if ($explicitParallelism -gt 0) { $report.final_confirmed_parallelism=Count-Exact $state.parallelism }
            $report.network_observation=Network-Observation $state
            $report.transfer=Transfer-Receipt $state.last $model $pin $bytes
            Require ($Relay -or $report.transfer.relay_bytes -eq 0L) 'Unexpected relay bytes'
            Check-ForcedRoute $report.transfer $state ([bool]$RelayOnly)
            if ($RelayOnly -and $report.transfer.peer_bytes -gt 0L) { $report.relay_only_route_proven=$true }
            # Reuse the existing final local status read; no additional
            # network request and no change to the authorized wait.
            if ($report.Contains('full_transfer_trace')) {
                $finalElapsed=[long][Math]::Max(1,$timer.ElapsedMilliseconds)
                Finish-Full-Transfer-Trace $report.full_transfer_trace $fullSamples $state $model $pin $bytes ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$expectAuth) $finalElapsed $prior $report.transfer
            }
            $report.acquisition='p2p-transfer-or-verified-resume'
        }
    } else {
        Require ($existing[0].digest -ceq $pin -and (Count-Exact $existing[0].size) -eq $bytes) 'Existing model differs; never replace'
        $report.acquisition='verified-local-model'
    }
    if (-not $probeStopped) {
        $stage='independent-verification'
        Check-ModelProof (Local-Json '/api/verify' @{model=$model}) $model $pin $bytes
        $blob=Local-File (Join-Path $modelRoot ('blobs\sha256-'+$pin))
        Require ($blob.Length -eq $bytes -and (Get-FileHash -LiteralPath $blob.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pin) 'Independent disk readback mismatch'
        $report.verified=$true
        $report.result='pass'
        Write-Output ("Verified GGUF path: "+$blob.FullName)
    }
} catch {
    $report.relay_only_route_proven=$false
    $report.failure_stage=$stage
    $report.failure_type=$_.Exception.GetType().Name
    if ($stage -ceq 'isolated-receiver') {
        $cause=$_.Exception
        while ($null -ne $cause.InnerException) { $cause=$cause.InnerException }
        $report.receiver_startup_failure_cause=$cause.GetType().Name
    }
    if ($stage -ceq 'model-acquisition' -and $null -ne $http -and $null -ne $node -and -not $node.HasExited) {
        # Snapshot only the isolated Node while it is still alive. A timed
        # probe may still be active; this is read-only and time-bounded.
        try {
            $state=Local-Json '/api/p2p' $null 3000
            Check-ReceiverStatus $state ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) ([bool]$RequireTwoRelayEndpoints) ([bool]$expectAuth) $explicitParallelism
            $report.network_observation=Network-Observation $state
            $report.partial_observation=Partial-Observation $state $model $pin $bytes ([bool]$Relay) $relayPolicy ([bool]$RelayOnly) $null ([bool]$expectAuth)
            $report.partial_observation_status='available'
        } catch {
            # Never save raw exceptions, local paths, identities or tickets.
            $report.partial_observation_status='unavailable-or-rejected'
        }
    }
    if ($stage -ceq 'ticket-path-preflight') {
        [Console]::Error.WriteLine('Private ticket path preflight failed. Supply an existing local Windows file; preserve the cache. No P2P ticket was sent.')
    } else {
        [Console]::Error.WriteLine("Pinned model acquisition failed at $stage. Preserve the cache and check the approved seed.")
    }
} finally {
    if ($null -ne $fetch) {
        $fetchWasStarted=$false
        try { $null=$fetch.Id;$fetchWasStarted=$true } catch {}
        if ($fetchWasStarted) {
            try {
                if (-not $fetch.HasExited) { $fetch.Kill();Require ($fetch.WaitForExit(10000)) 'Owned CLI cleanup timed out' }
            } catch { $report.result='fail';$report.failure_stage='owned-cli-cleanup' }
        }
        $fetch.Dispose()
    }
    if ($null -ne $http) { $http.Dispose() }
    if ($null -ne $node -and -not $node.HasExited) {
        try { $node.Kill();Require ($node.WaitForExit(10000)) 'Owned receiver cleanup timed out' } catch { $report.result='fail';$report.failure_stage='owned-receiver-cleanup' }
    }
    foreach ($key in $changed.Keys) {
        Set-PilotProcessEnvironment ([string]$key) $changed[$key]
    }
    if ($report.Contains('full_transfer_trace')) {
        $trace=$report.full_transfer_trace
        try {
            $complete=($report.Contains('verified') -and $report.verified -eq $true)
            $report.full_transfer_performance=Full-Trace-Performance $trace.samples (Count-Exact $trace.elapsed_ms) $bytes ([bool]$Relay) ([bool]$RelayOnly) $complete ([bool]$trace.final_sample_proven)
        } catch {
            $report.full_transfer_performance=[ordered]@{scope='full transfer evidence unavailable or rejected; no speed claim';result='unavailable-or-rejected';long_window_proven=$false}
        }
    }
    $report.end_utc=[DateTime]::UtcNow.ToString('o')
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    Write-Output "Pinned model report: $reportPath"
}
Require ($report.result -ceq 'pass' -or ($ProbeOnly -and $report.result -ceq 'probe-pass')) 'Pinned model acquisition or bounded probe did not pass'
# The receiving daemon is now stopped and its verified acquisition report is
# already durable. Optional lease failure cannot rewrite that successful
# report or lead to another download. This helper never receives the source ticket.
if ($SeedOnceAfterVerified) {
    $lease=@{Binary=$exe;BinarySha256=$BinarySha256;SourceSha=$SourceSha;ModelReport=$reportPath;WorkDirectory=$SeedWorkDirectory;UploadBps=$SeedUploadBps;Seconds=$SeedSeconds;MinReadySeconds=$SeedMinReadySeconds}
    if ($SeedViaRelay) {$lease.Relay=$true;$lease.OwnedRelayConfig=$OwnedRelayConfig;$lease.OwnedRelaySha256=$OwnedRelaySha256;$lease.OwnedRelayAuthFile=$OwnedRelayAuthFile} else {$lease.BindIp=$SeedBindIp}
    & (Join-Path $PSScriptRoot 'start-native-pinned-model-seed.ps1') @lease
}

