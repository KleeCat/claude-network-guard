# In-memory fixtures for the definition-only Active-window binder.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$source = Join-Path $PSScriptRoot 'wfp_lab/A750P0-UDP-TUPLE-AUDIT-V1-WINDOW.ps1'
$tokens = $null
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw ($parseErrors -join "`n") }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -isnot [Management.Automation.Language.FunctionDefinitionAst]) { throw 'Expected function definitions only' }
}
. $source

$script:Assertions = 0
$script:Nonce = '0123456789abcdef0123456789abcdef'
$script:OtherNonce = 'fedcba9876543210fedcba9876543210'
$script:Start = 134000000000000000L
$script:End = $script:Start + 3100L

function ConvertTo-FixtureHex {
    param([string]$Text)
    return [BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($Text)).Replace('-', '')
}

function New-FixtureProbeLine {
    param([int]$Invocation, [switch]$AckActiveTargets)

    $offset = $Invocation - 4
    $start = $script:Start + $offset * 1000L
    $created = $start - 1L
    $end = $start + 100L
    $identity = 'TARGET'
    $hasAck = $AckActiveTargets.IsPresent
    if ($Invocation % 2 -eq 1) {
        $identity = 'NONTARGET'
        $hasAck = $true
    }
    $family = 4
    $address = '7F000001000000000000000000000000'
    $stages = @('STARTUP', 'SOCKET')
    if ($Invocation -ge 6) {
        $family = 6
        $address = '00000000000000000000000000000001'
        $stages += 'IPV6_ONLY'
    }
    $stages += @('RECEIVE_TIMEOUT', 'BIND', 'PRE_LOCAL', 'CONNECT', 'SEND', 'RECV', 'SO_ERROR', 'POST_LOCAL', 'SOCKET_CLOSE', 'WSA_CLEANUP')
    $packet = @(
        "CNG_UDP_TUPLE_PROBE_V1 identity=$identity destination=UDP$family phase=ACTIVE raw_protocol=17 run_nonce=$script:Nonce invocation=$Invocation calls=$($stages.Count)"
        'SOCKET raw=44'
        "BIND_TUPLE family=$family address_hex=$address scope=0 port=0"
        "PRE_TUPLE family=$family address_hex=$address scope=0 port=52341"
        "PEER_TUPLE family=$family address_hex=$address scope=0 port=7898"
        "POST_TUPLE family=$family address_hex=$address scope=0 port=52341"
    )
    $processExit = 1
    if ($hasAck) {
        $ack = ConvertTo-FixtureHex ("CNG_UDP1_ACK1 $script:Nonce 0$Invocation`n")
        $packet += "RECEIVED count=50 hex=$ack"
        $processExit = 0
    } else {
        $packet += 'RECEIVED count=0 hex=-'
    }
    for ($i = 0; $i -lt $stages.Count; $i++) {
        $stage = $stages[$i]
        $value = 0
        $wsa = 0
        if ($stage -eq 'SEND' -or $stage -eq 'RECV') { $value = 50 }
        if ($stage -eq 'RECV' -and -not $hasAck) { $value = -1; $wsa = 10060 }
        $tick = $i * 2
        $packet += "CALL index=$i stage=$stage return=$value wsa_error=$wsa started_tick=$tick finished_tick=$($tick + 1) started_filetime=$($start + $tick) finished_filetime=$($start + $tick + 1)"
    }
    $packet += 'TAIL_OPTION value_initial=-2147483647 value_raw=0 optlen_input=4 optlen_output=4', 'END CNG_UDP_TUPLE_PROBE_V1', ''
    $hex = ConvertTo-FixtureHex ($packet -join "`n")
    $byteCount = $hex.Length / 2
    # PID reuse with four distinct held creation timestamps is intentional.
    return "CNG_UDP_TUPLE_V1_PROBE invocation=$Invocation process_id=42 process_created=$created started_filetime=$start finished_filetime=$end exit=$processExit output_bytes=$byteCount complete=1 truncated=0 timed_out=0 primary_error=0 cleanup_error=0 output_hex=$hex"
}

function New-FixtureEvidence {
    param([byte[]]$Bytes)

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha256.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha256.Dispose() }
    return @{
        Complete = $false
        Files = @(
            @{
                Name = 'candidate.stdout.txt'; State = 'Captured'; Error = $null; Partial = $false; Truncated = $false
                ObservedBytes = [long]$Bytes.Length; ObservedBytesAfter = [long]$Bytes.Length; CapturedBytes = $Bytes.Length
                CapturedSha256 = $hash; ContentBase64 = [Convert]::ToBase64String($Bytes)
            }
            @{ Name = 'candidate.stderr.txt'; State = 'Partial'; Error = 'FAKE_STDERR'; Partial = $true; Truncated = $false }
        )
    }
}

function New-FixtureTextEvidence {
    param([string]$Text)
    return New-FixtureEvidence ([Text.Encoding]::UTF8.GetBytes($Text))
}

function Assert-FixtureWindow {
    param([string]$Name, [string]$Text, [long]$ExpectedEnd = $script:End)

    $evidence = New-FixtureTextEvidence $Text
    $result = Get-CngUdpTupleV1ActiveWindow -RawTextEvidence $evidence -ExpectedNonce $script:Nonce
    if ($result.StartFileTime -isnot [string] -or $result.StartFileTime -cne [string]$script:Start -or
        $result.EndFileTime -isnot [string] -or $result.EndFileTime -cne [string]$ExpectedEnd -or
        $result.Source -cne 'UdpTupleV1BoundNativeActiveWindowFILETIME' -or $result.Nonce -cne $script:Nonce -or
        $result.RawStdoutSha256 -cne $evidence.Files[0].CapturedSha256) {
        throw "Fixture returned the wrong binding for $Name"
    }
    $script:Assertions++
}

function Assert-FixtureRejected {
    param([string]$Name, $Evidence, [string]$ExpectedError, [string]$Nonce = $script:Nonce)

    $actual = $null
    try { $null = Get-CngUdpTupleV1ActiveWindow -RawTextEvidence $Evidence -ExpectedNonce $Nonce }
    catch { $actual = $_.Exception.Message }
    if ($actual -cne ('UDP_TUPLE_V1_' + $ExpectedError)) { throw "Fixture $Name expected $ExpectedError but received '$actual'" }
    $script:Assertions++
}

$run = "CNG_UDP_TUPLE_V1_RUN nonce=$script:Nonce"
$window = "CNG_UDP_TUPLE_V1_ACTIVE_WINDOW valid=1 start_filetime=$script:Start end_filetime=$script:End"
$observer = "CNG_UDP_TUPLE_V1_EVENT_OBSERVATION count=0 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=0 options_typed=1 options_unchanged=1 window_start=$script:Start window_end=$script:End"
$probes = @(4..7 | ForEach-Object { New-FixtureProbeLine $_ })
$recovered = 'CNG_UDP_TUPLE_V1_PROBE invocation=8 process_id=0 process_created=0 started_filetime=0 finished_filetime=0 exit=1 output_bytes=0 complete=0 truncated=0 timed_out=1 primary_error=1460 cleanup_error=0 output_hex=-'
$distinct = 'CNG_UDP_TUPLE_V1_PROBE_CLEANUP invocation=4 recorded=1'
$lf = (@($run) + $probes + @($distinct, $recovered, $window, $observer, '')) -join "`n"

Assert-FixtureWindow 'LF, UDP receive timeout, incomplete Recovered and unrelated stderr' $lf
Assert-FixtureWindow 'CRLF with the original raw-byte hash' ($lf.Replace("`n", "`r`n"))
Assert-FixtureWindow 'redirected confirmation prompt on the RUN line' ($lf.Replace($run, "> $run").Replace("`n", "`r`n"))
$activeAck = $lf.Replace($probes[0], (New-FixtureProbeLine 4 -AckActiveTargets))
Assert-FixtureWindow 'Active target ACK is admissible as a window' $activeAck
Assert-FixtureWindow 'largest valid observation count and unsigned mask' ($lf.Replace('count=0 complete=', 'count=64 complete=').Replace('keyword_mask=0', 'keyword_mask=4294967295'))
$limit = $script:Start + 600000000L
$lastProbeEnd = $script:End
Assert-FixtureWindow 'exact 60-second window' ($lf.Replace([string]$lastProbeEnd, [string]$limit)) $limit

$noncanonical = $script:Start - 1L
$priorFinish = $script:Start + 100L
$laterCreation = $script:Start + 999L
$laterStart = $script:Start + 1000L
$maxPlusOne = $limit + 1L
$packetNonce = ConvertTo-FixtureHex "run_nonce=$script:Nonce invocation=4"
$otherPacketNonce = ConvertTo-FixtureHex "run_nonce=$script:OtherNonce invocation=4"
$otherPacketInvocation = ConvertTo-FixtureHex "run_nonce=$script:Nonce invocation=5"
$packetEnd = ConvertTo-FixtureHex "END CNG_UDP_TUPLE_PROBE_V1`n"
$lowerHexEnd = $packetEnd.ToLowerInvariant()
$badPacketEnd = ConvertTo-FixtureHex "AND CNG_UDP_TUPLE_PROBE_V1`n"
$textRejections = @(
    @{ Name = 'missing run'; Text = $lf.Replace($run, ''); Error = 'ACTIVE_EVIDENCE_MISSING' }
    @{ Name = 'foreign run'; Text = $lf.Replace($run, $run.Replace($script:Nonce, $script:OtherNonce)); Error = 'RUN_BINDING' }
    @{ Name = 'duplicate run'; Text = $lf + $run + "`n"; Error = 'RUN_BINDING' }
    @{ Name = 'duplicate prompted run'; Text = $lf + "> $run`n"; Error = 'RUN_BINDING' }
    @{ Name = 'noncanonical prompt spacing'; Text = $lf.Replace($run, ">  $run"); Error = 'RUN_BINDING' }
    @{ Name = 'foreign prompted run'; Text = $lf.Replace($run, '> ' + $run.Replace($script:Nonce, $script:OtherNonce)); Error = 'RUN_BINDING' }
    @{ Name = 'prompted Active window'; Text = $lf.Replace($window, "> $window"); Error = 'ACTIVE_WINDOW_INVALID' }
    @{ Name = 'shadow run with leading space and changed case'; Text = $lf + ' ' + $run.ToLowerInvariant() + "`n"; Error = 'RUN_BINDING' }
    @{ Name = 'mixed LF and CRLF'; Text = $lf + "`r`n"; Error = 'STDOUT_LINE_ENDINGS' }
    @{ Name = 'bare CR'; Text = $lf + "`r"; Error = 'STDOUT_LINE_ENDINGS' }
    @{ Name = 'NUL'; Text = $lf + [char]0; Error = 'STDOUT_UTF8' }
    @{ Name = 'BOM'; Text = [string][char]0xFEFF + $lf; Error = 'STDOUT_UTF8' }
    @{ Name = 'missing Active probe'; Text = $lf.Replace($probes[3], ''); Error = 'ACTIVE_EVIDENCE_MISSING' }
    @{ Name = 'duplicate Active probe'; Text = $lf + $probes[0] + "`n"; Error = 'ACTIVE_PROBE_ORDER' }
    @{ Name = 'reordered Active probe'; Text = $lf.Replace($probes[0], $probes[1]); Error = 'ACTIVE_PROBE_ORDER' }
    @{ Name = 'ambiguous invocation'; Text = $lf.Replace('invocation=4 process_id', 'invocation=04 process_id'); Error = 'PROBE_INVOCATION' }
    @{ Name = 'empty held PID'; Text = $lf.Replace('process_id=42', 'process_id=0'); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'held PID overflow'; Text = $lf.Replace('process_id=42', 'process_id=4294967296'); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'exit overflow'; Text = $lf.Replace('exit=1 output_bytes=', 'exit=4294967296 output_bytes='); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'duplicate PID and creation'; Text = $lf.Replace("process_created=$laterCreation", "process_created=$noncanonical"); Error = 'ACTIVE_PROBE_IDENTITY_OR_TIME' }
    @{ Name = 'creation after start'; Text = $lf.Replace("process_created=$noncanonical", "process_created=$laterCreation"); Error = 'ACTIVE_PROBE_IDENTITY_OR_TIME' }
    @{ Name = 'equal consecutive boundaries'; Text = $lf.Replace("process_created=$laterCreation started_filetime=$laterStart", "process_created=$priorFinish started_filetime=$priorFinish"); Error = 'ACTIVE_PROBE_IDENTITY_OR_TIME' }
    @{ Name = 'overlapping carrier intervals'; Text = $lf.Replace("process_created=$laterCreation started_filetime=$laterStart", "process_created=$($priorFinish - 1L) started_filetime=$($priorFinish - 1L)"); Error = 'ACTIVE_PROBE_IDENTITY_OR_TIME' }
    @{ Name = 'FILETIME outside DateTime'; Text = $lf.Replace("finished_filetime=$script:End", 'finished_filetime=9223372036854775807'); Error = 'WINDOW_FILETIME' }
    @{ Name = 'leading zero FILETIME'; Text = $lf.Replace("started_filetime=$script:Start", "started_filetime=0$script:Start"); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'incomplete Active carrier'; Text = $lf.Replace('complete=1 truncated=0 timed_out=0 primary_error=', 'complete=0 truncated=0 timed_out=0 primary_error='); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'Active process timeout'; Text = $lf.Replace('timed_out=0 primary_error=0', 'timed_out=1 primary_error=0'); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'Active cleanup error'; Text = $lf.Replace('primary_error=0 cleanup_error=0', 'primary_error=0 cleanup_error=6'); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'wrong packet nonce'; Text = $lf.Replace($packetNonce, $otherPacketNonce); Error = 'ACTIVE_PACKET_BINDING' }
    @{ Name = 'wrong packet invocation'; Text = $lf.Replace($packetNonce, $otherPacketInvocation); Error = 'ACTIVE_PACKET_BINDING' }
    @{ Name = 'broken packet footer'; Text = $lf.Replace($packetEnd, $badPacketEnd); Error = 'ACTIVE_PACKET_BINDING' }
    @{ Name = 'lowercase carrier hex'; Text = $lf.Replace($packetEnd, $lowerHexEnd); Error = 'ACTIVE_PROBE_INCOMPLETE' }
    @{ Name = 'carrier hex length mismatch'; Text = $lf.Replace($packetEnd, $packetEnd + '0A'); Error = 'ACTIVE_PACKET_LENGTH' }
    @{ Name = 'carrier output over limit'; Text = $lf.Replace($probes[0], ($probes[0] -creplace 'output_bytes=[0-9]+', 'output_bytes=4097')); Error = 'ACTIVE_PACKET_LENGTH' }
    @{ Name = 'duplicate Active window'; Text = $lf + $window + "`n"; Error = 'ACTIVE_WINDOW_DUPLICATE' }
    @{ Name = 'inexact Active start'; Text = $lf.Replace("start_filetime=$script:Start", "start_filetime=$noncanonical"); Error = 'ACTIVE_WINDOW_UNBOUND' }
    @{ Name = 'interval over 60 seconds'; Text = $lf.Replace([string]$lastProbeEnd, [string]$maxPlusOne); Error = 'ACTIVE_WINDOW_UNBOUND' }
    @{ Name = 'duplicate observer'; Text = $lf + $observer + "`n"; Error = 'EVENT_OBSERVATION_DUPLICATE' }
    @{ Name = 'incomplete observer'; Text = $lf.Replace('count=0 complete=1', 'count=0 complete=0'); Error = 'EVENT_OBSERVATION_INVALID' }
    @{ Name = 'malformed observer'; Text = $lf.Replace('malformed=0', 'malformed=1'); Error = 'EVENT_OBSERVATION_INVALID' }
    @{ Name = 'observer count over limit'; Text = $lf.Replace('count=0 complete=1', 'count=65 complete=1'); Error = 'EVENT_OBSERVATION_INVALID' }
    @{ Name = 'overflowing observer mask'; Text = $lf.Replace('keyword_mask=0', 'keyword_mask=4294967296'); Error = 'EVENT_OBSERVATION_INVALID' }
    @{ Name = 'observer option changed'; Text = $lf.Replace('options_unchanged=1', 'options_unchanged=0'); Error = 'EVENT_OBSERVATION_INVALID' }
    @{ Name = 'observer bounds differ'; Text = $lf.Replace("window_end=$script:End", "window_end=$limit"); Error = 'ACTIVE_WINDOW_UNBOUND' }
)
foreach ($case in $textRejections) {
    if ([string]::Equals($case.Text, $lf, [StringComparison]::Ordinal)) { throw "Fixture did not alter $($case.Name)" }
    Assert-FixtureRejected $case.Name (New-FixtureTextEvidence $case.Text) $case.Error
}

$rawRejections = @(
    @{ Name = 'missing stdout row'; Mutation = { param($e) $e.Files = @($e.Files[1]) }; Error = 'STDOUT_MISSING_OR_AMBIGUOUS' }
    @{ Name = 'duplicate stdout row'; Mutation = { param($e) $e.Files += $e.Files[0] }; Error = 'STDOUT_MISSING_OR_AMBIGUOUS' }
    @{ Name = 'stdout filename case alias'; Mutation = { param($e) $e.Files[0].Name = 'Candidate.stdout.txt' }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'stdout marked partial'; Mutation = { param($e) $e.Files[0].Partial = $true }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'stdout marked truncated'; Mutation = { param($e) $e.Files[0].Truncated = $true }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'stdout length changed during capture'; Mutation = { param($e) $e.Files[0].ObservedBytesAfter++ }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'coerced byte count'; Mutation = { param($e) $e.Files[0].CapturedBytes = [string]$e.Files[0].CapturedBytes }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'coerced flag'; Mutation = { param($e) $e.Files[0].Truncated = 0 }; Error = 'STDOUT_INCOMPLETE' }
    @{ Name = 'malformed Base64'; Mutation = { param($e) $e.Files[0].ContentBase64 = '!' + $e.Files[0].ContentBase64.Substring(1) }; Error = 'STDOUT_BASE64' }
    @{ Name = 'raw hash mismatch'; Mutation = { param($e) $e.Files[0].CapturedSha256 = '0' * 64 }; Error = 'STDOUT_HASH' }
)
foreach ($case in $rawRejections) {
    $evidence = New-FixtureTextEvidence $lf
    & $case.Mutation $evidence
    Assert-FixtureRejected $case.Name $evidence $case.Error
}

$evidence = New-FixtureTextEvidence $lf
Assert-FixtureRejected 'expected nonce must be lowercase hex' $evidence 'EXPECTED_NONCE' ($script:Nonce.ToUpperInvariant())
$invalidUtf8 = [Text.Encoding]::UTF8.GetBytes($lf) + [byte[]]@(0xC0, 0x80)
Assert-FixtureRejected 'malformed UTF-8 with a valid raw hash' (New-FixtureEvidence $invalidUtf8) 'STDOUT_UTF8'
Assert-FixtureRejected 'stdout byte bound' (New-FixtureTextEvidence ($lf + ('a' * 262145))) 'STDOUT_INCOMPLETE'

Write-Output "UDP12 Active-window pure fixtures passed ($script:Assertions cases)"
