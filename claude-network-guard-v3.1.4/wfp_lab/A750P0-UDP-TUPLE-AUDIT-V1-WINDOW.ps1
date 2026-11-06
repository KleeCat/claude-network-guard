# Bind a Security/5157 query window to this run's captured UDP12 Active phase.
# The caller owns process containment, policy restoration and the subsequent read.

function Test-CngUdpTupleV1WindowByteCount {
    param($Value)
    return ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64])
}

function Get-CngUdpTupleV1WindowStdout {
    param($Evidence)

    if ($null -eq $Evidence) { throw 'UDP_TUPLE_V1_STDOUT_MISSING' }
    $rows = @($Evidence.Files | Where-Object {
        $_.Name -is [string] -and [string]::Equals($_.Name, 'candidate.stdout.txt', [StringComparison]::OrdinalIgnoreCase)
    })
    if ($rows.Count -ne 1) { throw 'UDP_TUPLE_V1_STDOUT_MISSING_OR_AMBIGUOUS' }

    $row = $rows[0]
    $length = $row.CapturedBytes
    if (-not [string]::Equals($row.Name, 'candidate.stdout.txt', [StringComparison]::Ordinal) -or
        $row.State -isnot [string] -or -not [string]::Equals($row.State, 'Captured', [StringComparison]::Ordinal) -or
        $row.Partial -isnot [bool] -or $row.Partial -or $row.Truncated -isnot [bool] -or $row.Truncated -or
        $null -ne $row.Error -or -not (Test-CngUdpTupleV1WindowByteCount $length) -or $length -lt 1 -or $length -gt 262144 -or
        -not (Test-CngUdpTupleV1WindowByteCount $row.ObservedBytes) -or $row.ObservedBytes -ne $length -or
        -not (Test-CngUdpTupleV1WindowByteCount $row.ObservedBytesAfter) -or $row.ObservedBytesAfter -ne $length -or
        $row.CapturedSha256 -isnot [string] -or $row.CapturedSha256 -cnotmatch '\A[A-F0-9]{64}\z') {
        throw 'UDP_TUPLE_V1_STDOUT_INCOMPLETE'
    }

    $encoded = $row.ContentBase64
    $encodedLength = [Math]::Ceiling($length / 3.0) * 4
    if ($encoded -isnot [string] -or $encoded.Length -ne $encodedLength) { throw 'UDP_TUPLE_V1_STDOUT_BASE64' }
    try { $bytes = [Convert]::FromBase64String($encoded) }
    catch { throw 'UDP_TUPLE_V1_STDOUT_BASE64' }
    if ($bytes.Length -ne $length -or -not [string]::Equals([Convert]::ToBase64String($bytes), $encoded, [StringComparison]::Ordinal)) {
        throw 'UDP_TUPLE_V1_STDOUT_BASE64'
    }

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha256.Dispose() }
    if ($hash -cne $row.CapturedSha256) { throw 'UDP_TUPLE_V1_STDOUT_HASH' }

    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) }
    catch { throw 'UDP_TUPLE_V1_STDOUT_UTF8' }
    if ($text.IndexOf([char]0) -ge 0 -or $text.IndexOf([char]0xFEFF) -ge 0) { throw 'UDP_TUPLE_V1_STDOUT_UTF8' }
    if ($text.Contains("`r")) {
        if ($text -cmatch '(?<!\r)\n|\r(?!\n)') { throw 'UDP_TUPLE_V1_STDOUT_LINE_ENDINGS' }
        $text = $text.Replace("`r`n", "`n")
    }
    return [pscustomobject]@{ Text = $text; Sha256 = $hash }
}

function ConvertTo-CngUdpTupleV1WindowFileTime {
    param([string]$Text)

    [long]$value = 0
    if ($Text -cnotmatch '\A[1-9][0-9]{0,18}\z' -or -not [long]::TryParse($Text,
            [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$value)) {
        throw 'UDP_TUPLE_V1_WINDOW_FILETIME'
    }
    try { $null = [DateTime]::FromFileTimeUtc($value) }
    catch { throw 'UDP_TUPLE_V1_WINDOW_FILETIME' }
    return $value
}

function Assert-CngUdpTupleV1WindowPacket {
    param([string]$Hex, [int]$ByteCount, [int]$Invocation, [string]$Nonce)

    if ($ByteCount -lt 1 -or $ByteCount -gt 4096 -or $Hex.Length -ne $ByteCount * 2) {
        throw 'UDP_TUPLE_V1_ACTIVE_PACKET_LENGTH'
    }
    $bytes = [byte[]]::new($ByteCount)
    for ($i = 0; $i -lt $ByteCount; $i++) {
        $byte = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
        if ($byte -ne 10 -and ($byte -lt 32 -or $byte -gt 126)) { throw 'UDP_TUPLE_V1_ACTIVE_PACKET_TEXT' }
        $bytes[$i] = $byte
    }
    $packet = [Text.Encoding]::ASCII.GetString($bytes)
    $lines = $packet.Split("`n")
    $schema = 'CNG_UDP_TUPLE_PROBE_V1'
    $identities = @('TARGET', 'NONTARGET', 'TARGET', 'NONTARGET')
    $destinations = @('UDP4', 'UDP4', 'UDP6', 'UDP6')
    $index = $Invocation - 4
    $header = "$schema identity=$($identities[$index]) destination=$($destinations[$index]) phase=ACTIVE raw_protocol=17 run_nonce=$Nonce invocation=$Invocation calls="
    if ($lines.Count -lt 4 -or $lines[0] -cnotmatch ('\A' + [regex]::Escape($header) + '(?:[1-9]|1[0-3])\z') -or
        $lines[-2] -cne "END $schema" -or $lines[-1] -cne '') {
        throw 'UDP_TUPLE_V1_ACTIVE_PACKET_BINDING'
    }
    if ([regex]::Matches($packet, '(?im)^[ ]*(?:END +)?CNG_UDP_TUPLE_PROBE_V1\b').Count -ne 2) {
        throw 'UDP_TUPLE_V1_ACTIVE_PACKET_BINDING'
    }
}

function Get-CngUdpTupleV1ActiveWindow {
    param($RawTextEvidence, [string]$ExpectedNonce)

    if ($ExpectedNonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'UDP_TUPLE_V1_EXPECTED_NONCE' }
    $stdout = Get-CngUdpTupleV1WindowStdout $RawTextEvidence
    $leaders = [regex]::new('\A[\s\p{Cf}]*(?:>[\s\p{Cf}]*)?(CNG_UDP_TUPLE_V1_(?:RUN|PROBE|ACTIVE_WINDOW|EVENT_OBSERVATION))\b',
        [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
    $unsigned = '(?:0|[1-9][0-9]{0,9})'
    $filetime = '[1-9][0-9]{0,18}'
    $probePattern = '\ACNG_UDP_TUPLE_V1_PROBE invocation=[4-7] process_id=(?<pid>{0}) process_created=(?<created>{1}) started_filetime=(?<start>{1}) finished_filetime=(?<end>{1}) exit=(?<exit>{0}) output_bytes=(?<bytes>0|[1-9][0-9]{{0,3}}) complete=1 truncated=0 timed_out=0 primary_error=0 cleanup_error=0 output_hex=(?<hex>[0-9A-F]{{2,8192}}|-)\z' -f $unsigned, $filetime
    $runRecord = "CNG_UDP_TUPLE_V1_RUN nonce=$ExpectedNonce"
    $run = $null
    $window = $null
    $observation = $null
    $active = [Collections.Generic.List[object]]::new()
    $identities = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

    foreach ($line in $stdout.Text.Split("`n")) {
        $leader = $leaders.Match($line)
        if (-not $leader.Success) { continue }
        switch -CaseSensitive ($leader.Groups[1].Value.ToUpperInvariant()) {
            'CNG_UDP_TUPLE_V1_RUN' {
                # Redirected stdin does not echo the newline after the Writer's prompt.
                if ($null -ne $run -or (-not [string]::Equals($line, $runRecord, [StringComparison]::Ordinal) -and
                    -not [string]::Equals($line, "> $runRecord", [StringComparison]::Ordinal))) {
                    throw 'UDP_TUPLE_V1_RUN_BINDING'
                }
                $run = $line
            }
            'CNG_UDP_TUPLE_V1_PROBE' {
                $prefix = [regex]::Match($line, '\ACNG_UDP_TUPLE_V1_PROBE invocation=([0-9]|1[01]) ')
                if (-not $prefix.Success) { throw 'UDP_TUPLE_V1_PROBE_INVOCATION' }
                $invocation = [int]$prefix.Groups[1].Value
                # Baseline and Recovered may be absent or have incomplete observations.
                if ($invocation -lt 4 -or $invocation -gt 7) { continue }
                if ($invocation -ne 4 + $active.Count) { throw 'UDP_TUPLE_V1_ACTIVE_PROBE_ORDER' }
                $probe = [regex]::Match($line, $probePattern)
                if (-not $probe.Success -or [long]$probe.Groups['pid'].Value -eq 0 -or
                    [long]$probe.Groups['pid'].Value -gt [uint32]::MaxValue -or [long]$probe.Groups['exit'].Value -gt [uint32]::MaxValue) {
                    throw 'UDP_TUPLE_V1_ACTIVE_PROBE_INCOMPLETE'
                }
                $created = ConvertTo-CngUdpTupleV1WindowFileTime $probe.Groups['created'].Value
                $start = ConvertTo-CngUdpTupleV1WindowFileTime $probe.Groups['start'].Value
                $end = ConvertTo-CngUdpTupleV1WindowFileTime $probe.Groups['end'].Value
                $identity = $probe.Groups['pid'].Value + '/' + $probe.Groups['created'].Value
                if ($created -gt $start -or $start -gt $end -or -not $identities.Add($identity) -or
                    ($active.Count -gt 0 -and $active[$active.Count - 1].End -ge $start)) {
                    throw 'UDP_TUPLE_V1_ACTIVE_PROBE_IDENTITY_OR_TIME'
                }
                Assert-CngUdpTupleV1WindowPacket $probe.Groups['hex'].Value ([int]$probe.Groups['bytes'].Value) $invocation $ExpectedNonce
                $active.Add([pscustomobject]@{ Start = $start; End = $end })
            }
            'CNG_UDP_TUPLE_V1_ACTIVE_WINDOW' {
                if ($null -ne $window) { throw 'UDP_TUPLE_V1_ACTIVE_WINDOW_DUPLICATE' }
                $window = [regex]::Match($line, ('\ACNG_UDP_TUPLE_V1_ACTIVE_WINDOW valid=1 start_filetime=({0}) end_filetime=({0})\z' -f $filetime))
                if (-not $window.Success) { throw 'UDP_TUPLE_V1_ACTIVE_WINDOW_INVALID' }
            }
            'CNG_UDP_TUPLE_V1_EVENT_OBSERVATION' {
                if ($null -ne $observation) { throw 'UDP_TUPLE_V1_EVENT_OBSERVATION_DUPLICATE' }
                $pattern = '\ACNG_UDP_TUPLE_V1_EVENT_OBSERVATION count=(?<count>0|[1-9][0-9]?) complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=(?<mask>{0}) options_typed=1 options_unchanged=1 window_start=(?<start>{1}) window_end=(?<end>{1})\z' -f $unsigned, $filetime
                $observation = [regex]::Match($line, $pattern)
                if (-not $observation.Success -or [int]$observation.Groups['count'].Value -gt 64 -or
                    [long]$observation.Groups['mask'].Value -gt [uint32]::MaxValue) {
                    throw 'UDP_TUPLE_V1_EVENT_OBSERVATION_INVALID'
                }
            }
        }
    }

    if ($null -eq $run -or $active.Count -ne 4 -or $null -eq $window -or $null -eq $observation) {
        throw 'UDP_TUPLE_V1_ACTIVE_EVIDENCE_MISSING'
    }
    $startText = $window.Groups[1].Value
    $endText = $window.Groups[2].Value
    $start = $active[0].Start
    $end = $active[3].End
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    if ($start.ToString($invariant) -cne $startText -or $end.ToString($invariant) -cne $endText -or
        $observation.Groups['start'].Value -cne $startText -or $observation.Groups['end'].Value -cne $endText -or
        $end - $start -gt 600000000L) {
        throw 'UDP_TUPLE_V1_ACTIVE_WINDOW_UNBOUND'
    }

    return [pscustomobject]@{
        StartFileTime = $startText
        EndFileTime = $endText
        Source = 'UdpTupleV1BoundNativeActiveWindowFILETIME'
        RawStdoutSha256 = $stdout.Sha256
        Nonce = $ExpectedNonce
    }
}
