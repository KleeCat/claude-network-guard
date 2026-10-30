# A750 P0G3 — read-only existing Windows Security-log WFP audit availability.
# This script only queries existing audit policy and existing Security events.
# It MUST NOT enable auditing, alter Security log settings, generate traffic, or change WFP.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertFrom-AuditPolicyReport {
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,
          [Parameter(Mandatory=$true)][string]$Guid)
    $requested = [guid]::Empty
    if (-not [guid]::TryParse($Guid,[ref]$requested)) { throw 'P0G3_AUDITPOL_SUBCATEGORY_GUID_MISMATCH' }
    if ($Lines.Count -gt 16 -or ([string]::Join('', $Lines)).Length -gt 32768) {
        throw 'P0G3_AUDITPOL_REPORT_LIMIT_EXCEEDED'
    }
    $csvLines = @($Lines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($csvLines.Count -lt 2) { throw 'P0G3_AUDITPOL_CSV_EMPTY' }
    $csvLines[0] = $csvLines[0].TrimStart([char]0xFEFF)

    # auditpol /r headers are localized and can have 5, 6 or 7 columns.
    # The ordinal layout is stable: GUID is column 4, inclusion is column 5.
    # Re-apply neutral headers so localized header names never become parser keys.
    $headerLine = [string]$csvLines[0]
    $dataLines = [string[]]@($csvLines | Select-Object -Skip 1)
    $script:P0G3AuditpolDataRows = [string]$dataLines.Length
    $firstDataLine = [string]$dataLines[0]
    $script:P0G3AuditpolHeaderLength = [string]$headerLine.Length
    $script:P0G3AuditpolFirstDataLength = [string]$firstDataLine.Length
    $script:P0G3AuditpolHeaderHasNul = $headerLine.Contains([char]0).ToString().ToLowerInvariant()
    $script:P0G3AuditpolDataHasNul = $firstDataLine.Contains([char]0).ToString().ToLowerInvariant()
    $script:P0G3AuditpolFirstDataHasGuid = (
        $firstDataLine.IndexOf($requested.ToString('D'),[StringComparison]::OrdinalIgnoreCase) -ge 0
    ).ToString().ToLowerInvariant()
    $script:P0G3AuditpolHeaderDelimiter = 'NONE'
    $script:P0G3AuditpolDataDelimiter = 'NONE'
    $script:P0G3AuditpolColumnCount = '1'
    $script:P0G3AuditpolFirstDataColumns = '1'
    if ($dataLines.Length -lt 1) { throw 'P0G3_AUDITPOL_CSV_EMPTY' }

    # This observer must never export raw CSV, hostnames, subcategory names,
    # or native stderr. Only enum/count/boolean shape diagnostics are output.
    $delimiterCandidates = @(
        [pscustomobject]@{ Label='COMMA'; Character=[char]',' }
        [pscustomobject]@{ Label='SEMICOLON'; Character=[char]';' }
        [pscustomobject]@{ Label='TAB'; Character=[char]9 }
        [pscustomobject]@{ Label='FULLWIDTH_COMMA'; Character=[char]0xFF0C }
    )
    # On localized Windows, the header and data row may use different
    # separators (for example FULLWIDTH_COMMA in header, COMMA in data).
    # Independently validate the two delimiter candidates; never mix actual
    # data columns or infer policy values from header names.
    $headerCandidates = @()
    $dataCandidates = @()
    $bestHeaderColumns = 1
    $bestFirstDataColumns = 1
    foreach ($candidate in $delimiterCandidates) {
        $separator = [char]$candidate.Character
        $headerColumns = 1
        $headerQuoted = $false
        for ($i = 0; $i -lt $headerLine.Length; $i++) {
            if ($headerLine[$i] -eq '"') {
                if ($headerQuoted -and $i + 1 -lt $headerLine.Length -and
                    $headerLine[$i + 1] -eq '"') { ++$i }
                else { $headerQuoted = -not $headerQuoted }
            } elseif ($headerLine[$i] -eq $separator -and -not $headerQuoted) {
                ++$headerColumns
            }
        }
        if ($headerColumns -gt $bestHeaderColumns) {
            $bestHeaderColumns = $headerColumns
            $script:P0G3AuditpolHeaderDelimiter = [string]$candidate.Label
        }
        if (-not $headerQuoted -and $headerColumns -ge 5 -and $headerColumns -le 7) {
            $headerCandidates += [pscustomobject]@{
                Label=[string]$candidate.Label
                Columns=$headerColumns
            }
        }

        $firstDataColumns = 1
        $firstDataQuoted = $false
        for ($i = 0; $i -lt $firstDataLine.Length; $i++) {
            if ($firstDataLine[$i] -eq '"') {
                if ($firstDataQuoted -and $i + 1 -lt $firstDataLine.Length -and
                    $firstDataLine[$i + 1] -eq '"') { ++$i }
                else { $firstDataQuoted = -not $firstDataQuoted }
            } elseif ($firstDataLine[$i] -eq $separator -and -not $firstDataQuoted) {
                ++$firstDataColumns
            }
        }
        if ($firstDataColumns -gt $bestFirstDataColumns) {
            $bestFirstDataColumns = $firstDataColumns
            $script:P0G3AuditpolDataDelimiter = [string]$candidate.Label
        }
        if ($firstDataQuoted -or $firstDataColumns -lt 5 -or $firstDataColumns -gt 7) {
            continue
        }
        $allRowsValid = $true
        foreach ($dataLine in $dataLines) {
            $rowColumns = 1
            $rowQuoted = $false
            for ($i = 0; $i -lt $dataLine.Length; $i++) {
                if ($dataLine[$i] -eq '"') {
                    if ($rowQuoted -and $i + 1 -lt $dataLine.Length -and
                        $dataLine[$i + 1] -eq '"') { ++$i }
                    else { $rowQuoted = -not $rowQuoted }
                } elseif ($dataLine[$i] -eq $separator -and -not $rowQuoted) {
                    ++$rowColumns
                }
            }
            if ($rowQuoted -or $rowColumns -ne $firstDataColumns) {
                $allRowsValid = $false
                break
            }
        }
        if ($allRowsValid) {
            $dataCandidates += [pscustomobject]@{
                Label=[string]$candidate.Label
                Character=$separator
                Columns=$firstDataColumns
            }
        }
    }
    $script:P0G3AuditpolColumnCount = [string]$bestHeaderColumns
    $script:P0G3AuditpolFirstDataColumns = [string]$bestFirstDataColumns
    $validPairs = @()
    foreach ($headerCandidate in $headerCandidates) {
        foreach ($dataCandidate in $dataCandidates) {
            if ([int]$headerCandidate.Columns -eq [int]$dataCandidate.Columns) {
                $validPairs += [pscustomobject]@{
                    HeaderLabel=[string]$headerCandidate.Label
                    DataLabel=[string]$dataCandidate.Label
                    Character=[char]$dataCandidate.Character
                    Columns=[int]$dataCandidate.Columns
                }
            }
        }
    }
    if ($validPairs.Count -ne 1) {
        throw 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID'
    }
    $selected = $validPairs[0]
    $script:P0G3AuditpolColumnCount = [string]$selected.Columns
    $script:P0G3AuditpolFirstDataColumns = [string]$selected.Columns
    $script:P0G3AuditpolHeaderDelimiter = [string]$selected.HeaderLabel
    $script:P0G3AuditpolDataDelimiter = [string]$selected.DataLabel
    $columnCount = [int]$selected.Columns
    $delimiter = [char]$selected.Character

    $knownHeaders = @(
        'Machine Name','Policy Target','Subcategory','Subcategory GUID',
        'Inclusion Setting','Exclusion Setting','Setting Value'
    )
    $headers = [string[]]@($knownHeaders[0..($columnCount - 1)])
    try {
        $rows = @($dataLines | ConvertFrom-Csv -Header $headers -Delimiter $delimiter -ErrorAction Stop -WarningAction Stop)
    } catch { throw 'P0G3_AUDITPOL_CSV_PARSE_FAILED' }
    if ($rows.Count -lt 1) { throw 'P0G3_AUDITPOL_CSV_EMPTY' }
    $matched = @()
    foreach ($row in $rows) {
        $props = @($row.PSObject.Properties)
        if ($props.Count -lt 5) { throw 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID' }
        $reported = [guid]::Empty
        if (-not [guid]::TryParse(([string]$props[3].Value).Trim(),[ref]$reported)) {
            throw 'P0G3_AUDITPOL_SUBCATEGORY_GUID_MISMATCH'
        }
        if ($reported -eq $requested) { $matched += $row }
    }
    if ($matched.Count -eq 0) { throw 'P0G3_AUDITPOL_SUBCATEGORY_NOT_FOUND' }
    if ($matched.Count -ne 1) { throw 'P0G3_AUDITPOL_DUPLICATE_SUBCATEGORY' }
    $props = @($matched[0].PSObject.Properties)
    $setting = ([string]$props[4].Value).Trim()
    $normalized = ($setting -replace '[\s,，、]+','').ToLowerInvariant()
    switch ($normalized) {
        'noauditing' { return 'NONE' }
        '无审核' { return 'NONE' }
        '无审计' { return 'NONE' }
        '未审核' { return 'NONE' }
        '監査なし' { return 'NONE' }
        'success' { return 'SUCCESS' }
        '成功' { return 'SUCCESS' }
        'failure' { return 'FAILURE' }
        '失败' { return 'FAILURE' }
        'successandfailure' { return 'SUCCESS_AND_FAILURE' }
        'successfailure' { return 'SUCCESS_AND_FAILURE' }
        '成功和失败' { return 'SUCCESS_AND_FAILURE' }
        '成功及失败' { return 'SUCCESS_AND_FAILURE' }
        '成功与失败' { return 'SUCCESS_AND_FAILURE' }
        '成功失败' { return 'SUCCESS_AND_FAILURE' }
        '成功と失敗' { return 'SUCCESS_AND_FAILURE' }
        '成功および失敗' { return 'SUCCESS_AND_FAILURE' }
        '成功及び失敗' { return 'SUCCESS_AND_FAILURE' }
        default { return 'UNKNOWN' }
    }
}

function Invoke-P0G3AuditpolQuery {
    param([Parameter(Mandatory=$true)][string]$Guid)
    $auditpol = Join-Path $env:WINDIR 'System32\auditpol.exe'
    if (-not (Test-Path -LiteralPath $auditpol -PathType Leaf)) { throw 'P0G3_AUDITPOL_MISSING' }
    try {
        $lines = @(& $auditpol /get /subcategory:$Guid /r 2>&1)
        $nativeExit = $LASTEXITCODE
    } catch { throw 'P0G3_AUDITPOL_INVOCATION_FAILED' }
    [pscustomobject]@{ ExitCode=[int]$nativeExit; Lines=[string[]]$lines }
}
function Get-AuditSubcategoryState {
    param([Parameter(Mandatory=$true)][string]$Guid)
    $result = Invoke-P0G3AuditpolQuery -Guid $Guid
    if ($null -eq $result) { throw 'P0G3_AUDITPOL_RESULT_MISSING' }
    if ([int]$result.ExitCode -ne 0) { throw 'P0G3_AUDITPOL_QUERY_FAILED' }
    # A null array is not an empty CSV result. Reject it before binding
    # to the mandatory string[] parser parameter (Windows PowerShell 5.1).
    if ($null -eq $result.Lines) { throw 'P0G3_AUDITPOL_OUTPUT_MISSING' }
    # auditpol /r may emit blank lines. Filter them BEFORE parameter binding;
    # filtering only inside ConvertFrom-AuditPolicyReport is too late in PS 5.1.
    $lines = [string[]]@($result.Lines | Where-Object {
        -not [string]::IsNullOrWhiteSpace([string]$_)
    })
    if ($null -eq $lines -or $lines.Length -eq 0) {
        throw 'P0G3_AUDITPOL_OUTPUT_MISSING'
    }
    ConvertFrom-AuditPolicyReport -Lines $lines -Guid $Guid
}

function Test-NonZeroUInt64 {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $parsed = [uint64]0
    if ([uint64]::TryParse($Value,[ref]$parsed)) { return ($parsed -ne 0) }
    if ($Value -match '^0x([0-9A-Fa-f]+)$') {
        try { return ([Convert]::ToUInt64($matches[1],16) -ne 0) } catch { return $false }
    }
    return $false
}

function Invoke-P0G3Observation {
$windowSeconds = 1800
$maxEvents = 128
$fetchLimit = $maxEvents + 1
$connectionGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
$packetDropGuid = '{0CCE9225-69AE-11D9-BED3-505054503030}'
$eventIds = @(5152,5153,5156,5157)

$startLocal = [DateTime]::Now.AddSeconds(-$windowSeconds)
$endLocal = [DateTime]::Now
$startUtc = $startLocal.ToUniversalTime().ToString('o')
$endUtc = $endLocal.ToUniversalTime().ToString('o')
$connectionAudit = 'UNKNOWN'
$packetDropAudit = 'UNKNOWN'
$securityLogEnabled = 'UNKNOWN'
$securityLogMetadataRead = $false
$eventQueryCompleted = $false
$securityLogRecordCount = 'UNKNOWN'
$enumerated = 0
$counts = @{ '5152'=0; '5153'=0; '5156'=0; '5157'=0 }
$completeTyped = 0
$dropWithFilterAndLayer = 0
$dropWithFilterOrigin = 0
$dropWithInterfaceIndex = 0
$dropWithOriginAndIds = 0
$malformed = 0
$truncated = $false
$queryStage = 'CONNECTION_AUDITPOL'
$failureStage = 'NONE'
$queryErrorCode = 'NONE'
$errorKind = 'NONE'
$errorParameter = 'NONE'
$failureSourceLine = 0
$script:P0G3AuditpolColumnCount = 'UNKNOWN'
$script:P0G3AuditpolDataRows = 'UNKNOWN'
$script:P0G3AuditpolHeaderDelimiter = 'UNKNOWN'
$script:P0G3AuditpolDataDelimiter = 'UNKNOWN'
$script:P0G3AuditpolFirstDataColumns = 'UNKNOWN'
$script:P0G3AuditpolHeaderLength = 'UNKNOWN'
$script:P0G3AuditpolFirstDataLength = 'UNKNOWN'
$script:P0G3AuditpolHeaderHasNul = 'UNKNOWN'
$script:P0G3AuditpolDataHasNul = 'UNKNOWN'
$script:P0G3AuditpolFirstDataHasGuid = 'UNKNOWN'
$classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
$reason = 'NOT_COMPLETED'

try {
    $connectionAudit = Get-AuditSubcategoryState -Guid $connectionGuid
    $queryStage = 'PACKET_DROP_AUDITPOL'
    $packetDropAudit = Get-AuditSubcategoryState -Guid $packetDropGuid

    $queryStage = 'SECURITY_LOG_METADATA'
    $securityLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
    if ($null -eq $securityLog -or $securityLog.IsEnabled -isnot [bool]) { throw 'P0G3_SECURITY_LOG_METADATA_INVALID' }
    $securityLogEnabled = ([bool]$securityLog.IsEnabled).ToString().ToLowerInvariant()
    if ($null -ne $securityLog.RecordCount) {
        $recordCount = [long]0
        if (-not [long]::TryParse([string]$securityLog.RecordCount,[ref]$recordCount) -or $recordCount -lt 0) {
            throw 'P0G3_SECURITY_LOG_METADATA_INVALID'
        }
        $securityLogRecordCount = [string]$recordCount
    }
    $securityLogMetadataRead = $true
    if ($securityLogEnabled -ceq 'false') {
        $reason = 'SECURITY_LOG_DISABLED'
    } else {
        $queryStage = 'SECURITY_EVENT_ENUMERATION'
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = $eventIds
                StartTime = $startLocal
                EndTime = $endLocal
            } -MaxEvents $fetchLimit -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound(?:,|$)') {
                throw 'P0G3_SECURITY_EVENT_QUERY_FAILED'
            }
        }
        $eventQueryCompleted = $true
        $queryStage = 'SECURITY_EVENT_ANALYSIS'
        $enumerated = $events.Count
        if ($enumerated -gt $maxEvents) {
            $truncated = $true
            $events = @($events | Select-Object -First $maxEvents)
        }

        foreach ($event in $events) {
            $id = [string]$event.Id
            if (-not $counts.ContainsKey($id)) {
                ++$malformed
                continue
            }
            ++$counts[$id]
            try {
                [xml]$xml = $event.ToXml()
                $dataNodes = @($xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))
                $data = @{}
                foreach ($node in $dataNodes) {
                    $name = [string]$node.GetAttribute('Name')
                    if (-not [string]::IsNullOrWhiteSpace($name)) {
                        $data[$name] = [string]$node.InnerText
                    }
                }
                $required = @(
                    'ProcessId','Application','Direction','SourceAddress','SourcePort',
                    'DestAddress','DestPort','Protocol','FilterRTID','LayerName','LayerRTID'
                )
                $complete = ($event.TimeCreated -is [DateTime] -and (Test-NonZeroUInt64 -Value ([string]$event.RecordId)))
                foreach ($field in $required) {
                    if (-not $data.ContainsKey($field) -or
                        [string]::IsNullOrWhiteSpace([string]$data[$field])) {
                        $complete = $false
                        break
                    }
                }
                if ($complete) {
                    $limits = @{
                        ProcessId=[uint64]([uint32]::MaxValue)
                        SourcePort=[uint64]65535
                        DestPort=[uint64]65535
                        Protocol=[uint64]255
                        FilterRTID=[uint64]::MaxValue
                        LayerRTID=[uint64]::MaxValue
                    }
                    foreach ($field in $limits.Keys) {
                        $value = ([string]$data[$field]).Trim()
                        $number = [uint64]0
                        $valid = ($value -match '^[0-9]+$' -and [uint64]::TryParse($value,[ref]$number))
                        if (-not $valid -and $value -match '^0x([0-9A-Fa-f]+)$') {
                            try { $number = [Convert]::ToUInt64($matches[1],16); $valid = $true }
                            catch { $valid = $false }
                        }
                        if (-not $valid -or $number -gt $limits[$field]) { $complete = $false; break }
                    }
                    foreach ($field in @('SourceAddress','DestAddress')) {
                        $ip = [Net.IPAddress]::None
                        if (-not [Net.IPAddress]::TryParse([string]$data[$field],[ref]$ip)) { $complete = $false }
                    }
                }
                if ($complete) {
                    ++$completeTyped
                    if ($id -in @('5152','5153','5157') -and
                        (Test-NonZeroUInt64 -Value ([string]$data['FilterRTID'])) -and
                        (Test-NonZeroUInt64 -Value ([string]$data['LayerRTID']))) {
                        ++$dropWithFilterAndLayer
                    }
                    if ($id -in @('5152','5157')) {
                        $hasOrigin = $data.ContainsKey('FilterOrigin') -and
                            -not [string]::IsNullOrWhiteSpace([string]$data['FilterOrigin'])
                        $ifIndex = [uint32]0
                        $hasInterface = $data.ContainsKey('InterfaceIndex') -and
                            [uint32]::TryParse([string]$data['InterfaceIndex'],[ref]$ifIndex) -and $ifIndex -gt 0
                        if ($hasOrigin) { ++$dropWithFilterOrigin }
                        if ($hasInterface) { ++$dropWithInterfaceIndex }
                        if ($hasOrigin -and $hasInterface -and
                            (Test-NonZeroUInt64 -Value ([string]$data['FilterRTID'])) -and
                            (Test-NonZeroUInt64 -Value ([string]$data['LayerRTID']))) {
                            ++$dropWithOriginAndIds
                        }
                    }
                } else {
                    ++$malformed
                }
            } catch {
                ++$malformed
            }
        }

        if ($truncated) {
            $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
            $reason = 'EVENT_CAP_REACHED'
        } elseif ($connectionAudit -eq 'UNKNOWN' -or $packetDropAudit -eq 'UNKNOWN') {
            $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
            $reason = 'AUDIT_POLICY_STATE_UNKNOWN'
        } elseif ($enumerated -eq 0) {
            $classification = 'NO_USABLE_EXISTING_AUDIT_EVENTS'
            if ($connectionAudit -eq 'NONE' -and $packetDropAudit -eq 'NONE') {
                $reason = 'NO_EVENTS_AND_BOTH_AUDIT_SUBCATEGORIES_DISABLED'
            } else {
                $reason = 'NO_EXISTING_WFP_AUDIT_EVENTS_IN_WINDOW'
            }
        } elseif ($completeTyped -gt 0) {
            $classification = 'AVAILABLE_FOR_FUTURE_CASE_REVIEW'
            $reason = 'EXISTING_WFP_AUDIT_EVENTS_HAVE_REQUIRED_TYPED_FIELDS'
        } else {
            $classification = 'NO_USABLE_EXISTING_AUDIT_EVENTS'
            $reason = 'EXISTING_WFP_AUDIT_EVENTS_LACK_REQUIRED_TYPED_FIELDS'
        }
    }
 } catch {
    # Expose only fixed, allowlisted error categories and a bounded script line.
    # No raw error messages, paths, invocation arguments, event data or stacks.
    $failureStage = $queryStage
    $queryErrorCode = 'UNCLASSIFIED'
    $errorKind = 'OTHER'
    $errorParameter = 'OTHER'
    $failureSourceLine = 0
    $caught = $_
    $candidateError = 'UNCLASSIFIED'
    if ([string]$caught.Exception.Message -cmatch '^P0G3_([A-Z0-9_]+)$') {
        $candidateError = [string]$matches[1]
    }
    $allowedErrors = @(
        'AUDITPOL_MISSING','AUDITPOL_INVOCATION_FAILED','AUDITPOL_QUERY_FAILED',
        'AUDITPOL_CSV_PARSE_FAILED','AUDITPOL_CSV_EMPTY','AUDITPOL_SUBCATEGORY_NOT_FOUND',
        'AUDITPOL_REPORT_SCHEMA_INVALID','AUDITPOL_SUBCATEGORY_GUID_MISMATCH',
        'AUDITPOL_DUPLICATE_SUBCATEGORY','AUDITPOL_REPORT_LIMIT_EXCEEDED',
        'AUDITPOL_OUTPUT_MISSING','AUDITPOL_RESULT_MISSING',
        'SECURITY_LOG_METADATA_INVALID','SECURITY_EVENT_QUERY_FAILED'
    )
    if ($allowedErrors -ccontains $candidateError) { $queryErrorCode = $candidateError }
    if ($null -ne $caught.Exception.PSObject.Properties['ParameterName']) {
        $candidateParameter = [string]$caught.Exception.ParameterName
        switch -CaseSensitive ($candidateParameter) {
            'Lines' { $errorParameter = 'LINES' }
            'Guid' { $errorParameter = 'GUID' }
            'InputObject' { $errorParameter = 'INPUT_OBJECT' }
            'Path' { $errorParameter = 'PATH' }
            'LiteralPath' { $errorParameter = 'LITERAL_PATH' }
        }
    }
    $exceptionName = [string]$caught.Exception.GetType().Name
    if ($exceptionName -match '^ParameterBinding') { $errorKind = 'PARAMETER_BINDING' }
    elseif ($exceptionName -eq 'MethodInvocationException') { $errorKind = 'METHOD_INVOCATION' }
    elseif ($exceptionName -eq 'MethodException') { $errorKind = 'METHOD_RESOLUTION' }
    elseif ($exceptionName -eq 'PropertyNotFoundException') { $errorKind = 'MISSING_PROPERTY' }
    elseif ($exceptionName -eq 'CommandNotFoundException') { $errorKind = 'COMMAND_NOT_FOUND' }
    elseif ($exceptionName -eq 'UnauthorizedAccessException') { $errorKind = 'ACCESS_DENIED' }
    elseif ($exceptionName -eq 'RuntimeException') { $errorKind = 'RUNTIME' }
    elseif ($exceptionName -eq 'InvalidOperationException') { $errorKind = 'INVALID_OPERATION' }
    try {
        $line = [int]$caught.InvocationInfo.ScriptLineNumber
        if ($line -ge 1 -and $line -le 20000) { $failureSourceLine = $line }
    } catch { $failureSourceLine = 0 }
    $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
    $reason = 'READ_ONLY_QUERY_FAILED'
}

Write-Output ('P0G3_CLASSIFICATION=' + $classification)
Write-Output ('P0G3_REASON=' + $reason)
Write-Output ('P0G3_FAILURE_STAGE=' + $failureStage)
Write-Output ('P0G3_QUERY_ERROR_CODE=' + $queryErrorCode)
Write-Output ('P0G3_ERROR_KIND=' + $errorKind)
Write-Output ('P0G3_ERROR_PARAMETER=' + $errorParameter)
Write-Output ('P0G3_FAILURE_SOURCE_LINE=' + $failureSourceLine)
Write-Output ('P0G3_AUDITPOL_COLUMN_COUNT=' + $script:P0G3AuditpolColumnCount)
Write-Output ('P0G3_AUDITPOL_DATA_ROWS=' + $script:P0G3AuditpolDataRows)
Write-Output ('P0G3_AUDITPOL_HEADER_DELIMITER=' + $script:P0G3AuditpolHeaderDelimiter)
Write-Output ('P0G3_AUDITPOL_DATA_DELIMITER=' + $script:P0G3AuditpolDataDelimiter)
Write-Output ('P0G3_AUDITPOL_FIRST_DATA_COLUMNS=' + $script:P0G3AuditpolFirstDataColumns)
Write-Output ('P0G3_AUDITPOL_HEADER_LENGTH=' + $script:P0G3AuditpolHeaderLength)
Write-Output ('P0G3_AUDITPOL_FIRST_DATA_LENGTH=' + $script:P0G3AuditpolFirstDataLength)
Write-Output ('P0G3_AUDITPOL_HEADER_HAS_NUL=' + $script:P0G3AuditpolHeaderHasNul)
Write-Output ('P0G3_AUDITPOL_DATA_HAS_NUL=' + $script:P0G3AuditpolDataHasNul)
Write-Output ('P0G3_AUDITPOL_FIRST_DATA_HAS_GUID=' + $script:P0G3AuditpolFirstDataHasGuid)
Write-Output ('P0G3_SECURITY_LOG_METADATA_READ=' + $securityLogMetadataRead.ToString().ToLowerInvariant())
Write-Output ('P0G3_EVENT_QUERY_COMPLETED=' + $eventQueryCompleted.ToString().ToLowerInvariant())
Write-Output ('P0G3_WINDOW_SECONDS=' + $windowSeconds)
Write-Output ('P0G3_WINDOW_START_UTC=' + $startUtc)
Write-Output ('P0G3_WINDOW_END_UTC=' + $endUtc)
Write-Output ('P0G3_CONNECTION_AUDIT=' + $connectionAudit)
Write-Output ('P0G3_PACKET_DROP_AUDIT=' + $packetDropAudit)
Write-Output ('P0G3_SECURITY_LOG_ENABLED=' + $securityLogEnabled)
Write-Output ('P0G3_SECURITY_LOG_RECORD_COUNT=' + $securityLogRecordCount)
Write-Output ('P0G3_EVENTS_ENUMERATED=' + $enumerated)
Write-Output ('P0G3_EVENT_5152_COUNT=' + $counts['5152'])
Write-Output ('P0G3_EVENT_5153_COUNT=' + $counts['5153'])
Write-Output ('P0G3_EVENT_5156_COUNT=' + $counts['5156'])
Write-Output ('P0G3_EVENT_5157_COUNT=' + $counts['5157'])
Write-Output ('P0G3_COMPLETE_TYPED_EVENTS=' + $completeTyped)
Write-Output ('P0G3_DROP_EVENTS_WITH_NONZERO_FILTER_AND_LAYER=' + $dropWithFilterAndLayer)
Write-Output ('P0G3_DROP_EVENTS_WITH_FILTER_ORIGIN=' + $dropWithFilterOrigin)
Write-Output ('P0G3_DROP_EVENTS_WITH_INTERFACE_INDEX=' + $dropWithInterfaceIndex)
Write-Output ('P0G3_DROP_EVENTS_WITH_ORIGIN_AND_IDS=' + $dropWithOriginAndIds)
Write-Output ('P0G3_MALFORMED_OR_INCOMPLETE_EVENTS=' + $malformed)
Write-Output ('P0G3_ENUMERATION_TRUNCATED=' + $truncated.ToString().ToLowerInvariant())
Write-Output 'P0G3_RAW_EVENT_FIELDS_EXPORTED=false'
Write-Output 'P0G3_AUDIT_POLICY_CHANGED=false'
Write-Output 'P0G3_SECURITY_LOG_WRITES=0'
Write-Output 'P0G3_WFP_POLICY_WRITES=0'
Write-Output 'P0G3_WFP_OPTION_WRITES=0'
Write-Output 'P0G3_NETWORK_PROBES=0'
Write-Output 'P0G3_ATTRIBUTION_PROVED=false'
Write-Output 'P0G3_COMPLETED=true'
}

Invoke-P0G3Observation
