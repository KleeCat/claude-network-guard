# A750 P0G3 — read-only existing Windows Security-log WFP audit availability.
# This script only queries existing audit policy and existing Security events.
# It MUST NOT enable auditing, alter Security log settings, generate traffic, or change WFP.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$windowSeconds = 1800
$maxEvents = 128
$fetchLimit = $maxEvents + 1
$connectionGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
$packetDropGuid = '{0CCE9225-69AE-11D9-BED3-505054503030}'
$eventIds = @(5152,5153,5156,5157)

function Get-AuditSubcategoryState {
    param([Parameter(Mandatory=$true)][string]$Guid)
    $auditpol = Join-Path $env:WINDIR 'System32\auditpol.exe'
    if (-not (Test-Path -LiteralPath $auditpol -PathType Leaf)) {
        throw 'P0G3_AUDITPOL_MISSING'
    }
    try {
        $lines = @(& $auditpol /get /subcategory:$Guid /r 2>&1)
        $exitCode = $LASTEXITCODE
    } catch {
        throw 'P0G3_AUDITPOL_PROCESS_LAUNCH_FAILED'
    }
    if ($exitCode -ne 0 -or $lines.Count -eq 0) {
        throw 'P0G3_AUDITPOL_QUERY_FAILED'
    }
    # Pass individual CSV lines to ConvertFrom-Csv. Do not join native output
    # into one opaque string; this also keeps line/column diagnostics bounded.
    $csvLines = @($lines | ForEach-Object { [string]$_ })
    try {
        $rows = @($csvLines | ConvertFrom-Csv -ErrorAction Stop)
    } catch {
        throw 'P0G3_AUDITPOL_CSV_PARSE_FAILED'
    }
    if ($rows.Count -lt 1) {
        throw 'P0G3_AUDITPOL_CSV_EMPTY'
    }
    $row = $null
    foreach ($candidate in $rows) {
        $candidateProperties = @($candidate.PSObject.Properties)
        if ($candidateProperties.Count -lt 6) {
            throw 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID'
        }
        $candidateGuid = ([string]$candidateProperties[3].Value).Trim().Trim([char[]]'{}')
        if ($candidateGuid -ieq $Guid.Trim([char[]]'{}')) {
            $row = $candidate
            break
        }
    }
    if ($null -eq $row) {
        throw 'P0G3_AUDITPOL_SUBCATEGORY_NOT_FOUND'
    }
    # auditpol /r CSV order: machine, policy target, subcategory,
    # subcategory GUID, inclusion setting, exclusion setting. Headers are
    # localized, so read the documented inclusion column by ordinal position.
    $properties = @($row.PSObject.Properties)
    $reportedGuid = ([string]$properties[3].Value).Trim().Trim([char[]]'{}')
    if ($reportedGuid -ine $Guid.Trim([char[]]'{}')) {
        throw 'P0G3_AUDITPOL_SUBCATEGORY_GUID_MISMATCH'
    }
    $setting = ([string]$properties[4].Value).Trim()
    if ($setting -match '^(?i:No Auditing)
    if ($success -and $failure) { return 'SUCCESS_AND_FAILURE' }
    if ($success) { return 'SUCCESS' }
    if ($failure) { return 'FAILURE' }
    return 'UNKNOWN'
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

$startLocal = [DateTime]::Now.AddSeconds(-$windowSeconds)
$endLocal = [DateTime]::Now
$startUtc = $startLocal.ToUniversalTime().ToString('o')
$endUtc = $endLocal.ToUniversalTime().ToString('o')
$connectionAudit = 'UNKNOWN'
$packetDropAudit = 'UNKNOWN'
$securityLogEnabled = $false
$securityLogRecordCount = 0
$enumerated = 0
$counts = @{ '5152'=0; '5153'=0; '5156'=0; '5157'=0 }
$completeTyped = 0
$dropWithFilterAndLayer = 0
$dropWithFilterOrigin = 0
$dropWithInterfaceIndex = 0
$dropWithOriginAndIds = 0
$malformed = 0
$truncated = $false
$queryErrorCode = 'NONE'
$queryStage = 'CONNECTION_AUDITPOL'
$failureStage = 'NONE'
$classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
$reason = 'NOT_COMPLETED'

try {
    $connectionAudit = Get-AuditSubcategoryState -Guid $connectionGuid
    $queryStage = 'PACKET_DROP_AUDITPOL'
    $packetDropAudit = Get-AuditSubcategoryState -Guid $packetDropGuid

    $queryStage = 'SECURITY_LOG_METADATA'
    $securityLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
    $securityLogEnabled = [bool]$securityLog.IsEnabled
    if ($null -ne $securityLog.RecordCount) {
        $securityLogRecordCount = [int]$securityLog.RecordCount
    }
    if (-not $securityLogEnabled) {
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
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                throw 'P0G3_SECURITY_EVENT_QUERY_FAILED'
            }
        }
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
                $complete = ($null -ne $event.TimeCreated -and $null -ne $event.RecordId)
                foreach ($field in $required) {
                    if (-not $data.ContainsKey($field) -or
                        [string]::IsNullOrWhiteSpace([string]$data[$field])) {
                        $complete = $false
                        break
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
                        $hasInterface = $data.ContainsKey('InterfaceIndex') -and
                            -not [string]::IsNullOrWhiteSpace([string]$data['InterfaceIndex'])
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
    $failureStage = $queryStage
    $message = [string]$_.Exception.Message
    if ($message -match '^P0G3_([A-Z0-9_]+)
Write-Output ('P0G3_WINDOW_SECONDS=' + $windowSeconds)
Write-Output ('P0G3_WINDOW_START_UTC=' + $startUtc)
Write-Output ('P0G3_WINDOW_END_UTC=' + $endUtc)
Write-Output ('P0G3_CONNECTION_AUDIT=' + $connectionAudit)
Write-Output ('P0G3_PACKET_DROP_AUDIT=' + $packetDropAudit)
Write-Output ('P0G3_SECURITY_LOG_ENABLED=' + $securityLogEnabled.ToString().ToLowerInvariant())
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
 -or $setting -match '无审核|无审计|未审核') {
        return 'NONE'
    }
    $success = $setting -match '(?i)Success|成功'
    $failure = $setting -match '(?i)Failure|失败'
    if ($success -and $failure) { return 'SUCCESS_AND_FAILURE' }
    if ($success) { return 'SUCCESS' }
    if ($failure) { return 'FAILURE' }
    return 'UNKNOWN'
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

$startLocal = [DateTime]::Now.AddSeconds(-$windowSeconds)
$endLocal = [DateTime]::Now
$startUtc = $startLocal.ToUniversalTime().ToString('o')
$endUtc = $endLocal.ToUniversalTime().ToString('o')
$connectionAudit = 'UNKNOWN'
$packetDropAudit = 'UNKNOWN'
$securityLogEnabled = $false
$securityLogRecordCount = 0
$enumerated = 0
$counts = @{ '5152'=0; '5153'=0; '5156'=0; '5157'=0 }
$completeTyped = 0
$dropWithFilterAndLayer = 0
$dropWithFilterOrigin = 0
$dropWithInterfaceIndex = 0
$dropWithOriginAndIds = 0
$malformed = 0
$truncated = $false
$queryError = $null
$classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
$reason = 'NOT_COMPLETED'

try {
    $connectionAudit = Get-AuditSubcategoryState -Guid $connectionGuid
    $packetDropAudit = Get-AuditSubcategoryState -Guid $packetDropGuid

    $securityLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
    $securityLogEnabled = [bool]$securityLog.IsEnabled
    if ($null -ne $securityLog.RecordCount) {
        $securityLogRecordCount = [int]$securityLog.RecordCount
    }
    if (-not $securityLogEnabled) {
        $reason = 'SECURITY_LOG_DISABLED'
    } else {
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = $eventIds
                StartTime = $startLocal
                EndTime = $endLocal
            } -MaxEvents $fetchLimit -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                throw 'P0G3_SECURITY_EVENT_QUERY_FAILED'
            }
        }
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
                $complete = ($null -ne $event.TimeCreated -and $null -ne $event.RecordId)
                foreach ($field in $required) {
                    if (-not $data.ContainsKey($field) -or
                        [string]::IsNullOrWhiteSpace([string]$data[$field])) {
                        $complete = $false
                        break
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
                        $hasInterface = $data.ContainsKey('InterfaceIndex') -and
                            -not [string]::IsNullOrWhiteSpace([string]$data['InterfaceIndex'])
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
    $queryError = 'READ_ONLY_QUERY_FAILED'
    $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
    $reason = $queryError
}

Write-Output ('P0G3_CLASSIFICATION=' + $classification)
Write-Output ('P0G3_REASON=' + $reason)
Write-Output ('P0G3_WINDOW_SECONDS=' + $windowSeconds)
Write-Output ('P0G3_WINDOW_START_UTC=' + $startUtc)
Write-Output ('P0G3_WINDOW_END_UTC=' + $endUtc)
Write-Output ('P0G3_CONNECTION_AUDIT=' + $connectionAudit)
Write-Output ('P0G3_PACKET_DROP_AUDIT=' + $packetDropAudit)
Write-Output ('P0G3_SECURITY_LOG_ENABLED=' + $securityLogEnabled.ToString().ToLowerInvariant())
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
) {
        $candidateError = $matches[1]
    } else {
        $candidateError = 'UNCLASSIFIED'
    }
    $allowedQueryErrors = @(
        'AUDITPOL_MISSING','AUDITPOL_PROCESS_LAUNCH_FAILED','AUDITPOL_QUERY_FAILED',
        'AUDITPOL_CSV_PARSE_FAILED','AUDITPOL_CSV_EMPTY','AUDITPOL_SUBCATEGORY_NOT_FOUND',
        'AUDITPOL_REPORT_SCHEMA_INVALID','AUDITPOL_SUBCATEGORY_GUID_MISMATCH',
        'SECURITY_EVENT_QUERY_FAILED'
    )
    if ($allowedQueryErrors -ccontains $candidateError) {
        $queryErrorCode = $candidateError
    } else {
        $queryErrorCode = 'UNCLASSIFIED'
    }
    $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
    $reason = $failureStage + '_' + $queryErrorCode
}

Write-Output ('P0G3_CLASSIFICATION=' + $classification)
Write-Output ('P0G3_REASON=' + $reason)
Write-Output ('P0G3_FAILURE_STAGE=' + $failureStage)
Write-Output ('P0G3_QUERY_ERROR_CODE=' + $queryErrorCode)
Write-Output ('P0G3_WINDOW_SECONDS=' + $windowSeconds)
Write-Output ('P0G3_WINDOW_START_UTC=' + $startUtc)
Write-Output ('P0G3_WINDOW_END_UTC=' + $endUtc)
Write-Output ('P0G3_CONNECTION_AUDIT=' + $connectionAudit)
Write-Output ('P0G3_PACKET_DROP_AUDIT=' + $packetDropAudit)
Write-Output ('P0G3_SECURITY_LOG_ENABLED=' + $securityLogEnabled.ToString().ToLowerInvariant())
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
 -or $setting -match '无审核|无审计|未审核') {
        return 'NONE'
    }
    $success = $setting -match '(?i)Success|成功'
    $failure = $setting -match '(?i)Failure|失败'
    if ($success -and $failure) { return 'SUCCESS_AND_FAILURE' }
    if ($success) { return 'SUCCESS' }
    if ($failure) { return 'FAILURE' }
    return 'UNKNOWN'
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

$startLocal = [DateTime]::Now.AddSeconds(-$windowSeconds)
$endLocal = [DateTime]::Now
$startUtc = $startLocal.ToUniversalTime().ToString('o')
$endUtc = $endLocal.ToUniversalTime().ToString('o')
$connectionAudit = 'UNKNOWN'
$packetDropAudit = 'UNKNOWN'
$securityLogEnabled = $false
$securityLogRecordCount = 0
$enumerated = 0
$counts = @{ '5152'=0; '5153'=0; '5156'=0; '5157'=0 }
$completeTyped = 0
$dropWithFilterAndLayer = 0
$dropWithFilterOrigin = 0
$dropWithInterfaceIndex = 0
$dropWithOriginAndIds = 0
$malformed = 0
$truncated = $false
$queryError = $null
$classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
$reason = 'NOT_COMPLETED'

try {
    $connectionAudit = Get-AuditSubcategoryState -Guid $connectionGuid
    $packetDropAudit = Get-AuditSubcategoryState -Guid $packetDropGuid

    $securityLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
    $securityLogEnabled = [bool]$securityLog.IsEnabled
    if ($null -ne $securityLog.RecordCount) {
        $securityLogRecordCount = [int]$securityLog.RecordCount
    }
    if (-not $securityLogEnabled) {
        $reason = 'SECURITY_LOG_DISABLED'
    } else {
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = $eventIds
                StartTime = $startLocal
                EndTime = $endLocal
            } -MaxEvents $fetchLimit -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                throw 'P0G3_SECURITY_EVENT_QUERY_FAILED'
            }
        }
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
                $complete = ($null -ne $event.TimeCreated -and $null -ne $event.RecordId)
                foreach ($field in $required) {
                    if (-not $data.ContainsKey($field) -or
                        [string]::IsNullOrWhiteSpace([string]$data[$field])) {
                        $complete = $false
                        break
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
                        $hasInterface = $data.ContainsKey('InterfaceIndex') -and
                            -not [string]::IsNullOrWhiteSpace([string]$data['InterfaceIndex'])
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
    $queryError = 'READ_ONLY_QUERY_FAILED'
    $classification = 'UNAVAILABLE_OR_INCONCLUSIVE'
    $reason = $queryError
}

Write-Output ('P0G3_CLASSIFICATION=' + $classification)
Write-Output ('P0G3_REASON=' + $reason)
Write-Output ('P0G3_WINDOW_SECONDS=' + $windowSeconds)
Write-Output ('P0G3_WINDOW_START_UTC=' + $startUtc)
Write-Output ('P0G3_WINDOW_END_UTC=' + $endUtc)
Write-Output ('P0G3_CONNECTION_AUDIT=' + $connectionAudit)
Write-Output ('P0G3_PACKET_DROP_AUDIT=' + $packetDropAudit)
Write-Output ('P0G3_SECURITY_LOG_ENABLED=' + $securityLogEnabled.ToString().ToLowerInvariant())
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
