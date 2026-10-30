#requires -Version 5.1
# Read-only synthetic tests: extract functions from AST; stub all real OS queries.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$p = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'wfp_lab\A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1'
$t=$null; $e=$null
$sourceText = [System.IO.File]::ReadAllText($p,[System.Text.Encoding]::UTF8)
$ast=[System.Management.Automation.Language.Parser]::ParseInput($sourceText,[ref]$t,[ref]$e)
if (@($e).Count -gt 0) {
    foreach ($parseError in $e) { Write-Host ('P0G3_SYNTH_PARSE_ERROR_ID=' + [string]$parseError.ErrorId) }
    throw 'P0G3_SYNTH_PARSE_FAILED'
}
$functions=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true))
if ($functions.Count -ne 5) { throw 'P0G3_SYNTH_FUNCTION_COUNT' }
foreach($f in $functions) { . ([scriptblock]::Create($f.Extent.Text)) }
function Assert-Equal {
    param([string]$Actual,[string]$Expected,[string]$Case)
    if ($Actual -cne $Expected) { throw ('P0G3_SYNTH_FAILED_' + $Case + '_GOT_' + $Actual) }
}
function As-Map {
    param([object[]]$Items)
    $h=@{}
    foreach($item in $Items) {
        $pair=([string]$item) -split '=',2
        if ($pair.Count -ne 2 -or $h.ContainsKey($pair[0])) { throw 'P0G3_SYNTH_BAD_OUTPUT' }
        $h[$pair[0]]=$pair[1]
    }
    return $h
}
$guid='{0CCE9226-69AE-11D9-BED3-505054503030}'
$h='"Machine Name","Policy Target","Subcategory","Subcategory GUID","Inclusion Setting","Exclusion Setting"'
$r='"VM","System","Filtering Platform Connection","{0CCE9226-69AE-11D9-BED3-505054503030}","Success and Failure","No Auditing"'
$script:csv=[string[]]@($h,$r)
Assert-Equal (ConvertFrom-AuditPolicyReport -Lines $script:csv -Guid $guid) 'SUCCESS_AND_FAILURE' 'INCLUSION'
# Read-only native Windows auditpol smoke on the disposable CI runner.
# No Security log events are accessed and no policy is changed.
try {
    $nativeState = Get-AuditSubcategoryState -Guid $guid
    if ($nativeState -cnotin @('NONE','SUCCESS','FAILURE','SUCCESS_AND_FAILURE','UNKNOWN')) {
        throw 'P0G3_SYNTH_BAD_NATIVE_STATE'
    }
    Write-Host 'P0G3_NATIVE_CI_AUDITPOL_READONLY=PASSED'
} catch {
    $nativeError = $_
    $kind = [string]$nativeError.Exception.GetType().Name
    $parameter = 'OTHER'
    if ($null -ne $nativeError.Exception.PSObject.Properties['ParameterName']) {
        $candidate = [string]$nativeError.Exception.ParameterName
        if ($candidate -cin @('Lines','Guid','Path','LiteralPath','InputObject')) {
            $parameter = $candidate.ToUpperInvariant()
        }
    }
    $command = 'OTHER'
    $candidateCommand = [string]$nativeError.InvocationInfo.MyCommand.Name
    if ($candidateCommand -cin @('Get-AuditSubcategoryState','Invoke-P0G3AuditpolQuery',
          'ConvertFrom-AuditPolicyReport','Join-Path','Test-Path','ConvertFrom-Csv')) {
        $command = $candidateCommand.ToUpperInvariant()
    }
    $line = [int]$nativeError.InvocationInfo.ScriptLineNumber
    if ($line -lt 0 -or $line -gt 20000) { $line = 0 }
    Write-Host ('P0G3_CI_BINDING_EXCEPTION_KIND=' + $(if ($kind -match '^ParameterBinding') {'PARAMETER_BINDING'} else {'OTHER'}))
    Write-Host ('P0G3_CI_BINDING_PARAMETER=' + $parameter)
    Write-Host ('P0G3_CI_BINDING_COMMAND=' + $command)
    Write-Host ('P0G3_CI_BINDING_SCRIPT_LINE=' + $line)
    if ($kind -match '^ParameterBinding') { throw 'P0G3_NATIVE_CI_BINDING_FAILURE' }
    $code = [string]$_.Exception.Message
    if ($code -notmatch '^P0G3_[A-Z0-9_]+$') { throw 'P0G3_NATIVE_CI_UNCLASSIFIED_FAILURE' }
    Write-Host ('P0G3_NATIVE_CI_AUDITPOL_READONLY_UNAVAILABLE=' + $code)
}
# Empty native output can never reach the mandatory CSV parser as a null value.
function Invoke-P0G3AuditpolQuery {
    param([string]$Guid)
    [pscustomobject]@{ ExitCode=0; Lines=$null }
}
try {
    $null=Get-AuditSubcategoryState -Guid $guid
    throw 'P0G3_SYNTH_NULL_NOT_REJECTED'
} catch {
    if ([string]$_.Exception.Message -cne 'P0G3_AUDITPOL_OUTPUT_MISSING') { throw }
}
function Invoke-P0G3AuditpolQuery {
    param([string]$Guid)
    [pscustomobject]@{ ExitCode=0; Lines=[string[]]@() }
}
try {
    $null=Get-AuditSubcategoryState -Guid $guid
    throw 'P0G3_SYNTH_EMPTY_NOT_REJECTED'
} catch {
    if ([string]$_.Exception.Message -cne 'P0G3_AUDITPOL_OUTPUT_MISSING') { throw }
}
function Invoke-P0G3AuditpolQuery {
    param([string]$Guid)
    [pscustomobject]@{ ExitCode=0; Lines=[string[]]$script:csv }
}
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'QUERY_BINDING'
# Regression for native auditpol CSV blank lines, which caused PS5.1
# mandatory-array parameter binding failure before the parser body ran.
$script:csv = [string[]]@('', $h, '', $r, '')
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'BLANK_CSV_FILTER'
$script:csv = [string[]]@($h,$r)

# Localized header names do not affect ordinal GUID/inclusion parsing.
$header5 = '"机器名","策略目标","子类别","子类别 GUID","包含设置"'
$row5 = '"VM","System","Filtering Platform Connection","{0CCE9226-69AE-11D9-BED3-505054503030}","Success and Failure"'
$script:csv = [string[]]@($header5,$row5)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'FIVE_COLUMN_LOCALIZED_HEADER'

$header7 = '"Nom de machine","Cible","Sous-categorie","GUID","Inclusion","Exclusion","Valeur"'
$row7 = '"VM","System","Filtering Platform Connection","{0CCE9226-69AE-11D9-BED3-505054503030}","Success and Failure","No Auditing","3"'
$script:csv = [string[]]@($header7,$row7)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'SEVEN_COLUMN_LOCALIZED_HEADER'

$header6 = '"Machine Name","Policy Target","Subcategory","Subcategory GUID","Inclusion Setting","Exclusion Setting"'
$rowJapanese = '"VM","System","Filtering Platform Connection","{0CCE9226-69AE-11D9-BED3-505054503030}","成功と失敗","監査なし"'
$script:csv = [string[]]@($header6,$rowJapanese)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'JAPANESE_SETTING'

$script:csv = [string[]]@($header5,$row7)
try {
    $null = Get-AuditSubcategoryState -Guid $guid
    throw 'P0G3_SYNTH_MISMATCHED_COLUMN_COUNT_NOT_REJECTED'
} catch {
    if ([string]$_.Exception.Message -cne 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID') { throw }
}
$script:csv = [string[]]@($h,$r)

# Alternate delimiters must pass strict row-width, GUID and inclusion checks.
$semiHeader = $h.Replace(',', ';')
$semiRow = $r.Replace(',', ';')
$script:csv = [string[]]@($semiHeader,$semiRow)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'SEMICOLON_CSV'
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'SEMICOLON' 'SEMICOLON_HINT'
Assert-Equal $script:P0G3AuditpolDataDelimiter 'SEMICOLON' 'SEMICOLON_DATA_HINT'

$tabHeader = $h.Replace(',',[string][char]9)
$tabRow = $r.Replace(',',[string][char]9)
$script:csv = [string[]]@($tabHeader,$tabRow)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'TAB_CSV'
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'TAB' 'TAB_HINT'

$fullwidthHeader = $h.Replace(',', [string][char]0xFF0C)
$fullwidthRow = $r.Replace(',', [string][char]0xFF0C)
$script:csv = [string[]]@($fullwidthHeader,$fullwidthRow)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'FULLWIDTH_COMMA_CSV'
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'FULLWIDTH_COMMA' 'FULLWIDTH_HINT'

# Actual Guest format observed 2026-10-30T08:54Z:
# localized FULLWIDTH_COMMA header, ASCII COMMA data, six columns each.
$script:csv = [string[]]@($fullwidthHeader,$r)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'ACTUAL_GUEST_MIXED_6COL'
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'FULLWIDTH_COMMA' 'MIXED_HEADER_FULLWIDTH'
Assert-Equal $script:P0G3AuditpolDataDelimiter 'COMMA' 'MIXED_DATA_ASCII'
Assert-Equal $script:P0G3AuditpolColumnCount '6' 'MIXED_COLUMN_COUNT'
Assert-Equal $script:P0G3AuditpolFirstDataColumns '6' 'MIXED_DATA_COLUMN_COUNT'
Assert-Equal $script:P0G3AuditpolFirstDataHasGuid 'true' 'MIXED_HAS_REQUESTED_GUID'

# Reverse direction is also format-valid; parse only data, never header values.
$script:csv = [string[]]@($h,$fullwidthRow)
Assert-Equal (Get-AuditSubcategoryState -Guid $guid) 'SUCCESS_AND_FAILURE' 'REVERSE_MIXED_6COL'
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'COMMA' 'REVERSE_HEADER_ASCII'
Assert-Equal $script:P0G3AuditpolDataDelimiter 'FULLWIDTH_COMMA' 'REVERSE_DATA_FULLWIDTH'

# Do not allow a valid header to mask malformed/inconsistent data widths.
$script:csv = [string[]]@($fullwidthHeader,$r,'"bad","row"')
try {
    $null = Get-AuditSubcategoryState -Guid $guid
    throw 'P0G3_SYNTH_MIXED_MALFORMED_ACCEPTED'
} catch {
    if ([string]$_.Exception.Message -cne 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID') { throw }
}

$script:csv = [string[]]@('not-a-csv-header', 'not-a-csv-row')
try {
    $null = Get-AuditSubcategoryState -Guid $guid
    throw 'P0G3_SYNTH_UNRECOGNIZED_FORMAT_ACCEPTED'
} catch {
    if ([string]$_.Exception.Message -cne 'P0G3_AUDITPOL_REPORT_SCHEMA_INVALID') { throw }
}
Assert-Equal $script:P0G3AuditpolHeaderDelimiter 'NONE' 'UNRECOGNIZED_HEADER_HINT'
Assert-Equal $script:P0G3AuditpolDataDelimiter 'NONE' 'UNRECOGNIZED_DATA_HINT'
Assert-Equal $script:P0G3AuditpolColumnCount '1' 'UNRECOGNIZED_HEADER_COLUMNS'
Assert-Equal $script:P0G3AuditpolFirstDataColumns '1' 'UNRECOGNIZED_DATA_COLUMNS'
Assert-Equal $script:P0G3AuditpolFirstDataHasGuid 'false' 'UNRECOGNIZED_GUID_ABSENT'
Assert-Equal $script:P0G3AuditpolHeaderHasNul 'false' 'UNRECOGNIZED_NO_NUL'
$script:csv = [string[]]@($h,$r)
function Get-AuditSubcategoryState {
    param([string]$Guid)
    throw 'synthetic failure'
}
$m=As-Map -Items @(Invoke-P0G3Observation)
Assert-Equal $m['P0G3_REASON'] 'READ_ONLY_QUERY_FAILED' 'FAILURE_REASON'
Assert-Equal $m['P0G3_FAILURE_STAGE'] 'CONNECTION_AUDITPOL' 'FAILURE_STAGE'
Assert-Equal $m['P0G3_QUERY_ERROR_CODE'] 'UNCLASSIFIED' 'UNKNOWN_CODE'
Assert-Equal $m['P0G3_ERROR_PARAMETER'] 'OTHER' 'FALLBACK_PARAMETER'
if ($m['P0G3_ERROR_KIND'] -ceq 'NONE') { throw 'P0G3_SYNTH_MISSING_ERROR_KIND' }
Assert-Equal $m['P0G3_SECURITY_LOG_ENABLED'] 'UNKNOWN' 'UNOBSERVED_METADATA'
Assert-Equal $m['P0G3_AUDITPOL_COLUMN_COUNT'] 'UNKNOWN' 'NO_HEADER_ON_QUERY_FAILURE'
Assert-Equal $m['P0G3_AUDITPOL_DATA_ROWS'] 'UNKNOWN' 'NO_ROWS_ON_QUERY_FAILURE'
Assert-Equal $m['P0G3_AUDITPOL_HEADER_DELIMITER'] 'UNKNOWN' 'NO_HEADER_ON_QUERY_FAILURE'
Assert-Equal $m['P0G3_AUDITPOL_DATA_DELIMITER'] 'UNKNOWN' 'NO_DATA_DELIMITER_ON_QUERY_FAILURE'
Assert-Equal $m['P0G3_AUDITPOL_FIRST_DATA_HAS_GUID'] 'UNKNOWN' 'NO_GUID_SCAN_ON_QUERY_FAILURE'
Assert-Equal $m['P0G3_EVENT_QUERY_COMPLETED'] 'false' 'EVENT_QUERY_NOT_EXECUTED'
Assert-Equal $m['P0G3_RAW_EVENT_FIELDS_EXPORTED'] 'false' 'REDACTION'
function Get-AuditSubcategoryState {
    param([string]$Guid)
    throw 'P0G3_AUDITPOL_QUERY_FAILED'
}
$m=As-Map -Items @(Invoke-P0G3Observation)
Assert-Equal $m['P0G3_QUERY_ERROR_CODE'] 'AUDITPOL_QUERY_FAILED' 'KNOWN_CODE'
function Get-AuditSubcategoryState {
    param([string]$Guid)
    return 'SUCCESS_AND_FAILURE'
}
function Get-WinEvent {
    [CmdletBinding()]
    param([string]$ListLog,[hashtable]$FilterHashtable,[int]$MaxEvents)
    if ($PSBoundParameters.ContainsKey('ListLog')) {
        [pscustomobject]@{ IsEnabled=$true;RecordCount=[long]12 }
    }
}
$m=As-Map -Items @(Invoke-P0G3Observation)
Assert-Equal $m['P0G3_CLASSIFICATION'] 'NO_USABLE_EXISTING_AUDIT_EVENTS' 'EMPTY_EVENT_CLASS'
Assert-Equal $m['P0G3_SECURITY_LOG_ENABLED'] 'true' 'LOG_IS_ENABLED'
Assert-Equal $m['P0G3_EVENT_QUERY_COMPLETED'] 'true' 'COMPLETED_QUERY'
Assert-Equal $m['P0G3_QUERY_ERROR_CODE'] 'NONE' 'SUCCESS_CODE'
Assert-Equal $m['P0G3_ERROR_PARAMETER'] 'NONE' 'SUCCESS_PARAMETER'
Write-Host 'P0G3_WINPS_SYNTHETIC_BEHAVIOR_PASSED=True'
