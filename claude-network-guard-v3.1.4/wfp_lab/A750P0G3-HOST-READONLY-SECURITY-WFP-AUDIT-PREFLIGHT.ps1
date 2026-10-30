# A750 P0G3 HOST launcher — read-only existing Security-log WFP audit availability.
# Queries existing audit policy and Security events only; no audit/WFP/VM/network changes.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop

$repo = 'KleeCat/claude-network-guard'
$observerRef = 'd498958574a88991ad78b0c0e756759736a5ae39'
$observerPath = 'claude-network-guard-v3.1.4/wfp_lab/A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1'
$expectedObserverBlob = '8dcec0a7d67df8e254b5d95157a7b08b4764a34f'
$expectedObserverBytes = 24199
$expectedObserverSha256 = '0A8CBA016D3554BC0AB16F27D9F9DAB3802D32EA8BC07B42143262D19823CB7E'
$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baselineCheckpointId = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalCheckpointId = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$runTag = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$hostStage = Join-Path 'D:\VSBT22' ('A750P0G3-SecurityAudit-' + $runTag)
$hostBudgetSeconds = 40

function Assert-A750P0G3HostGuard {
    $v = Get-VM -Id $vmId -ErrorAction Stop
    $h = @(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dv = @(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $cp = @(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oc = @(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $sw = @(Get-VMNetworkAdapter -VM $old -ErrorAction Stop |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) })
    $guestAdapters = @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop)
    if ($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$v.State -ne 'Running' -or $guestAdapters.Count -ne 0 -or
        $h.Count -ne 1 -or
        -not [string]::Equals([string]$h[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $disk -PathType Leaf) -or
        $dv.Count -ne 1 -or
        -not [string]::IsNullOrWhiteSpace([string]$dv[0].Path) -or
        $cp.Count -ne 1 -or [string]$cp[0].Id -ne $baselineCheckpointId -or
        $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
        [string]$old.State -ne 'Off' -or
        $oc.Count -ne 1 -or [string]$oc[0].Id -ne $originalCheckpointId -or
        $sw.Count -ne 0) {
        throw 'A750P0G3_ABORT_HOST_VM_ISOLATION'
    }
}
function Get-A750P0G3Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

$gh = (Get-Command gh.exe -ErrorAction Stop).Source
Assert-A750P0G3HostGuard
Write-Host 'P0G3_HOST_PREFLIGHT_PASSED=True'
Write-Host ('P0G3_RUN_TAG=' + $runTag)
if (Test-Path -LiteralPath $hostStage) { throw 'A750P0G3_ABORT_HOST_STAGE_ALREADY_EXISTS' }
New-Item -ItemType Directory -Path $hostStage -ErrorAction Stop | Out-Null

$api = 'repos/' + $repo + '/contents/' + $observerPath + '?ref=' + $observerRef
$raw = @(& $gh api $api)
if ($LASTEXITCODE -ne 0 -or $raw.Count -eq 0) { throw 'A750P0G3_ABORT_GITHUB_FETCH' }
$j = [string]::Join([Environment]::NewLine,[string[]]$raw) | ConvertFrom-Json -ErrorAction Stop
if ($j.type -cne 'file' -or $j.encoding -cne 'base64' -or
    [string]$j.sha -cne $expectedObserverBlob -or [int]$j.size -ne $expectedObserverBytes) {
    throw 'A750P0G3_ABORT_GITHUB_BLOB'
}
$bytes = [Convert]::FromBase64String([string]$j.content)
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }
if ($digest -cne $expectedObserverSha256) { throw 'A750P0G3_ABORT_OBSERVER_SHA256' }
$hostObserver = Join-Path $hostStage 'A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1'
[IO.File]::WriteAllBytes($hostObserver,$bytes)
if ((Get-A750P0G3Sha256 $hostObserver) -cne $expectedObserverSha256) {
    throw 'A750P0G3_ABORT_STAGED_OBSERVER_HASH'
}
Write-Host ('P0G3_OBSERVER_SOURCE_SHA256=' + $digest)
Write-Host ('P0G3_OBSERVER_SOURCE_BYTES=' + $bytes.Length)

$session = $null
$job = $null
$credential = $null
$primaryError = $null
$guestAccessed = $false
$sessionClosed = $true
$finalGuestGuardPassed = $false
$finalGuestGuardError = $null
$finalHostGuardPassed = $false
$finalHostGuardError = $null
$observerLines = @()
try {
    $credential = Get-Credential -Message 'Disposable offline Guest local administrator (read-only existing Security WFP audit check)'
    if ($null -eq $credential) { throw 'A750P0G3_ABORT_CREDENTIAL_CANCELLED' }
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $guestAccessed = $true
    $guest = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        [pscustomobject]@{
            ComputerName=$env:COMPUTERNAME
            Build=[Environment]::OSVersion.Version.Build
            PhysicalNICs=$physical.Count
            IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            TimeZone=[TimeZoneInfo]::Local.Id
            Utc=[DateTime]::UtcNow.ToString('o')
        }
    }
    if ($guest.ComputerName -cne 'DESKTOP-PKUS0NG' -or [int]$guest.Build -ne 26300 -or
        [int]$guest.PhysicalNICs -ne 0 -or -not [bool]$guest.IsAdministrator -or
        $guest.TimeZone -cne 'China Standard Time') {
        throw 'A750P0G3_ABORT_GUEST_IDENTITY_OR_ISOLATION'
    }
    Write-Host ('P0G3_GUEST_UTC=' + $guest.Utc)
    Write-Host ('P0G3_GUEST_PHYSICAL_NICS=' + $guest.PhysicalNICs)

    $sourceText = [IO.File]::ReadAllText($hostObserver)
    $job = Invoke-Command -Session $session -AsJob -ArgumentList $sourceText -ErrorAction Stop -ScriptBlock {
        param([string]$SourceText)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $observer = [scriptblock]::Create($SourceText)
        & $observer
    }
    $completed = Wait-Job -Job $job -Timeout $hostBudgetSeconds
    if ($null -eq $completed) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        if ($null -eq (Wait-Job -Job $job -Timeout 3)) {
            throw 'A750P0G3_ABORT_HOST_TIMEOUT_REMOTE_JOB_NOT_STOPPED'
        }
        throw 'A750P0G3_ABORT_HOST_TIMEOUT'
    }
    $received = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($received.Count -lt 1) { throw 'A750P0G3_ABORT_EMPTY_OBSERVER_OUTPUT' }
    $allowed = @(
        'P0G3_CLASSIFICATION','P0G3_REASON','P0G3_FAILURE_STAGE','P0G3_QUERY_ERROR_CODE',
        'P0G3_ERROR_KIND','P0G3_ERROR_PARAMETER','P0G3_FAILURE_SOURCE_LINE',
        'P0G3_AUDITPOL_COLUMN_COUNT','P0G3_AUDITPOL_DATA_ROWS',
        'P0G3_AUDITPOL_HEADER_DELIMITER','P0G3_AUDITPOL_DATA_DELIMITER',
        'P0G3_AUDITPOL_FIRST_DATA_COLUMNS','P0G3_AUDITPOL_HEADER_LENGTH',
        'P0G3_AUDITPOL_FIRST_DATA_LENGTH','P0G3_AUDITPOL_HEADER_HAS_NUL',
        'P0G3_AUDITPOL_DATA_HAS_NUL','P0G3_AUDITPOL_FIRST_DATA_HAS_GUID',
        'P0G3_SECURITY_LOG_METADATA_READ','P0G3_EVENT_QUERY_COMPLETED',
        'P0G3_WINDOW_SECONDS','P0G3_WINDOW_START_UTC','P0G3_WINDOW_END_UTC',
        'P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT','P0G3_SECURITY_LOG_ENABLED',
        'P0G3_SECURITY_LOG_RECORD_COUNT','P0G3_EVENTS_ENUMERATED','P0G3_EVENT_5152_COUNT',
        'P0G3_EVENT_5153_COUNT','P0G3_EVENT_5156_COUNT','P0G3_EVENT_5157_COUNT',
        'P0G3_COMPLETE_TYPED_EVENTS','P0G3_DROP_EVENTS_WITH_NONZERO_FILTER_AND_LAYER',
        'P0G3_DROP_EVENTS_WITH_FILTER_ORIGIN','P0G3_DROP_EVENTS_WITH_INTERFACE_INDEX','P0G3_DROP_EVENTS_WITH_ORIGIN_AND_IDS',
        'P0G3_MALFORMED_OR_INCOMPLETE_EVENTS','P0G3_ENUMERATION_TRUNCATED',
        'P0G3_RAW_EVENT_FIELDS_EXPORTED','P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES','P0G3_NETWORK_PROBES',
        'P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )
    foreach ($item in $received) {
        $line = [string]$item
        if ($line -notmatch '^([A-Z0-9_]+)=([A-Za-z0-9_.:+-]+)$' -or $allowed -cnotcontains $matches[1]) {
            throw 'A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE'
        }
        $observerLines += $line
    }
    $map = @{}
    foreach ($line in $observerLines) {
        $pair = $line -split '=',2
        if ($map.ContainsKey($pair[0])) { throw 'A750P0G3_ABORT_DUPLICATE_OUTPUT_KEY' }
        $map[$pair[0]] = $pair[1]
    }
    foreach ($key in @('P0G3_CLASSIFICATION','P0G3_REASON','P0G3_FAILURE_STAGE','P0G3_QUERY_ERROR_CODE',
        'P0G3_ERROR_KIND','P0G3_ERROR_PARAMETER','P0G3_FAILURE_SOURCE_LINE',
        'P0G3_AUDITPOL_COLUMN_COUNT','P0G3_AUDITPOL_DATA_ROWS',
        'P0G3_AUDITPOL_HEADER_DELIMITER','P0G3_AUDITPOL_DATA_DELIMITER',
        'P0G3_AUDITPOL_FIRST_DATA_COLUMNS','P0G3_AUDITPOL_HEADER_LENGTH',
        'P0G3_AUDITPOL_FIRST_DATA_LENGTH','P0G3_AUDITPOL_HEADER_HAS_NUL',
        'P0G3_AUDITPOL_DATA_HAS_NUL','P0G3_AUDITPOL_FIRST_DATA_HAS_GUID',
        'P0G3_SECURITY_LOG_METADATA_READ','P0G3_EVENT_QUERY_COMPLETED','P0G3_SECURITY_LOG_ENABLED','P0G3_SECURITY_LOG_RECORD_COUNT',
        'P0G3_EVENTS_ENUMERATED','P0G3_COMPLETE_TYPED_EVENTS','P0G3_ENUMERATION_TRUNCATED',
        'P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES','P0G3_NETWORK_PROBES',
        'P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED')) {
        if (-not $map.ContainsKey($key)) { throw ('A750P0G3_ABORT_REQUIRED_OUTPUT_' + $key) }
    }
    if ($map['P0G3_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_AUDIT_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G3_ABORT_CLASSIFICATION_INVALID'
    }
    # Only values from an actually completed Security-event read can be interpreted as counts.
    if ($map['P0G3_AUDITPOL_HEADER_DELIMITER'] -cnotin @('UNKNOWN','NONE','COMMA','SEMICOLON','TAB','FULLWIDTH_COMMA') -or
        $map['P0G3_AUDITPOL_DATA_DELIMITER'] -cnotin @('UNKNOWN','NONE','COMMA','SEMICOLON','TAB','FULLWIDTH_COMMA') -or
        $map['P0G3_AUDITPOL_FIRST_DATA_COLUMNS'] -cnotmatch '^(UNKNOWN|[0-9]{1,3})$' -or
        $map['P0G3_AUDITPOL_HEADER_LENGTH'] -cnotmatch '^(UNKNOWN|[0-9]{1,5})$' -or
        $map['P0G3_AUDITPOL_FIRST_DATA_LENGTH'] -cnotmatch '^(UNKNOWN|[0-9]{1,5})$' -or
        $map['P0G3_AUDITPOL_HEADER_HAS_NUL'] -cnotin @('UNKNOWN','true','false') -or
        $map['P0G3_AUDITPOL_DATA_HAS_NUL'] -cnotin @('UNKNOWN','true','false') -or
        $map['P0G3_AUDITPOL_FIRST_DATA_HAS_GUID'] -cnotin @('UNKNOWN','true','false') -or
        $map['P0G3_AUDITPOL_COLUMN_COUNT'] -cnotmatch '^(UNKNOWN|[0-9]{1,3})$' -or
        $map['P0G3_AUDITPOL_DATA_ROWS'] -cnotmatch '^(UNKNOWN|[0-9]{1,2})$' -or
        $map['P0G3_ERROR_PARAMETER'] -cnotin @('NONE','OTHER','LINES','GUID','INPUT_OBJECT','PATH','LITERAL_PATH') -or
        $map['P0G3_ERROR_KIND'] -cnotin @('NONE','OTHER','PARAMETER_BINDING','METHOD_INVOCATION',
          'METHOD_RESOLUTION','MISSING_PROPERTY','COMMAND_NOT_FOUND','ACCESS_DENIED','RUNTIME','INVALID_OPERATION') -or
        $map['P0G3_FAILURE_SOURCE_LINE'] -cnotmatch '^[0-9]{1,5}$' -or
        $map['P0G3_SECURITY_LOG_METADATA_READ'] -cnotin @('true','false') -or
        $map['P0G3_EVENT_QUERY_COMPLETED'] -cnotin @('true','false') -or
        $map['P0G3_SECURITY_LOG_ENABLED'] -cnotin @('true','false','UNKNOWN') -or
        $map['P0G3_SECURITY_LOG_RECORD_COUNT'] -cnotmatch '^(UNKNOWN|[0-9]+)$' -or
        $map['P0G3_EVENTS_ENUMERATED'] -cnotmatch '^[0-9]+$' -or
        $map['P0G3_COMPLETE_TYPED_EVENTS'] -cnotmatch '^[0-9]+$' -or
        $map['P0G3_ENUMERATION_TRUNCATED'] -cnotin @('true','false')) {
        throw 'A750P0G3_ABORT_RESULT_SCALAR_INVALID'
    }
    $eventTotal = [long]$map['P0G3_EVENTS_ENUMERATED']
    $typedTotal = [long]$map['P0G3_COMPLETE_TYPED_EVENTS']
    if ($typedTotal -gt $eventTotal -or
        ($map['P0G3_SECURITY_LOG_METADATA_READ'] -ceq 'false' -and
          ($map['P0G3_SECURITY_LOG_ENABLED'] -cne 'UNKNOWN' -or $map['P0G3_SECURITY_LOG_RECORD_COUNT'] -cne 'UNKNOWN')) -or
        ($map['P0G3_EVENT_QUERY_COMPLETED'] -ceq 'false' -and $eventTotal -ne 0) -or
        ($map['P0G3_CLASSIFICATION'] -ceq 'AVAILABLE_FOR_FUTURE_CASE_REVIEW' -and
          ($typedTotal -eq 0 -or $map['P0G3_EVENT_QUERY_COMPLETED'] -cne 'true')) -or
        ($map['P0G3_CLASSIFICATION'] -ceq 'NO_USABLE_EXISTING_AUDIT_EVENTS' -and
          ($typedTotal -ne 0 -or $map['P0G3_EVENT_QUERY_COMPLETED'] -cne 'true')) -or
        ($map['P0G3_REASON'] -ceq 'READ_ONLY_QUERY_FAILED' -and
          ($map['P0G3_FAILURE_STAGE'] -ceq 'NONE' -or $map['P0G3_QUERY_ERROR_CODE'] -ceq 'NONE' -or
            $map['P0G3_ERROR_KIND'] -ceq 'NONE' -or $map['P0G3_ERROR_PARAMETER'] -ceq 'NONE' -or $map['P0G3_CLASSIFICATION'] -cne 'UNAVAILABLE_OR_INCONCLUSIVE')) -or
        ($map['P0G3_REASON'] -cne 'READ_ONLY_QUERY_FAILED' -and
          ($map['P0G3_QUERY_ERROR_CODE'] -cne 'NONE' -or $map['P0G3_ERROR_KIND'] -cne 'NONE' -or
            $map['P0G3_ERROR_PARAMETER'] -cne 'NONE' -or
            $map['P0G3_FAILURE_SOURCE_LINE'] -cne '0'))) {
        throw 'A750P0G3_ABORT_RESULT_CONTRADICTION'
    }
    if ($map['P0G3_AUDIT_POLICY_CHANGED'] -cne 'false' -or $map['P0G3_SECURITY_LOG_WRITES'] -cne '0' -or
        $map['P0G3_WFP_POLICY_WRITES'] -cne '0' -or $map['P0G3_WFP_OPTION_WRITES'] -cne '0' -or
        $map['P0G3_NETWORK_PROBES'] -cne '0' -or $map['P0G3_RAW_EVENT_FIELDS_EXPORTED'] -cne 'false' -or
        $map['P0G3_ATTRIBUTION_PROVED'] -cne 'false' -or
        $map['P0G3_COMPLETED'] -cne 'true') {
        throw 'A750P0G3_ABORT_SAFETY_MARKER_MISMATCH'
    }
} catch {
    $primaryError = $_.Exception.Message
} finally {
    if ($null -ne $job) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $session) {
        try { Remove-PSSession -Session $session -ErrorAction Stop }
        catch {
            $sessionClosed = $false
            if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
        }
    }
    if ($guestAccessed -and $null -ne $credential) {
        $finalSession = $null
        try {
            $finalSession = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
            $finalGuest = Invoke-Command -Session $finalSession -ErrorAction Stop -ScriptBlock {
                $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
                $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                $principal = New-Object Security.Principal.WindowsPrincipal($identity)
                [pscustomobject]@{
                    ComputerName=$env:COMPUTERNAME
                    Build=[Environment]::OSVersion.Version.Build
                    PhysicalNICs=$physical.Count
                    IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                    TimeZone=[TimeZoneInfo]::Local.Id
                }
            }
            if ($finalGuest.ComputerName -cne 'DESKTOP-PKUS0NG' -or [int]$finalGuest.Build -ne 26300 -or
                [int]$finalGuest.PhysicalNICs -ne 0 -or -not [bool]$finalGuest.IsAdministrator -or
                $finalGuest.TimeZone -cne 'China Standard Time') {
                throw 'A750P0G3_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardError = $_.Exception.Message
            if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_FINAL_GUEST_GUARD' }
        } finally {
            if ($null -ne $finalSession) {
                try { Remove-PSSession -Session $finalSession -ErrorAction Stop }
                catch {
                    $finalGuestGuardPassed = $false
                    $finalGuestGuardError = 'A750P0G3_ABORT_FINAL_GUEST_SESSION_CLOSE'
                    if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_FINAL_GUEST_SESSION_CLOSE' }
                }
            }
        }
    } else {
        $finalGuestGuardPassed = $true
    }
    try { Assert-A750P0G3HostGuard; $finalHostGuardPassed = $true }
    catch {
        $finalHostGuardError = $_.Exception.Message
        if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_FINAL_HOST_GUARD' }
    }
}
if (-not $sessionClosed) { throw 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
if (-not $finalGuestGuardPassed) { throw ('A750P0G3_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError) }
if (-not $finalHostGuardPassed) { throw ('A750P0G3_ABORT_FINAL_HOST_GUARD: ' + [string]$finalHostGuardError) }
if ($primaryError) {
    if ($primaryError -eq 'A750P0G3_ABORT_HOST_TIMEOUT') {
        Write-Host 'P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G3_REASON=HOST_TIMEOUT'
    }
    throw $primaryError
}
if ($observerLines.Count -eq 0) { throw 'A750P0G3_ABORT_NO_OBSERVER_RESULT' }
foreach ($line in $observerLines) { Write-Host $line }
Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G3_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G3_PRODUCTION_NO_GO=True'
