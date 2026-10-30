# A750 P0G3 HOST launcher — read-only existing Security-log WFP audit availability.
# This launcher only queries existing audit policy and Security events.
# It does not enable audit policy, alter Security log settings, change WFP, or generate traffic.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop

$repo = 'KleeCat/claude-network-guard'
$observerRef = 'fa608e7b28d2cc2adc44f777ac1ba8f1faa1daba'
$observerPath = 'claude-network-guard-v3.1.4/wfp_lab/A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1'
$expectedObserverBlob = '4290f3ddffdba6e23cbfe86551383fd61d37e780'
$expectedObserverBytes = 8426
$expectedObserverSha256 = 'PENDING_P0G3_OBSERVER_SHA256'
$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baselineCheckpointId = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalCheckpointId = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$runTag = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$hostStage = Join-Path 'D:\VSBT22' ('A750P0G3-SecurityAudit-' + $runTag)
$hostBudgetSeconds = 45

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
        [string]$v.State -ne 'Running' -or
        $guestAdapters.Count -ne 0 -or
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

function Get-A750P0G3Sha256 {
    param([Parameter(Mandatory=$true)][string]$Path)
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

$gh = (Get-Command gh.exe -ErrorAction Stop).Source
Assert-A750P0G3HostGuard
Write-Host 'P0G3_HOST_PREFLIGHT_PASSED=True'
Write-Host ('P0G3_RUN_TAG=' + $runTag)

if (Test-Path -LiteralPath $hostStage) {
    throw 'A750P0G3_ABORT_HOST_STAGE_ALREADY_EXISTS'
}
New-Item -ItemType Directory -Path $hostStage -ErrorAction Stop | Out-Null
$raw = @(& $gh api ("repos/" + $repo + "/contents/" + $observerPath + "?ref=" + $observerRef))
if ($LASTEXITCODE -ne 0 -or $raw.Count -eq 0) {
    throw 'A750P0G3_ABORT_GITHUB_FETCH'
}
$j = [string]::Join([Environment]::NewLine,[string[]]$raw) | ConvertFrom-Json -ErrorAction Stop
if ($j.type -cne 'file' -or $j.encoding -cne 'base64' -or
    [string]$j.sha -cne $expectedObserverBlob -or [int]$j.size -ne $expectedObserverBytes) {
    throw 'A750P0G3_ABORT_GITHUB_BLOB'
}
$bytes = [Convert]::FromBase64String([string]$j.content)
$observerSha = [Security.Cryptography.SHA256]::Create()
try {
    $observerDigest = [BitConverter]::ToString($observerSha.ComputeHash($bytes)).Replace('-','')
} finally {
    $observerSha.Dispose()
}
if ($observerDigest -cne $expectedObserverSha256) {
    throw 'A750P0G3_ABORT_OBSERVER_SHA256'
}
$hostObserver = Join-Path $hostStage 'A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1'
[IO.File]::WriteAllBytes($hostObserver,$bytes)
if ((Get-A750P0G3Sha256 -Path $hostObserver) -cne $expectedObserverSha256) {
    throw 'A750P0G3_ABORT_STAGED_OBSERVER_HASH'
}
Write-Host ('P0G3_OBSERVER_SOURCE_SHA256=' + $observerDigest)
Write-Host ('P0G3_OBSERVER_SOURCE_BYTES=' + $bytes.Length)

$session = $null
$job = $null
$credential = $null
$primaryError = $null
$sessionClosed = $true
$finalGuestGuardPassed = $false
$finalGuestGuardError = $null
$guestAccessed = $false
$finalHostGuardPassed = $false
$finalHostGuardError = $null
$observerLines = @()
try {
    $credential = Get-Credential -Message 'Disposable offline Guest local administrator (read-only existing Security WFP audit check)'
    if ($null -eq $credential) {
        throw 'A750P0G3_ABORT_CREDENTIAL_CANCELLED'
    }
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $guestAccessed = $true
    $guestInfo = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            Build = [Environment]::OSVersion.Version.Build
            PhysicalNICs = $physical.Count
            IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            TimeZone = [TimeZoneInfo]::Local.Id
            Utc = [DateTime]::UtcNow.ToString('o')
        }
    }
    if ($guestInfo.ComputerName -cne 'DESKTOP-PKUS0NG' -or
        [int]$guestInfo.Build -ne 26300 -or
        [int]$guestInfo.PhysicalNICs -ne 0 -or
        -not [bool]$guestInfo.IsAdministrator -or
        $guestInfo.TimeZone -cne 'China Standard Time') {
        throw 'A750P0G3_ABORT_GUEST_IDENTITY_OR_ISOLATION'
    }
    Write-Host ('P0G3_GUEST_UTC=' + $guestInfo.Utc)
    Write-Host ('P0G3_GUEST_TIMEZONE=' + $guestInfo.TimeZone)
    Write-Host ('P0G3_GUEST_PHYSICAL_NICS=' + $guestInfo.PhysicalNICs)

    $observerText = [IO.File]::ReadAllText($hostObserver)
    $job = Invoke-Command -Session $session -AsJob -ArgumentList $observerText -ErrorAction Stop -ScriptBlock {
        param([string]$SourceText)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $observer = [scriptblock]::Create($SourceText)
        & $observer
    }
    $completed = Wait-Job -Job $job -Timeout $hostBudgetSeconds
    if ($null -eq $completed) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        $stopped = Wait-Job -Job $job -Timeout 3
        if ($null -eq $stopped) {
            throw 'A750P0G3_ABORT_HOST_TIMEOUT_REMOTE_JOB_NOT_STOPPED'
        }
        throw 'A750P0G3_ABORT_HOST_TIMEOUT'
    }
    $received = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($received.Count -lt 1) {
        throw 'A750P0G3_ABORT_EMPTY_OBSERVER_OUTPUT'
    }
    $allowedKeys = @(
        'P0G3_CLASSIFICATION','P0G3_REASON','P0G3_WINDOW_SECONDS',
        'P0G3_WINDOW_START_UTC','P0G3_WINDOW_END_UTC',
        'P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT',
        'P0G3_SECURITY_LOG_ENABLED','P0G3_SECURITY_LOG_RECORD_COUNT',
        'P0G3_EVENTS_ENUMERATED','P0G3_EVENT_5152_COUNT','P0G3_EVENT_5153_COUNT',
        'P0G3_EVENT_5156_COUNT','P0G3_EVENT_5157_COUNT',
        'P0G3_COMPLETE_TYPED_EVENTS','P0G3_DROP_EVENTS_WITH_NONZERO_FILTER_AND_LAYER',
        'P0G3_MALFORMED_OR_INCOMPLETE_EVENTS','P0G3_ENUMERATION_TRUNCATED',
        'P0G3_RAW_EVENT_FIELDS_EXPORTED','P0G3_AUDIT_POLICY_CHANGED',
        'P0G3_SECURITY_LOG_WRITES','P0G3_WFP_POLICY_WRITES',
        'P0G3_WFP_OPTION_WRITES','P0G3_NETWORK_PROBES',
        'P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )
    foreach ($lineObject in $received) {
        $line = [string]$lineObject
        if ($line -match '^([A-Z0-9_]+)=([A-Za-z0-9_.:+-]+)
            $observerLines += $line
        } else {
            throw 'A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE'
        }
    }
    $map = @{}
    foreach ($line in $observerLines) {
        $pair = $line -split '=',2
        if ($map.ContainsKey($pair[0])) {
            throw 'A750P0G3_ABORT_DUPLICATE_OUTPUT_KEY'
        }
        $map[$pair[0]] = $pair[1]
    }
    foreach ($required in @(
        'P0G3_CLASSIFICATION','P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT',
        'P0G3_SECURITY_LOG_ENABLED','P0G3_EVENTS_ENUMERATED',
        'P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES',
        'P0G3_NETWORK_PROBES','P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )) {
        if (-not $map.ContainsKey($required)) {
            throw ('A750P0G3_ABORT_REQUIRED_OUTPUT_MISSING_' + $required)
        }
    }
    if ($map['P0G3_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_AUDIT_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G3_ABORT_CLASSIFICATION_INVALID'
    }
    if ($map['P0G3_AUDIT_POLICY_CHANGED'] -cne 'false' -or
        $map['P0G3_SECURITY_LOG_WRITES'] -cne '0' -or
        $map['P0G3_WFP_POLICY_WRITES'] -cne '0' -or
        $map['P0G3_WFP_OPTION_WRITES'] -cne '0' -or
        $map['P0G3_NETWORK_PROBES'] -cne '0' -or
        $map['P0G3_ATTRIBUTION_PROVED'] -cne 'false' -or
        $map['P0G3_COMPLETED'] -cne 'true') {
        throw 'A750P0G3_ABORT_SAFETY_MARKER_MISMATCH'
    }
}
catch {
    $primaryError = $_.Exception.Message
}
finally {
    if ($null -ne $job) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $session) {
        try {
            Remove-PSSession -Session $session -ErrorAction Stop
            $sessionClosed = $true
        } catch {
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
                [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Build = [Environment]::OSVersion.Version.Build
                    PhysicalNICs = $physical.Count
                    TimeZone = [TimeZoneInfo]::Local.Id
                }
            }
            if ($finalGuest.ComputerName -cne 'DESKTOP-PKUS0NG' -or
                [int]$finalGuest.Build -ne 26300 -or
                [int]$finalGuest.PhysicalNICs -ne 0 -or
                $finalGuest.TimeZone -cne 'China Standard Time') {
                throw 'A750P0G3_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardPassed = $false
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
    try {
        Assert-A750P0G3HostGuard
        $finalHostGuardPassed = $true
    } catch {
        $finalHostGuardPassed = $false
        $finalHostGuardError = $_.Exception.Message
    }
}

if (-not $sessionClosed) { throw 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
if (-not $finalGuestGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError)
}
if (-not $finalHostGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_HOST_GUARD: ' + [string]$finalHostGuardError)
}
if ($primaryError) {
    if ($primaryError -eq 'A750P0G3_ABORT_HOST_TIMEOUT') {
        Write-Host 'P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G3_REASON=HOST_TIMEOUT'
        Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
    }
    throw $primaryError
}
if ($observerLines.Count -eq 0) {
    throw 'A750P0G3_ABORT_NO_OBSERVER_RESULT'
}
foreach ($line in $observerLines) { Write-Host $line }
Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G3_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G3_PRODUCTION_NO_GO=True'
 -and $allowedKeys -ccontains $matches[1]) {
            $observerLines += $line
        } else {
            throw 'A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE'
        }
    }
    $map = @{}
    foreach ($line in $observerLines) {
        $pair = $line -split '=',2
        if ($map.ContainsKey($pair[0])) {
            throw 'A750P0G3_ABORT_DUPLICATE_OUTPUT_KEY'
        }
        $map[$pair[0]] = $pair[1]
    }
    foreach ($required in @(
        'P0G3_CLASSIFICATION','P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT',
        'P0G3_SECURITY_LOG_ENABLED','P0G3_EVENTS_ENUMERATED',
        'P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES',
        'P0G3_NETWORK_PROBES','P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )) {
        if (-not $map.ContainsKey($required)) {
            throw ('A750P0G3_ABORT_REQUIRED_OUTPUT_MISSING_' + $required)
        }
    }
    if ($map['P0G3_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_AUDIT_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G3_ABORT_CLASSIFICATION_INVALID'
    }
    if ($map['P0G3_AUDIT_POLICY_CHANGED'] -cne 'false' -or
        $map['P0G3_SECURITY_LOG_WRITES'] -cne '0' -or
        $map['P0G3_WFP_POLICY_WRITES'] -cne '0' -or
        $map['P0G3_WFP_OPTION_WRITES'] -cne '0' -or
        $map['P0G3_NETWORK_PROBES'] -cne '0' -or
        $map['P0G3_ATTRIBUTION_PROVED'] -cne 'false' -or
        $map['P0G3_COMPLETED'] -cne 'true') {
        throw 'A750P0G3_ABORT_SAFETY_MARKER_MISMATCH'
    }
}
catch {
    $primaryError = $_.Exception.Message
}
finally {
    if ($null -ne $job) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $session) {
        try {
            Remove-PSSession -Session $session -ErrorAction Stop
            $sessionClosed = $true
        } catch {
            $sessionClosed = $false
            if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
        }
    }
    if ($null -ne $credential) {
        $finalSession = $null
        try {
            $finalSession = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
            $finalGuest = Invoke-Command -Session $finalSession -ErrorAction Stop -ScriptBlock {
                $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
                [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Build = [Environment]::OSVersion.Version.Build
                    PhysicalNICs = $physical.Count
                    TimeZone = [TimeZoneInfo]::Local.Id
                }
            }
            if ($finalGuest.ComputerName -cne 'DESKTOP-PKUS0NG' -or
                [int]$finalGuest.Build -ne 26300 -or
                [int]$finalGuest.PhysicalNICs -ne 0 -or
                $finalGuest.TimeZone -cne 'China Standard Time') {
                throw 'A750P0G3_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardPassed = $false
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
    }
    try {
        Assert-A750P0G3HostGuard
        $finalHostGuardPassed = $true
    } catch {
        $finalHostGuardPassed = $false
        $finalHostGuardError = $_.Exception.Message
    }
}

if (-not $sessionClosed) { throw 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
if (-not $finalGuestGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError)
}
if (-not $finalHostGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_HOST_GUARD: ' + [string]$finalHostGuardError)
}
if ($primaryError) {
    if ($primaryError -eq 'A750P0G3_ABORT_HOST_TIMEOUT') {
        Write-Host 'P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G3_REASON=HOST_TIMEOUT'
        Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
    }
    throw $primaryError
}
if ($observerLines.Count -eq 0) {
    throw 'A750P0G3_ABORT_NO_OBSERVER_RESULT'
}
foreach ($line in $observerLines) { Write-Host $line }
Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G3_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G3_PRODUCTION_NO_GO=True'
 -and $allowedKeys -ccontains $matches[1]) {
            $observerLines += $line
        } else {
            throw 'A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE'
        }
    }
    $map = @{}
    foreach ($line in $observerLines) {
        $pair = $line -split '=',2
        if ($map.ContainsKey($pair[0])) {
            throw 'A750P0G3_ABORT_DUPLICATE_OUTPUT_KEY'
        }
        $map[$pair[0]] = $pair[1]
    }
    foreach ($required in @(
        'P0G3_CLASSIFICATION','P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT',
        'P0G3_SECURITY_LOG_ENABLED','P0G3_EVENTS_ENUMERATED',
        'P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES',
        'P0G3_NETWORK_PROBES','P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )) {
        if (-not $map.ContainsKey($required)) {
            throw ('A750P0G3_ABORT_REQUIRED_OUTPUT_MISSING_' + $required)
        }
    }
    if ($map['P0G3_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_AUDIT_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G3_ABORT_CLASSIFICATION_INVALID'
    }
    if ($map['P0G3_AUDIT_POLICY_CHANGED'] -cne 'false' -or
        $map['P0G3_SECURITY_LOG_WRITES'] -cne '0' -or
        $map['P0G3_WFP_POLICY_WRITES'] -cne '0' -or
        $map['P0G3_WFP_OPTION_WRITES'] -cne '0' -or
        $map['P0G3_NETWORK_PROBES'] -cne '0' -or
        $map['P0G3_ATTRIBUTION_PROVED'] -cne 'false' -or
        $map['P0G3_COMPLETED'] -cne 'true') {
        throw 'A750P0G3_ABORT_SAFETY_MARKER_MISMATCH'
    }
}
catch {
    $primaryError = $_.Exception.Message
}
finally {
    if ($null -ne $job) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $session) {
        try {
            Remove-PSSession -Session $session -ErrorAction Stop
            $sessionClosed = $true
        } catch {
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
                [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Build = [Environment]::OSVersion.Version.Build
                    PhysicalNICs = $physical.Count
                    TimeZone = [TimeZoneInfo]::Local.Id
                }
            }
            if ($finalGuest.ComputerName -cne 'DESKTOP-PKUS0NG' -or
                [int]$finalGuest.Build -ne 26300 -or
                [int]$finalGuest.PhysicalNICs -ne 0 -or
                $finalGuest.TimeZone -cne 'China Standard Time') {
                throw 'A750P0G3_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardPassed = $false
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
    }
    } else {
        $finalGuestGuardPassed = $true
    }
    try {
        Assert-A750P0G3HostGuard
        $finalHostGuardPassed = $true
    } catch {
        $finalHostGuardPassed = $false
        $finalHostGuardError = $_.Exception.Message
    }
}

if (-not $sessionClosed) { throw 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
if (-not $finalGuestGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError)
}
if (-not $finalHostGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_HOST_GUARD: ' + [string]$finalHostGuardError)
}
if ($primaryError) {
    if ($primaryError -eq 'A750P0G3_ABORT_HOST_TIMEOUT') {
        Write-Host 'P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G3_REASON=HOST_TIMEOUT'
        Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
    }
    throw $primaryError
}
if ($observerLines.Count -eq 0) {
    throw 'A750P0G3_ABORT_NO_OBSERVER_RESULT'
}
foreach ($line in $observerLines) { Write-Host $line }
Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G3_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G3_PRODUCTION_NO_GO=True'
 -and $allowedKeys -ccontains $matches[1]) {
            $observerLines += $line
        } else {
            throw 'A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE'
        }
    }
    $map = @{}
    foreach ($line in $observerLines) {
        $pair = $line -split '=',2
        if ($map.ContainsKey($pair[0])) {
            throw 'A750P0G3_ABORT_DUPLICATE_OUTPUT_KEY'
        }
        $map[$pair[0]] = $pair[1]
    }
    foreach ($required in @(
        'P0G3_CLASSIFICATION','P0G3_CONNECTION_AUDIT','P0G3_PACKET_DROP_AUDIT',
        'P0G3_SECURITY_LOG_ENABLED','P0G3_EVENTS_ENUMERATED',
        'P0G3_AUDIT_POLICY_CHANGED','P0G3_SECURITY_LOG_WRITES',
        'P0G3_WFP_POLICY_WRITES','P0G3_WFP_OPTION_WRITES',
        'P0G3_NETWORK_PROBES','P0G3_ATTRIBUTION_PROVED','P0G3_COMPLETED'
    )) {
        if (-not $map.ContainsKey($required)) {
            throw ('A750P0G3_ABORT_REQUIRED_OUTPUT_MISSING_' + $required)
        }
    }
    if ($map['P0G3_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_AUDIT_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G3_ABORT_CLASSIFICATION_INVALID'
    }
    if ($map['P0G3_AUDIT_POLICY_CHANGED'] -cne 'false' -or
        $map['P0G3_SECURITY_LOG_WRITES'] -cne '0' -or
        $map['P0G3_WFP_POLICY_WRITES'] -cne '0' -or
        $map['P0G3_WFP_OPTION_WRITES'] -cne '0' -or
        $map['P0G3_NETWORK_PROBES'] -cne '0' -or
        $map['P0G3_ATTRIBUTION_PROVED'] -cne 'false' -or
        $map['P0G3_COMPLETED'] -cne 'true') {
        throw 'A750P0G3_ABORT_SAFETY_MARKER_MISMATCH'
    }
}
catch {
    $primaryError = $_.Exception.Message
}
finally {
    if ($null -ne $job) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $session) {
        try {
            Remove-PSSession -Session $session -ErrorAction Stop
            $sessionClosed = $true
        } catch {
            $sessionClosed = $false
            if (-not $primaryError) { $primaryError = 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
        }
    }
    if ($null -ne $credential) {
        $finalSession = $null
        try {
            $finalSession = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
            $finalGuest = Invoke-Command -Session $finalSession -ErrorAction Stop -ScriptBlock {
                $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
                [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Build = [Environment]::OSVersion.Version.Build
                    PhysicalNICs = $physical.Count
                    TimeZone = [TimeZoneInfo]::Local.Id
                }
            }
            if ($finalGuest.ComputerName -cne 'DESKTOP-PKUS0NG' -or
                [int]$finalGuest.Build -ne 26300 -or
                [int]$finalGuest.PhysicalNICs -ne 0 -or
                $finalGuest.TimeZone -cne 'China Standard Time') {
                throw 'A750P0G3_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardPassed = $false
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
    }
    try {
        Assert-A750P0G3HostGuard
        $finalHostGuardPassed = $true
    } catch {
        $finalHostGuardPassed = $false
        $finalHostGuardError = $_.Exception.Message
    }
}

if (-not $sessionClosed) { throw 'A750P0G3_ABORT_SESSION_CLOSE_FAILED' }
if (-not $finalGuestGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError)
}
if (-not $finalHostGuardPassed) {
    throw ('A750P0G3_ABORT_FINAL_HOST_GUARD: ' + [string]$finalHostGuardError)
}
if ($primaryError) {
    if ($primaryError -eq 'A750P0G3_ABORT_HOST_TIMEOUT') {
        Write-Host 'P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G3_REASON=HOST_TIMEOUT'
        Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
    }
    throw $primaryError
}
if ($observerLines.Count -eq 0) {
    throw 'A750P0G3_ABORT_NO_OBSERVER_RESULT'
}
foreach ($line in $observerLines) { Write-Host $line }
Write-Host 'P0G3_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G3_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G3_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G3_PRODUCTION_NO_GO=True'
