# Claude Network Guard - HOST scope inventory, READ ONLY.
# Windows PowerShell 5.1+. No admin elevation requested.
# No WFP calls, service changes, firewall changes, network requests,
# registry writes, file writes, subprocess launch or Hyper-V changes.
# Emits observations only. Never reports "PROTECTED" or "SAFE".
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

$system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
if ($system.Manufacturer -eq 'Microsoft Corporation' -and
    $system.Model -eq 'Virtual Machine') {
    throw 'HOST_ONLY: do not run this inventory inside the Hyper-V lab guest.'
}

Write-Host '===== CNG HOST SCOPE INVENTORY - READ ONLY ====='
Write-Host 'Scope: running process names, PID/parent PID, redacted paths and TCP 7898 listener.'
Write-Host 'No changes will be made. This is NOT proof that any process is protected.'
Write-Host ('Timestamp UTC: ' + [DateTime]::UtcNow.ToString('o'))

# Deliberately do not request CommandLine, environmental variables, credentials,
# remote IP addresses, process memory, proxy configuration files or tokens.
$all = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,ExecutablePath -ErrorAction Stop)
$parentNames = @{}
foreach ($proc in $all) {
    $parentNames[[string]$proc.ProcessId] = $proc.Name
}
$protectedCandidatePattern = '(?i)(claude|anthropic|cowork|clash|mihomo|codex|chatgpt)'
$helperReviewPattern = '(?i)^(code|node|nodejs|git|python|pythonw|wsl|wslhost|bash|ssh)\.exe$'

# Names are only a discovery heuristic, not trusted identity or policy scope.
$candidates = @(
    $all | Where-Object {
        ($_.Name -match $protectedCandidatePattern) -or
        ($_.Name -match $helperReviewPattern)
    }
)

function Hide-UserPath([string]$path) {
    if ([string]::IsNullOrWhiteSpace($path)) { return '[path inaccessible]' }
    $homeDir = $env:USERPROFILE.TrimEnd('\')
    if ($path.StartsWith($homeDir, [StringComparison]::OrdinalIgnoreCase)) {
        return '%USERPROFILE%' + $path.Substring($homeDir.Length)
    }
    # Any other account name is also redacted; local path suffixes remain.
    return [regex]::Replace($path, '(?i)\\Users\\[^\\]+\\', '\Users\[USER]\')
}

Write-Host ('Matched running process snapshots: ' + $candidates.Count)
if ($candidates.Count -eq 0) {
    Write-Host 'NO_CANDIDATE_PROCESS_OBSERVED: relevant applications may be closed.'
} else {
    $rows = @(
        foreach ($proc in ($candidates | Sort-Object Name, ProcessId)) {
            $category = if ($proc.Name -match $protectedCandidatePattern) {
                'APP_CANDIDATE'
            } else {
                'HELPER_REVIEW'
            }
            $parentName = $parentNames[[string]$proc.ParentProcessId]
            if (-not $parentName) { $parentName = '[exited/unavailable]' }
            [pscustomobject]@{
                Category = $category
                Name = $proc.Name
                PID = $proc.ProcessId
                ParentPID = $proc.ParentProcessId
                ParentName = $parentName
                ExePath = Hide-UserPath ([string]$proc.ExecutablePath)
            }
        }
    )
    $rows | Format-Table -AutoSize -Wrap
}

Write-Host '===== LOCAL TCP PROXY PORT 7898 (LISTENER ONLY) ====='
try {
    $listeners = @(
        Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { $_.LocalPort -eq 7898 }
    )
    if ($listeners.Count -eq 0) {
        Write-Host 'NO_TCP_7898_LISTENER_OBSERVED'
    } else {
        foreach ($listener in $listeners) {
            $ownerName = $parentNames[[string]$listener.OwningProcess]
            if (-not $ownerName) { $ownerName = '[unavailable]' }
            Write-Host ('TCP_7898_LISTENER LocalAddress={0} OwnerPID={1} OwnerName={2}' -f
                $listener.LocalAddress, $listener.OwningProcess, $ownerName)
        }
    }
} catch {
    Write-Host ('TCP_LISTENER_QUERY_FAILED: ' + $_.Exception.GetType().Name)
}

# Package identity is recorded only if locally queryable. Never list all apps.
Write-Host '===== CLAUDE / ANTHROPIC PACKAGE CANDIDATES ====='
try {
    $packages = @(
        Get-AppxPackage -ErrorAction Stop |
        Where-Object {
            $_.Name -match '(?i)(claude|anthropic)' -or
            $_.PackageFamilyName -match '(?i)(claude|anthropic)'
        }
    )
    if ($packages.Count -eq 0) {
        Write-Host 'NO_MATCHING_APPX_PACKAGE_OBSERVED'
    } else {
        foreach ($pkg in $packages) {
            Write-Host ('APPX_CANDIDATE Name={0} Version={1} Family={2}' -f
                $pkg.Name, $pkg.Version, $pkg.PackageFamilyName)
        }
    }
} catch {
    Write-Host ('PACKAGE_QUERY_FAILED: ' + $_.Exception.GetType().Name)
}

Write-Host 'CNG_HOST_READONLY_INVENTORY_COMPLETE'
Write-Host 'Process names do not prove identity; paths can change after an update.'
Write-Host 'Review/redact output before sharing. Never treat missing entries as protected.'
