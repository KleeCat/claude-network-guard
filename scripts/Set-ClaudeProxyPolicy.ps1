[CmdletBinding()]
param(
    [string]$ProxyUrl = 'http://127.0.0.1:7897',
    [switch]$Remove,
    [switch]$Status
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$regPath = 'HKLM:\SOFTWARE\Policies\Claude'
$valueName = 'egressProxyUrl'

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-CurrentPolicy {
    if (-not (Test-Path -LiteralPath $regPath)) {
        return $null
    }
    try {
        $props = Get-ItemProperty -LiteralPath $regPath -Name $valueName -ErrorAction Stop
        return $props.$valueName
    } catch {
        return $null
    }
}

if ($Status) {
    $cur = Get-CurrentPolicy
    if ([string]::IsNullOrEmpty($cur)) {
        Write-Output "[MISSING] HKLM\SOFTWARE\Policies\Claude\$valueName is not set."
        exit 1
    }
    Write-Output "[OK] HKLM\SOFTWARE\Policies\Claude\$valueName = $cur"
    exit 0
}

if (-not (Test-IsAdmin)) {
    throw "Administrator privileges are required to modify HKLM:\SOFTWARE\Policies\Claude. Re-run in an elevated PowerShell."
}

if ($Remove) {
    if (Test-Path -LiteralPath $regPath) {
        $cur = Get-CurrentPolicy
        if ($null -ne $cur) {
            Remove-ItemProperty -LiteralPath $regPath -Name $valueName -ErrorAction Stop
            Write-Output "[OK] Removed HKLM\SOFTWARE\Policies\Claude\$valueName."
        } else {
            Write-Output "[INFO] HKLM\SOFTWARE\Policies\Claude\$valueName is already absent."
        }
    } else {
        Write-Output "[INFO] Registry key HKLM\SOFTWARE\Policies\Claude does not exist."
    }
    exit 0
}

$trimmed = $ProxyUrl.Trim()
$uri = $null
if (-not [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$uri) -or ($uri.Scheme -ne 'http' -and $uri.Scheme -ne 'https')) {
    throw "Invalid ProxyUrl '$ProxyUrl'. Expected http://127.0.0.1:<port>."
}
if ($uri.Host -notin @('127.0.0.1', 'localhost', '::1', '[::1]')) {
    Write-Warning "ProxyUrl host '$($uri.Host)' is not loopback; ensure Fort Firewall rules permit this endpoint."
}

# Preserve existing policy values under HKLM:\SOFTWARE\Policies\Claude (never call New-Item -Force on an existing key)
if (-not (Test-Path -LiteralPath $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}
New-ItemProperty -LiteralPath $regPath -Name $valueName -Value $trimmed -PropertyType String -Force | Out-Null

$verified = Get-CurrentPolicy
if ($verified -ne $trimmed) {
    throw "Verification failed: expected '$trimmed', read back '$verified'."
}
Write-Output "[OK] Set HKLM\SOFTWARE\Policies\Claude\$valueName = $verified"
exit 0
