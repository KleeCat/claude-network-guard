[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$MsixPath,
    [string]$ExpectedSha256 = '',
    [string]$FortDir = 'D:\Apps\FortFirewall',
    [string]$AllowedSshIp = '',
    [switch]$PruneOldVersions,
    [string[]]$PrunePaths = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $MsixPath)) {
    throw "MSIX package not found: '$MsixPath'"
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Administrator privileges are required to stop CoworkVMService and upgrade the MSIX package cleanly."
}

if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
    $actualHash = (Get-FileHash -LiteralPath $MsixPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $wantHash = $ExpectedSha256.Trim().ToLowerInvariant()
    if ($actualHash -ne $wantHash) {
        throw "SHA-256 mismatch for '$MsixPath': expected $wantHash, got $actualHash"
    }
    Write-Output "[OK] MSIX SHA-256 verified: $actualHash"
}

Write-Output "[INFO] Stopping CoworkVMService and Claude processes to avoid 0x80073D02 lock..."
Stop-Service -Name 'CoworkVMService' -Force -ErrorAction SilentlyContinue
Get-Process -Name 'claude', 'cowork-svc' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Output "[INFO] Installing MSIX package: $MsixPath"
Add-AppxPackage -Path $MsixPath -ForceApplicationShutdown -ErrorAction Stop
Write-Output "[OK] MSIX upgrade completed."

$syncScript = Join-Path $PSScriptRoot 'Sync-FortFirewallRules.ps1'
$verifyScript = Join-Path $PSScriptRoot 'Verify-ClaudeAntiDirect.ps1'

& $syncScript -FortDir $FortDir -AllowedSshIp $AllowedSshIp -PruneOldVersions:$PruneOldVersions -PrunePaths $PrunePaths
if ($LASTEXITCODE -ne 0) {
    throw "Sync-FortFirewallRules.ps1 failed with exit code $LASTEXITCODE"
}

& $verifyScript -FortDir $FortDir -AllowedSshIp $AllowedSshIp
if ($LASTEXITCODE -ne 0) {
    throw "Verify-ClaudeAntiDirect.ps1 failed with exit code $LASTEXITCODE"
}

Write-Output "[OK] Claude Desktop MSIX upgrade, firewall sync, and anti-direct verification succeeded."
exit 0
