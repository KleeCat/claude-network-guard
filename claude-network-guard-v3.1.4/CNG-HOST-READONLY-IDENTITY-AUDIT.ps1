# Claude Network Guard: HOST-only Phase A.2 read-only identity audit.
# No WFP, firewall, Hyper-V, service or network configuration changes.
# Never run in CNG-WFP-Lab. No command lines, secrets, remote IPs or file writes.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem -Property Manufacturer,Model
if ($system.Manufacturer -eq 'Microsoft Corporation' -and $system.Model -eq 'Virtual Machine') {
    throw 'HOST_ONLY: do not run this identity audit in the Hyper-V lab guest'
}
Write-Host '===== CNG HOST IDENTITY AUDIT A.2 - READ ONLY ====='
Write-Host ('TimestampUTC=' + [DateTime]::UtcNow.ToString('o'))
Write-Host 'NO_WFP_NO_FIREWALL_NO_SERVICE_OR_HYPERV_CHANGES'
Write-Host 'Observation only. An executable name does NOT establish protection.'

$names = @('claude.exe','cowork-svc.exe','bash.exe','wsl.exe','wslhost.exe',
    'clash-verge.exe','clash-verge-service.exe','verge-mihomo.exe',
    'codex-windows-sandbox-service.exe')
$all = @(Get-CimInstance Win32_Process -Property Name,ProcessId,ParentProcessId,ExecutablePath)
$byPid = @{}
foreach ($p in $all) { $byPid[[string]$p.ProcessId] = $p }
$matched = @($all | Where-Object { $names -contains $_.Name })
Write-Host '===== PROCESS COUNTS ====='
foreach ($name in $names) {
    $set = @($matched | Where-Object { $_.Name -ieq $name })
    $missing = @($set | Where-Object { [string]::IsNullOrWhiteSpace($_.ExecutablePath) })
    Write-Host ('PROCESS Name={0} Count={1} InaccessiblePathCount={2}' -f $name,$set.Count,$missing.Count)
}
Write-Host '===== CHILD LAUNCH RELATIONS (NOT NETWORK ATTRIBUTION) ====='
$helpers = @($matched | Where-Object { $_.Name -in @('bash.exe','wsl.exe','wslhost.exe','cowork-svc.exe') })
foreach ($p in $helpers) {
    $parent = $byPid[[string]$p.ParentProcessId]
    $parentName = if ($parent) { [string]$parent.Name } else { '[unknown/exited]' }
    Write-Host ('PARENT_RELATION Child={0} Parent={1}' -f $p.Name,$parentName)
}
Write-Host 'WSL_LINUX_NETWORK_NOT_INSPECTED'
Write-Host 'WINDOWS_PARENT_PROCESS_DOES_NOT_IMPLY_WSL_NETWORK_POLICY_COVERAGE'

function Redact-Path([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) { return '[path unavailable]' }
    $userProfileRoot = $env:USERPROFILE.TrimEnd('\')
    if ($value.StartsWith($userProfileRoot, [StringComparison]::OrdinalIgnoreCase)) {
        return '%USERPROFILE%' + $value.Substring($userProfileRoot.Length)
    }
    return [regex]::Replace($value, '(?i)\\Users\\[^\\]+\\', '\Users\[USER]\')
}
$files = @{}
function Add-FileCandidate([string]$label,[string]$path,[string]$source) {
    if ([string]::IsNullOrWhiteSpace($path)) { return }
    if (-not [IO.Path]::IsPathRooted($path)) { return }
    if ([IO.Path]::GetExtension($path) -ine '.exe') { return }
    $key = $path.ToLowerInvariant()
    if (-not $script:files.ContainsKey($key)) {
        $script:files[$key] = [pscustomobject]@{Label=$label;Path=$path;Source=$source}
    }
}
foreach ($p in $matched) {
    $name = ([string]$p.Name).ToLowerInvariant()
    $label = switch ($name) {
        'claude.exe' {
            if ($p.ExecutablePath -match '(?i)\\WindowsApps\\Claude_') { 'DESKTOP_MSIX_CANDIDATE' }
            elseif ($p.ExecutablePath -match '(?i)\\claude-code\\') { 'CLAUDE_CODE_CANDIDATE' }
            else { 'OTHER_CLAUDE_CANDIDATE' }
        }
        'cowork-svc.exe' { 'COWORK_SERVICE_CANDIDATE' }
        'verge-mihomo.exe' { 'MIHOMO_EXCLUSION_CANDIDATE' }
        'clash-verge.exe' { 'CLASH_EXCLUSION_CANDIDATE' }
        'clash-verge-service.exe' { 'CLASH_EXCLUSION_CANDIDATE' }
        'codex-windows-sandbox-service.exe' { 'CODEX_EXCLUSION_CANDIDATE' }
        default { '' }
    }
    if ($label) { Add-FileCandidate $label ([string]$p.ExecutablePath) 'PROCESS_PATH' }
}
# Service PathName may include command-line arguments; extract EXE locally,
# never print or retain the unfiltered command line.
function Service-ExeOnly([string]$command) {
    if ([string]::IsNullOrWhiteSpace($command)) { return $null }
    if ($command -match '^\s*"([^"]+?\.exe)"(?:\s|$)') { return $Matches[1] }
    if ($command -match '^\s*(.+?\.exe)(?:\s|$)') { return $Matches[1] }
    return $null
}
Write-Host '===== WINDOWS SERVICE IDENTITY ====='
try {
    $serviceRows = @(Get-CimInstance Win32_Service -Property Name,DisplayName,State,StartMode,StartName,ProcessId,PathName)
    $watchedPid = @($matched | Where-Object { $_.Name -in @('cowork-svc.exe','verge-mihomo.exe','clash-verge-service.exe','codex-windows-sandbox-service.exe') } | ForEach-Object { [uint32]$_.ProcessId })
    $services = @($serviceRows | Where-Object {
        ($_.Name -match '(?i)(cowork|clash|mihomo|verge|codex)') -or
        ($_.DisplayName -match '(?i)(cowork|clash|mihomo|verge|codex)') -or
        ($_.ProcessId -gt 0 -and $watchedPid -contains [uint32]$_.ProcessId)
    })
    Write-Host ('MATCHING_SERVICE_COUNT=' + $services.Count)
    foreach ($svc in $services) {
        $accountType = switch -Regex ([string]$svc.StartName) {
            '^(LocalSystem|NT AUTHORITY\\SYSTEM)$' { 'SYSTEM'; break }
            '^NT AUTHORITY\\LocalService$' { 'LOCAL_SERVICE'; break }
            '^NT AUTHORITY\\NetworkService$' { 'NETWORK_SERVICE'; break }
            default { 'CUSTOM_OR_UNKNOWN_REDACTED' }
        }
        Write-Host ('SERVICE Name={0} State={1} StartMode={2} AccountType={3} Running={4}' -f $svc.Name,$svc.State,$svc.StartMode,$accountType,($svc.ProcessId -gt 0))
        $exe = Service-ExeOnly ([string]$svc.PathName)
        if ([string]::IsNullOrWhiteSpace($exe)) {
            Write-Host ('SERVICE_BINARY_PATH_UNKNOWN Name={0}' -f $svc.Name)
            continue
        }
        if ($svc.Name -match '(?i)cowork' -or $svc.DisplayName -match '(?i)cowork') {
            Add-FileCandidate 'COWORK_SERVICE_CANDIDATE' $exe 'SERVICE_PATH'
        } elseif ($svc.Name -match '(?i)(clash|verge|mihomo)') {
            Add-FileCandidate 'PROXY_SERVICE_EXCLUSION_CANDIDATE' $exe 'SERVICE_PATH'
        } elseif ($svc.Name -match '(?i)codex') {
            Add-FileCandidate 'CODEX_EXCLUSION_CANDIDATE' $exe 'SERVICE_PATH'
        }
    }
} catch {
    Write-Host ('SERVICE_QUERY_UNAVAILABLE=' + $_.Exception.GetType().Name)
}
Write-Host '===== CLAUDE MSIX IDENTITY ====='
try {
    $packages = @(Get-AppxPackage -Name 'Claude' -ErrorAction Stop)
    Write-Host ('CLAUDE_APPX_COUNT=' + $packages.Count)
    foreach ($pkg in $packages) {
        Write-Host ('PACKAGE Name={0} Version={1} Family={2} SignatureKind={3}' -f $pkg.Name,$pkg.Version,$pkg.PackageFamilyName,$pkg.SignatureKind)
    }
} catch {
    Write-Host ('PACKAGE_QUERY_UNAVAILABLE=' + $_.Exception.GetType().Name)
}
Write-Host '===== FILE IDENTITY AND SIGNATURE CHECK ====='
$entries = @($files.Values | Sort-Object Label,Path)
Write-Host ('UNIQUE_EXES=' + $entries.Count)
if ($entries.Count -gt 20) { throw 'Unexpected number of EXE candidates; abort' }
foreach ($entry in $entries) {
    Write-Host ('EXE Label={0} Source={1} Path={2}' -f $entry.Label,$entry.Source,(Redact-Path ([string]$entry.Path)))
    try {
        $item = Get-Item -LiteralPath $entry.Path -ErrorAction Stop
        if ($item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
            Write-Host 'FILE_NOT_REGULAR_OR_REPARSE_POINT'
            continue
        }
        $v = $item.VersionInfo
        Write-Host ('VERSION Company={0} Product={1} FileVersion={2}' -f $v.CompanyName,$v.ProductName,$v.FileVersion)
        if ($item.Length -le 250MB) {
            try {
                $hash = (Get-FileHash -LiteralPath $entry.Path -Algorithm SHA256 -ErrorAction Stop).Hash
                Write-Host ('SHA256=' + $hash)
            } catch {
                Write-Host ('SHA256_UNAVAILABLE=' + $_.Exception.GetType().Name)
            }
        } else { Write-Host 'SHA256_SKIPPED_FILE_GT_250_MIB' }
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $entry.Path -ErrorAction Stop
            $signerName = '[none]'
            if ($signature.SignerCertificate) {
                $signerName = $signature.SignerCertificate.GetNameInfo(
                    [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
                    $false
                )
            }
            Write-Host ('SIGNATURE Status={0} Signer={1}' -f $signature.Status,$signerName)
        } catch {
            Write-Host ('SIGNATURE_UNAVAILABLE=' + $_.Exception.GetType().Name)
        }
    } catch {
        Write-Host ('FILE_UNAVAILABLE=' + $_.Exception.GetType().Name)
    }
}
Write-Host 'PROXY_LISTENER_NOT_PROOF_OF_UPSTREAM_NO_DIRECT'
Write-Host 'SIGNATURE_STATUS_NOT_PROOF_OF_POLICY_ENFORCEMENT'
Write-Host 'CNG_HOST_IDENTITY_AUDIT_COMPLETE'
Write-Host 'Review output for sensitive local paths before sharing.'
