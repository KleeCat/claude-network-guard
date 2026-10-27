# CNG A6.1 HOST-only, passive, privacy-minimized flow snapshot.
# NO file writes, external network calls, WFP writes, firewall, WSL, proxy,
# Claude, service or Hyper-V configuration changes. No admin required.
# Never run this script inside CNG-WFP-Lab or any other Hyper-V VM.
# A single short snapshot cannot prove any flow is safe, blocked, or proxied.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem -Property Manufacturer,Model -ErrorAction Stop
if ($computer.Manufacturer -eq 'Microsoft Corporation' -and $computer.Model -eq 'Virtual Machine') {
    throw 'A61_HOST_ONLY: refusing isolated Hyper-V guest'
}

Write-Host '===== CNG HOST A6.1 PASSIVE FLOW SNAPSHOT (READ ONLY) ====='
Write-Host ('UTC=' + [DateTime]::UtcNow.ToString('o'))
Write-Host 'A61_NO_WFP_FIREWALL_CLAUDE_CLASH_WSL_OR_NETWORK_CHANGES'
Write-Host 'PROCESS_NAME_AND_PATH_PATTERN_ARE_CANDIDATES_NOT_AUTHENTICATED_WFP_APP_ID'
Write-Host 'NO_RAW_IPS_DOMAINS_PIDS_COMMANDLINES_OR_EXECUTABLE_PATHS_IN_OUTPUT'
Write-Host 'NETWORK_SOCKET_OWNERSHIP_NOT_EQUAL_TO_TRUE_PROXY_EGRESS'

function Get-CngCategory([object]$processItem, [hashtable]$byPid) {
    $exeName = [string]$processItem.Name
    $pathText = [string]$processItem.ExecutablePath
    if ($exeName -ieq 'claude.exe') {
        if ($pathText -match '(?i)\\WindowsApps\\Claude_') { return 'CLAUDE_DESKTOP_PATH_CANDIDATE' }
        if ($pathText -match '(?i)\\claude-code\\') { return 'CLAUDE_CODE_PATH_CANDIDATE' }
        return 'CLAUDE_OTHER_OR_PATH_UNKNOWN'
    }
    if ($exeName -ieq 'cowork-svc.exe') { return 'COWORK_SERVICE_NAME_CANDIDATE' }
    if ($exeName -ieq 'verge-mihomo.exe') { return 'MIHOMO_PROXY_NAME_CANDIDATE' }

    # These Windows wrappers do not attribute Linux WSL traffic.
    if ($exeName -in @('wsl.exe','wslhost.exe')) { return 'WSL_WINDOWS_WRAPPER_NOT_LINUX_ATTRIBUTION' }

    # Parent-PID observations are only candidates: parent can exit/reuse PID.
    if ($exeName -in @('bash.exe','node.exe','git.exe','python.exe','pythonw.exe','ssh.exe')) {
        $parent = $byPid[[string]$processItem.ParentProcessId]
        if ($null -ne $parent -and $parent.Name -ieq 'claude.exe') {
            return 'CLAUDE_HELPER_PARENT_CANDIDATE'
        }
        if ($null -ne $parent -and $parent.Name -ieq 'bash.exe') {
            $grand = $byPid[[string]$parent.ParentProcessId]
            if ($null -ne $grand -and $grand.Name -ieq 'claude.exe') {
                return 'CLAUDE_HELPER_PARENT_CANDIDATE'
            }
        }
    }
    return ''
}

function Get-AddressCategory([string]$addressText) {
    $ipValue = $null
    if (-not [System.Net.IPAddress]::TryParse($addressText,[ref]$ipValue)) { return 'ADDRESS_UNKNOWN' }
    $mapped = $ipValue.IsIPv4MappedToIPv6
    if ($mapped) { $ipValue = $ipValue.MapToIPv4() }
    if ($ipValue.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ([System.Net.IPAddress]::IsLoopback($ipValue)) { return 'V6_LOOPBACK' }
        $b = $ipValue.GetAddressBytes()
        if ($b[0] -eq 255) { return 'V6_MULTICAST' }
        if (($b[0] -band 254) -eq 252) { return 'V6_UNIQUE_LOCAL' }
        if ($ipValue.IsIPv6LinkLocal) { return 'V6_LINK_LOCAL' }
        return 'V6_OTHER_OR_GLOBAL'
    }
    $octets = $ipValue.GetAddressBytes()
    $v4Type = 'V4_OTHER_OR_GLOBAL'
    if ($octets[0] -eq 127) {
        $v4Type = 'V4_LOOPBACK'
    } elseif (
        $octets[0] -eq 10 -or
        ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or
        ($octets[0] -eq 192 -and $octets[1] -eq 168)
    ) {
        $v4Type = 'V4_PRIVATE'
    } elseif ($octets[0] -eq 198 -and $octets[1] -in @(18,19)) {
        $v4Type = 'V4_BENCHMARK_FAKEIP_CANDIDATE'
    } elseif ($octets[0] -eq 100 -and $octets[1] -ge 64 -and $octets[1] -le 127) {
        $v4Type = 'V4_SHARED_CGN'
    } elseif ($octets[0] -eq 169 -and $octets[1] -eq 254) {
        $v4Type = 'V4_LINK_LOCAL'
    } elseif ($octets[0] -eq 0 -or $octets[0] -ge 224) {
        $v4Type = 'V4_SPECIAL'
    }
    if ($mapped) { return 'MAPPED_' + $v4Type }
    return $v4Type
}

function Get-PortCategory([int]$portNumber) {
    switch ($portNumber) {
        7898 { return 'PORT_7898_PROXY_CANDIDATE' }
        443 { return 'PORT_443_HTTPS_CANDIDATE' }
        80 { return 'PORT_80_HTTP_CANDIDATE' }
        53 { return 'PORT_53_DNS_CANDIDATE' }
        default { return 'PORT_OTHER' }
    }
}

function Get-StateCategory([string]$stateName) {
    if ($stateName -eq 'Established') { return 'ESTABLISHED' }
    if ($stateName -in @('SynSent','SynReceived')) { return 'CONNECTING' }
    return 'CLOSING_OR_OTHER'
}

Write-Host '===== PROCESS CATEGORY COUNTS ====='
try {
    $processes = @(Get-CimInstance Win32_Process -Property Name,ProcessId,ParentProcessId,ExecutablePath -ErrorAction Stop)
} catch {
    Write-Host ('PROCESS_QUERY_UNKNOWN=' + $_.Exception.GetType().Name)
    throw 'A61_PROCESS_QUERY_FAILED_NO_ZERO_COUNTS_INFERRED'
}
$byPid = @{}
foreach ($proc in $processes) { $byPid[[string]$proc.ProcessId] = $proc }

$categoryByPid = @{}
$processCountByCategory = @{}
$categories = @(
    'CLAUDE_DESKTOP_PATH_CANDIDATE',
    'CLAUDE_CODE_PATH_CANDIDATE',
    'CLAUDE_OTHER_OR_PATH_UNKNOWN',
    'COWORK_SERVICE_NAME_CANDIDATE',
    'CLAUDE_HELPER_PARENT_CANDIDATE',
    'WSL_WINDOWS_WRAPPER_NOT_LINUX_ATTRIBUTION',
    'MIHOMO_PROXY_NAME_CANDIDATE'
)
foreach ($label in $categories) { $processCountByCategory[$label] = 0 }
foreach ($proc in $processes) {
    $category = Get-CngCategory $proc $byPid
    if ($category) {
        $categoryByPid[[string]$proc.ProcessId] = $category
        $processCountByCategory[$category]++
    }
}
foreach ($label in $categories) {
    Write-Host ('PROCESS_CATEGORY Name={0} Count={1}' -f $label,$processCountByCategory[$label])
}

$wslClaudeParentCount = 0
$wslChatGPTParentCount = 0
foreach ($proc in $processes) {
    if ($proc.Name -ine 'wsl.exe') { continue }
    $parent = $byPid[[string]$proc.ParentProcessId]
    if ($null -eq $parent) { continue }
    if ($parent.Name -ieq 'claude.exe') { $wslClaudeParentCount++ }
    if ($parent.Name -ieq 'ChatGPT.exe') { $wslChatGPTParentCount++ }
}
Write-Host ('WSL_WINDOWS_LAUNCH_PARENT_CLAUDE_SNAPSHOT=' + $wslClaudeParentCount)
Write-Host ('WSL_WINDOWS_LAUNCH_PARENT_CHATGPT_SNAPSHOT=' + $wslChatGPTParentCount)
Write-Host 'WSL_PARENT_SNAPSHOT_DOES_NOT_ATTRIBUTE_LINUX_NETWORK_FLOWS'

Write-Host '===== AGGREGATED ACTIVE WINDOWS TCP SOCKETS ====='
try {
    $tcpEntries = @(Get-NetTCPConnection -ErrorAction Stop)
    $tcpGroups = @{}
    $tcpCount = 0
    foreach ($tcp in $tcpEntries) {
        $cat = $categoryByPid[[string]$tcp.OwningProcess]
        if (-not $cat) { continue }
        $stateText = [string]$tcp.State
        if ($stateText -in @('Listen','Bound','Closed','DeleteTCB','TimeWait')) { continue }
        $destCategory = Get-AddressCategory ([string]$tcp.RemoteAddress)
        $portCategory = Get-PortCategory ([int]$tcp.RemotePort)
        $stateCategory = Get-StateCategory $stateText
        $bucket = $cat + '|' + $destCategory + '|' + $portCategory + '|' + $stateCategory
        if (-not $tcpGroups.ContainsKey($bucket)) { $tcpGroups[$bucket] = 0 }
        $tcpGroups[$bucket]++
        $tcpCount++
    }
    Write-Host ('TCP_TARGET_SOCKET_SNAPSHOT_COUNT=' + $tcpCount)
    if ($tcpGroups.Count -eq 0) { Write-Host 'TCP_TARGET_SOCKETS_NOT_OBSERVED_IN_THIS_INSTANT' }
    foreach ($bucket in ($tcpGroups.Keys | Sort-Object)) {
        Write-Host ('TCP_AGGREGATE Category_Peer_Port_State={0} Count={1}' -f $bucket,$tcpGroups[$bucket])
    }
} catch {
    Write-Host ('TCP_QUERY_UNKNOWN=' + $_.Exception.GetType().Name)
    Write-Host 'TCP_SNAPSHOT_INCOMPLETE_DO_NOT_INFER_ZERO'
}

Write-Host '===== AGGREGATED WINDOWS UDP LOCAL ENDPOINTS ONLY ====='
try {
    $udpEntries = @(Get-NetUDPEndpoint -ErrorAction Stop)
    $udpGroups = @{}
    $udpCount = 0
    foreach ($endpoint in $udpEntries) {
        $cat = $categoryByPid[[string]$endpoint.OwningProcess]
        if (-not $cat) { continue }
        if (-not $udpGroups.ContainsKey($cat)) { $udpGroups[$cat] = 0 }
        $udpGroups[$cat]++
        $udpCount++
    }
    Write-Host ('UDP_TARGET_LOCAL_ENDPOINT_COUNT=' + $udpCount)
    if ($udpGroups.Count -eq 0) { Write-Host 'UDP_LOCAL_ENDPOINTS_NOT_OBSERVED_IN_THIS_INSTANT' }
    foreach ($cat in ($udpGroups.Keys | Sort-Object)) {
        Write-Host ('UDP_LOCAL_ENDPOINT Category={0} Count={1}' -f $cat,$udpGroups[$cat])
    }
} catch {
    Write-Host ('UDP_QUERY_UNKNOWN=' + $_.Exception.GetType().Name)
    Write-Host 'UDP_ENDPOINT_SNAPSHOT_INCOMPLETE_DO_NOT_INFER_ZERO'
}

Write-Host 'UDP_LOCAL_ENDPOINT_IS_NOT_A_REMOTE_FLOW_OR_DNS_QUERY'
Write-Host 'TCP_SOCKET_REMOTE_ADDRESS_IS_NOT_PROOF_OF_DIRECT_EXTERNAL_EGRESS'
Write-Host 'SHORT_LIVED_FLOWS_AND_WSL_LINUX_CONNECTIONS_MAY_BE_MISSED'
Write-Host 'CLAUDE_ACTUAL_WFP_ENFORCEMENT_NOT_TESTED'
Write-Host 'A61_HOST_READONLY_FLOW_SNAPSHOT_COMPLETE'
