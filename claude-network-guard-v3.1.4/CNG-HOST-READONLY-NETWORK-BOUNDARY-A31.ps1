# CNG A3.1 HOST read-only network boundary snapshot (never run in a VM).
# Does not run WFP writer, wsl.exe, Claude, Clash or external network requests.
# No changes to firewall, Hyper-V, proxy, WSL or host files.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$systemIdentity = Get-CimInstance Win32_ComputerSystem -Property Manufacturer,Model -ErrorAction Stop
if ($systemIdentity.Manufacturer -eq 'Microsoft Corporation' -and $systemIdentity.Model -eq 'Virtual Machine') {
    throw 'HOST_ONLY: refusing to run in Hyper-V guest'
}
Write-Host '===== CNG A3.1 HOST NETWORK BOUNDARY - READ ONLY ====='
Write-Host ('UTC=' + [DateTime]::UtcNow.ToString('o'))
Write-Host 'READ_ONLY_NO_WFP_OR_NETWORK_CHANGES'

Write-Host '===== LOCAL TCP PROXY 7898 LISTENER ====='
try {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq 7898 })
    $procs = @(Get-CimInstance Win32_Process -Property Name,ProcessId -ErrorAction Stop)
    $procNames = @{}
    foreach ($procItem in $procs) { $procNames[[string]$procItem.ProcessId] = [string]$procItem.Name }
    Write-Host ('TCP7898_COUNT=' + $listeners.Count)
    foreach ($listener in $listeners) {
        $owner = $procNames[[string]$listener.OwningProcess]
        if ([string]::IsNullOrWhiteSpace($owner)) { $owner = '[unknown]' }
        Write-Host ('TCP7898_LISTENER Address={0} OwnerName={1}' -f $listener.LocalAddress,$owner)
    }
} catch {
    Write-Host ('TCP7898_QUERY_UNKNOWN=' + $_.Exception.GetType().Name)
}

Write-Host '===== WSL CONFIG WHITELIST ONLY ====='
$configPath = Join-Path $env:USERPROFILE '.wslconfig'
try {
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        Write-Host 'WSL_CONFIG=NOT_FOUND_RUNTIME_UNKNOWN'
    } else {
        $configFile = Get-Item -LiteralPath $configPath -ErrorAction Stop
        if (($configFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
            $configFile.Length -gt 65536) {
            Write-Host 'WSL_CONFIG=NOT_READ_REPARSE_OR_TOO_LARGE'
        } else {
            $configLines = @(Get-Content -LiteralPath $configPath -ErrorAction Stop)
            $section = ''
            $values = @{}
            $keys = @('networkingmode','firewall','dnstunneling','autoproxy','localhostforwarding')
            foreach ($configLine in $configLines) {
                $line = $configLine.Trim()
                if ($line -match '^\[([a-zA-Z0-9_-]+)\]$') {
                    $section = $Matches[1].ToLowerInvariant()
                    continue
                }
                if ($section -notin @('wsl2','experimental')) { continue }
                if ($line -match '^([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*([a-zA-Z0-9_-]+)\s*(?:[#;].*)?$') {
                    $key = $Matches[1].ToLowerInvariant()
                    $value = $Matches[2].ToLowerInvariant()
                    if ($keys -notcontains $key) { continue }
                    $allow = if ($key -eq 'networkingmode') {
                        @('nat','mirrored','none','bridged','consomme','virtioproxy')
                    } else { @('true','false') }
                    if ($allow -notcontains $value) { $value = '[unrecognized-redacted]' }
                    $identity = $section + '.' + $key
                    if ($values.ContainsKey($identity)) { $value = '[duplicate-unknown]' }
                    $values[$identity] = $value
                }
            }
            Write-Host 'WSL_CONFIG=PRESENT_ONLY_WHITELIST_REPORTED'
            if ($values.Count -eq 0) { Write-Host 'WSL_CONFIG_KEYS=NONE_OR_UNKNOWN' }
            foreach ($identity in ($values.Keys | Sort-Object)) {
                Write-Host ('WSL_DECLARED Setting={0} Value={1}' -f $identity,$values[$identity])
            }
        }
    }
} catch {
    Write-Host ('WSL_CONFIG=UNKNOWN_' + $_.Exception.GetType().Name)
}
Write-Host 'WSL_DECLARED_CONFIG_DOES_NOT_PROVE_EFFECTIVE_RUNNING_MODE'

Write-Host '===== WSL HYPER-V FIREWALL ACTIVE STORE ====='
$wslCreatorId = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'
if (-not (Get-Command -Name Get-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue)) {
    Write-Host 'WSL_HV_SETTING=CMDLET_UNAVAILABLE'
} else {
    try {
        $settings = @(Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name $wslCreatorId -ErrorAction Stop)
        if ($settings.Count -eq 0) { Write-Host 'WSL_HV_SETTING=UNKNOWN_EMPTY' }
        foreach ($setting in $settings) {
            Write-Host ('WSL_HV_SETTING Enabled={0} Inbound={1} Outbound={2} Loopback={3} HostPolicyMerge={4}' -f $setting.Enabled,$setting.DefaultInboundAction,$setting.DefaultOutboundAction,$setting.LoopbackEnabled,$setting.AllowHostPolicyMerge)
        }
    } catch {
        Write-Host ('WSL_HV_SETTING=UNKNOWN_' + $_.Exception.GetType().Name)
    }
}
if (-not (Get-Command -Name Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue)) {
    Write-Host 'WSL_HV_RULES=CMDLET_UNAVAILABLE'
} else {
    try {
        $rules = @(Get-NetFirewallHyperVRule -VMCreatorId $wslCreatorId -PolicyStore ActiveStore -ErrorAction Stop)
        Write-Host ('WSL_HV_RULE_COUNT=' + $rules.Count)
        foreach ($actionName in @('Allow','Block')) {
            $actionCount = @($rules | Where-Object { $_.Action -eq $actionName }).Count
            Write-Host ('WSL_HV_RULES Action={0} Count={1}' -f $actionName,$actionCount)
        }
    } catch {
        Write-Host ('WSL_HV_RULES=UNKNOWN_' + $_.Exception.GetType().Name)
    }
}
Write-Host 'WSL_TRAFFIC_SOURCE_NOT_ATTRIBUTED'
Write-Host 'MIHOMO_UPSTREAM_DIRECT_MODE_NOT_CHECKED'
Write-Host 'A31_HOST_READONLY_OBSERVATION_COMPLETE'
Write-Host 'Do not interpret these observations as active protection.'
