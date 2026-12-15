[CmdletBinding()]
param(
    [string]$FortDir = 'D:\Apps\FortFirewall',
    [string]$ProxyUrl = 'http://127.0.0.1:7897',
    [string]$RuleName = 'Claude Proxy Only',
    [bool]$ExpectLanOut = $true,
    [string]$AllowedSshIp = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PassCount = 0
$script:FailCount = 0

function Record-Pass([string]$Msg) {
    $script:PassCount++
    Write-Output "[PASS] $Msg"
}

function Record-Fail([string]$Msg) {
    $script:FailCount++
    Write-Output "[FAIL] $Msg"
}

function Record-Info([string]$Msg) {
    Write-Output "[INFO] $Msg"
}

$fortExe = Join-Path $FortDir 'FortFirewall.exe'

function Invoke-FortCli {
    param(
        [string]$OutFile,
        [string[]]$CmdArgs
    )
    if (Test-Path -LiteralPath $OutFile) {
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $fortExe
    $psi.UseShellExecute = $false
    $allArgs = @('-o', $OutFile, '-c') + $CmdArgs
    $quoted = foreach ($a in $allArgs) {
        if ($a -match '[\s"]') {
            '"' + ($a -replace '"', '\"') + '"'
        } else {
            $a
        }
    }
    $psi.Arguments = ($quoted -join ' ')
    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to launch FortFirewall.exe."
    }
    if (-not $proc.WaitForExit(15000)) {
        try { $proc.Kill() } catch {}
        throw "FortFirewall.exe timed out running: $($CmdArgs -join ' ')"
    }
    $text = ''
    if (Test-Path -LiteralPath $OutFile) {
        $text = (Get-Content -LiteralPath $OutFile -Raw -ErrorAction SilentlyContinue)
        if ($null -eq $text) { $text = '' }
        $text = $text.Trim()
    }
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Output   = $text
    }
}

# 1. Machine Proxy Policy Check
$regPath = 'HKLM:\SOFTWARE\Policies\Claude'
$actualPolicy = $null
if (Test-Path -LiteralPath $regPath) {
    try {
        $actualPolicy = (Get-ItemProperty -LiteralPath $regPath -Name 'egressProxyUrl' -ErrorAction Stop).egressProxyUrl
    } catch {
        $actualPolicy = $null
    }
}
if ($actualPolicy -eq $ProxyUrl) {
    Record-Pass "Machine policy HKLM\SOFTWARE\Policies\Claude\egressProxyUrl == $ProxyUrl"
} else {
    Record-Fail "Machine policy mismatch: expected '$ProxyUrl', got '$actualPolicy'"
}

# 2. Fort Firewall Service & Executable
$svc = Get-Service -Name 'FortFirewallSvc' -ErrorAction SilentlyContinue
if ($null -ne $svc -and $svc.Status -eq 'Running') {
    Record-Pass "Service FortFirewallSvc is Running"
} else {
    Record-Fail "Service FortFirewallSvc is not Running"
}

if (-not (Test-Path -LiteralPath $fortExe)) {
    Record-Fail "FortFirewall.exe missing at '$fortExe'"
    Write-Output "SUMMARY PASS=$($script:PassCount) FAIL=$($script:FailCount)"
    exit 1
}

# 3. Discover Installed Claude MSIX Package
$claudeExe = $null
$coworkExe = $null
$claudeVer = $null
$app = Get-AppxPackage -Name 'Claude' -ErrorAction SilentlyContinue |
    Where-Object { $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -or $_.PackageFullName -like 'Claude_*__pzs8sxrjxfjjc' } |
    Sort-Object Version -Descending |
    Select-Object -First 1
if ($null -ne $app -and -not [string]::IsNullOrEmpty($app.InstallLocation)) {
    $claudeVer = [string]$app.Version
    $claudeExe = Join-Path $app.InstallLocation 'app\claude.exe'
    $coworkExe = Join-Path $app.InstallLocation 'app\resources\cowork-svc.exe'
} else {
    $regBase = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages'
    if (Test-Path -LiteralPath $regBase) {
        $best = Get-ChildItem -LiteralPath $regBase -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -like 'Claude_*__pzs8sxrjxfjjc' } |
            ForEach-Object {
                $parts = $_.PSChildName.Split('_')
                $ver = New-Object Version(0, 0, 0, 0)
                if ($parts.Length -ge 2) { [void][Version]::TryParse($parts[1], [ref]$ver) }
                $loc = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'PackageRootFolder' -ErrorAction SilentlyContinue).PackageRootFolder
                if (-not [string]::IsNullOrEmpty($loc)) {
                    [PSCustomObject]@{ VersionObj = $ver; Version = $ver.ToString(); InstallLocation = [string]$loc }
                }
            } |
            Sort-Object VersionObj -Descending |
            Select-Object -First 1
        if ($null -ne $best) {
            $claudeVer = $best.Version
            $claudeExe = Join-Path $best.InstallLocation 'app\claude.exe'
            $coworkExe = Join-Path $best.InstallLocation 'app\resources\cowork-svc.exe'
        }
    }
}

if ([string]::IsNullOrEmpty($claudeExe) -or -not (Test-Path -LiteralPath $claudeExe)) {
    Record-Fail "Claude Desktop MSIX claude.exe not found"
    Write-Output "SUMMARY PASS=$($script:PassCount) FAIL=$($script:FailCount)"
    exit 1
}
Record-Pass "Discovered Claude Desktop v$claudeVer ($claudeExe)"

$tmpDir = Join-Path $env:TEMP ('ff_verify_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir | Out-Null

try {
    $outFile = Join-Path $tmpDir 'out.txt'
    $ruleDumpFile = Join-Path $tmpDir 'rule_text.txt'

    # 4. Global Baseline Checks
    $fm = Invoke-FortCli -OutFile $outFile -CmdArgs @('filter-mode', 'report')
    if ($fm.ExitCode -eq 74) {
        Record-Pass "Fort Firewall filter-mode=ignore (rc=74)"
    } else {
        Record-Fail "Fort Firewall filter-mode expected rc=74 (ignore), got rc=$($fm.ExitCode)"
    }

    $blk = Invoke-FortCli -OutFile $outFile -CmdArgs @('block', 'report')
    if ($blk.ExitCode -eq 70) {
        Record-Pass "Fort Firewall block=no (rc=70)"
    } else {
        Record-Fail "Fort Firewall block expected rc=70 (no), got rc=$($blk.ExitCode)"
    }

    # 5. Rule Metadata & Filter Text Checks
    $rget = Invoke-FortCli -OutFile $outFile -CmdArgs @('rule', 'get', $RuleName)
    if ($rget.ExitCode -eq 0 -and $rget.Output -match 'enabled=1' -and $rget.Output -match 'action=allow' -and $rget.Output -match 'terminate=1' -and $rget.Output -match 'terminateAction=block') {
        Record-Pass "Rule '$RuleName' active (enabled=1, action=allow, terminate=1, terminateAction=block)"
    } else {
        Record-Fail "Rule '$RuleName' metadata invalid (rc=$($rget.ExitCode)): $($rget.Output)"
    }

    $rtxt = Invoke-FortCli -OutFile $outFile -CmdArgs @('rule', 'get-text', $RuleName, $ruleDumpFile)
    $ruleLines = @()
    if ($rtxt.ExitCode -eq 0 -and (Test-Path -LiteralPath $ruleDumpFile)) {
        $ruleLines = @(Get-Content -LiteralPath $ruleDumpFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    }
    if ($ruleLines -contains '127.0.0.1' -and $ruleLines -contains '[::1]') {
        Record-Pass "Rule '$RuleName' contains loopback allowances (127.0.0.1, [::1])"
    } else {
        Record-Fail "Rule '$RuleName' missing loopback allowances: $($ruleLines -join '; ')"
    }
    if ($ExpectLanOut) {
        if ($ruleLines -contains '192.168.0.0/16:dir(out)') {
            Record-Pass "Rule '$RuleName' contains LAN outbound allowance (192.168.0.0/16:dir(out))"
        } else {
            Record-Fail "Rule '$RuleName' missing 192.168.0.0/16:dir(out)"
        }
    }

    # 6. Kernel Simulation Matrix
    $simTargets = @($claudeExe)
    if (-not [string]::IsNullOrEmpty($coworkExe) -and (Test-Path -LiteralPath $coworkExe)) {
        $simTargets += $coworkExe
    }

    $simCases = New-Object System.Collections.Generic.List[hashtable]
    $simCases.Add(@{ Ip = '127.0.0.1'; Port = '7897'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
    $simCases.Add(@{ Ip = '127.0.0.1'; Port = '17897'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
    $simCases.Add(@{ Ip = '127.0.0.1'; Port = '5037'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
    $simCases.Add(@{ Ip = '127.0.0.1'; Port = '5037'; Proto = 'tcp'; Dir = 'in'; Expect = 'allowed' })
    $simCases.Add(@{ Ip = '::1'; Port = '5037'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
    $simCases.Add(@{ Ip = '::1'; Port = '5037'; Proto = 'tcp'; Dir = 'in'; Expect = 'allowed' })
    if ($ExpectLanOut) {
        $simCases.Add(@{ Ip = '192.168.1.1'; Port = '443'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
        $simCases.Add(@{ Ip = '192.168.1.1'; Port = '53'; Proto = 'udp'; Dir = 'out'; Expect = 'allowed' })
        $simCases.Add(@{ Ip = '192.168.1.1'; Port = '443'; Proto = 'tcp'; Dir = 'in'; Expect = 'blocked' })
    }
    $sshNorm = $AllowedSshIp.Trim()
    if (-not [string]::IsNullOrEmpty($sshNorm)) {
        $simCases.Add(@{ Ip = $sshNorm; Port = '22'; Proto = 'tcp'; Dir = 'out'; Expect = 'allowed' })
        $simCases.Add(@{ Ip = $sshNorm; Port = '443'; Proto = 'tcp'; Dir = 'out'; Expect = 'blocked' })
        $simCases.Add(@{ Ip = $sshNorm; Port = '22'; Proto = 'udp'; Dir = 'out'; Expect = 'blocked' })
    }
    $simCases.Add(@{ Ip = '1.1.1.1'; Port = '443'; Proto = 'tcp'; Dir = 'out'; Expect = 'blocked' })
    $simCases.Add(@{ Ip = '1.1.1.1'; Port = '443'; Proto = 'udp'; Dir = 'out'; Expect = 'blocked' })
    $simCases.Add(@{ Ip = '1.1.1.1'; Port = '53'; Proto = 'udp'; Dir = 'out'; Expect = 'blocked' })
    $simCases.Add(@{ Ip = '160.79.104.10'; Port = '443'; Proto = 'tcp'; Dir = 'out'; Expect = 'blocked' })

    foreach ($bin in $simTargets) {
        $binLeaf = Split-Path $bin -Leaf
        $binFails = 0
        foreach ($c in $simCases) {
            $res = Invoke-FortCli -OutFile $outFile -CmdArgs @(
                'simulate', $bin, $c.Ip, "port=$($c.Port)", "proto=$($c.Proto)", "dir=$($c.Dir)"
            )
            $expectPattern = "result=$($c.Expect)(;| |$)"
            $termOk = ($c.Expect -ne 'blocked') -or ($res.Output -match 'terminated=1(;| |$)')
            if ($res.ExitCode -ne 0 -or $res.Output -notmatch $expectPattern -or -not $termOk) {
                $binFails++
                Record-Fail "simulate $binLeaf $($c.Ip):$($c.Port) $($c.Proto)/$($c.Dir) expected=$($c.Expect), got='$($res.Output)'"
            }
        }
        if ($binFails -eq 0) {
            Record-Pass "simulate matrix for $binLeaf ($($simCases.Count)/$($simCases.Count) cases passed)"
        }
    }

    # Control process check (curl.exe must stay ignored by Fort Firewall)
    $ctrlExe = 'C:\Windows\System32\curl.exe'
    if (Test-Path -LiteralPath $ctrlExe) {
        $ctrlFails = 0
        foreach ($ip in @('1.1.1.1', '127.0.0.1')) {
            $port = if ($ip -eq '127.0.0.1') { '7897' } else { '443' }
            $cres = Invoke-FortCli -OutFile $outFile -CmdArgs @('simulate', $ctrlExe, $ip, "port=$port", 'proto=tcp', 'dir=out')
            if ($cres.ExitCode -ne 0 -or $cres.Output -notmatch 'result=ignored(;| |$)') {
                $ctrlFails++
                Record-Fail "Control process curl.exe $ip`:$port expected result=ignored, got='$($cres.Output)'"
            }
        }
        if ($ctrlFails -eq 0) {
            Record-Pass "Non-Claude control process curl.exe stays ignored (silent baseline)"
        }
    }

    # 7. Live TCP Socket Audit (strictly read-only; never launches Claude)
    $livePids = @(Get-Process -Name 'claude', 'cowork-svc' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
    if ($livePids.Count -eq 0) {
        Record-Info "No running claude/cowork-svc processes found (live socket check skipped)"
    } else {
        $conns = @(Get-NetTCPConnection -OwningProcess $livePids -ErrorAction SilentlyContinue |
            Where-Object { $_.State -ne 'Listen' -and $_.RemoteAddress -ne '0.0.0.0' -and $_.RemoteAddress -ne '::' })
        $leaks = @()
        foreach ($cn in $conns) {
            $r = [string]$cn.RemoteAddress
            $rp = [int]$cn.RemotePort
            $isLoop = ($r -eq '127.0.0.1' -or $r -eq '::1')
            $isLan = ($ExpectLanOut -and $r -like '192.168.*')
            $isAllowedSsh = (-not [string]::IsNullOrEmpty($sshNorm) -and $r -eq $sshNorm -and $rp -eq 22)
            if (-not ($isLoop -or $isLan -or $isAllowedSsh)) {
                $leaks += "$($cn.OwningProcess)->$r`:$rp ($($cn.State))"
            }
        }
        if ($leaks.Count -eq 0) {
            Record-Pass "Live TCP audit across $($livePids.Count) running process(es): $($conns.Count) active socket(s), 0 unauthorized external connections"
        } else {
            Record-Fail "Unauthorized live TCP connections detected: $($leaks -join ', ')"
        }
    }
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "SUMMARY PASS=$($script:PassCount) FAIL=$($script:FailCount)"
if ($script:FailCount -gt 0) {
    exit 1
}
exit 0
