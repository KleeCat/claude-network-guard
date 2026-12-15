[CmdletBinding()]
param(
    [string]$FortDir = 'D:\Apps\FortFirewall',
    [string]$RuleName = 'Claude Proxy Only',
    [bool]$AllowLanOut = $true,
    [string]$AllowedSshIp = '',
    [switch]$PruneOldVersions,
    [string[]]$PrunePaths = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$fortExe = Join-Path $FortDir 'FortFirewall.exe'
if (-not (Test-Path -LiteralPath $fortExe)) {
    throw "FortFirewall.exe not found at '$fortExe'."
}

function Invoke-FortCli {
    param(
        [string]$ExePath,
        [string]$OutFile,
        [string[]]$CmdArgs
    )
    if (Test-Path -LiteralPath $OutFile) {
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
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

function Get-LatestClaudeInstall {
    $app = Get-AppxPackage -Name 'Claude' -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -or $_.PackageFullName -like 'Claude_*__pzs8sxrjxfjjc' } |
        Sort-Object Version -Descending |
        Select-Object -First 1
    if ($null -ne $app -and -not [string]::IsNullOrEmpty($app.InstallLocation)) {
        return [PSCustomObject]@{
            Version         = [string]$app.Version
            InstallLocation = [string]$app.InstallLocation
        }
    }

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
            return $best
        }
    }
    throw "Claude Desktop MSIX installation (*__pzs8sxrjxfjjc) was not found."
}

$svc = Get-Service -Name 'FortFirewallSvc' -ErrorAction SilentlyContinue
if ($null -eq $svc -or $svc.Status -ne 'Running') {
    throw "Service 'FortFirewallSvc' is not running. Start Fort Firewall service first."
}

$tmpDir = Join-Path $env:TEMP ('ff_sync_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir | Out-Null

try {
    $outFile = Join-Path $tmpDir 'cli_out.txt'

    $fm = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('filter-mode', 'report')
    if ($fm.ExitCode -ne 74) {
        throw "Fort Firewall baseline mismatch: expected filter-mode=ignore (rc=74), got rc=$($fm.ExitCode)."
    }
    $blk = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('block', 'report')
    if ($blk.ExitCode -ne 70) {
        throw "Fort Firewall baseline mismatch: expected block=no (rc=70), got rc=$($blk.ExitCode)."
    }
    Write-Output "[OK] Silent global baseline confirmed (filter-mode=ignore/74, block=no/70)."

    $rget = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('rule', 'get', $RuleName)
    if ($rget.ExitCode -ne 0) {
        throw "Fort Firewall rule '$RuleName' does not exist (rc=$($rget.ExitCode)). Create an app rule named '$RuleName' with action=allow and terminate=block first."
    }

    $filterLines = New-Object System.Collections.Generic.List[string]
    $filterLines.Add('127.0.0.1')
    $filterLines.Add('[::1]')
    if ($AllowLanOut) {
        $filterLines.Add('192.168.0.0/16:dir(out)')
    }
    $sshTrim = $AllowedSshIp.Trim()
    if (-not [string]::IsNullOrEmpty($sshTrim)) {
        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($sshTrim, [ref]$parsedIp)) {
            throw "Invalid AllowedSshIp '$sshTrim'."
        }
        if ($parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            $filterLines.Add("[$($parsedIp.IPAddressToString)]:tcp(22):dir(out)")
        } else {
            $filterLines.Add("$($parsedIp.IPAddressToString):tcp(22):dir(out)")
        }
    }

    $ruleTextFile = Join-Path $tmpDir 'rule_text.txt'
    $ruleNameFile = Join-Path $tmpDir 'rule_name.txt'
    [System.IO.File]::WriteAllText($ruleTextFile, ($filterLines -join "`r`n") + "`r`n", [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText($ruleNameFile, $RuleName, [System.Text.Encoding]::ASCII)

    $rset = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('rule', 'set-text', $RuleName, $ruleTextFile)
    if ($rset.ExitCode -ne 0) {
        throw "Failed to update rule text for '$RuleName' (rc=$($rset.ExitCode)): $($rset.Output)"
    }
    $rgetAfter = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('rule', 'get', $RuleName)
    if ($rgetAfter.ExitCode -ne 0 -or $rgetAfter.Output -notmatch 'enabled=1' -or $rgetAfter.Output -notmatch 'terminate=1') {
        throw "Rule '$RuleName' is not enabled+terminate after update: $($rgetAfter.Output)"
    }
    Write-Output "[OK] Updated rule '$RuleName' text ($($filterLines.Count) lines) with enabled=1, terminate=1."

    $claudeInfo = Get-LatestClaudeInstall
    $claudeExe = Join-Path $claudeInfo.InstallLocation 'app\claude.exe'
    $coworkExe = Join-Path $claudeInfo.InstallLocation 'app\resources\cowork-svc.exe'
    $claudeCodeWildcard = Join-Path $env:APPDATA 'Claude\claude-code\**\claude.exe'

    $targets = @(
        @{ Path = 'C:\Program Files\WindowsApps\Claude_*__pzs8sxrjxfjjc\app\**\*.exe'; ApplyChild = 0; Required = $true },
        @{ Path = $claudeExe; ApplyChild = 1; Required = $true },
        @{ Path = $coworkExe; ApplyChild = 0; Required = (Test-Path -LiteralPath $coworkExe) },
        @{ Path = $claudeCodeWildcard; ApplyChild = 0; Required = $true }
    )

    foreach ($t in $targets) {
        if (-not $t.Required) {
            continue
        }
        $pPath = [string]$t.Path
        $applyChild = [int]$t.ApplyChild
        # Silent bind sequence; never use "prog add" (it opens an interactive GUI window in Fort Firewall 3.21.8)
        $res1 = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('prog', 'allow', $pPath)
        if ($res1.ExitCode -ne 0) {
            throw "prog allow failed for '$pPath' (rc=$($res1.ExitCode)): $($res1.Output)"
        }
        $res2 = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('prog', 'set', $pPath, 'applyParent=0', 'applySpecChild=0', "applyChild=$applyChild")
        if ($res2.ExitCode -ne 0) {
            throw "prog set failed for '$pPath' (rc=$($res2.ExitCode)): $($res2.Output)"
        }
        $res3 = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('prog', 'set-rules', $pPath, $ruleNameFile)
        if ($res3.ExitCode -ne 0) {
            throw "prog set-rules failed for '$pPath' (rc=$($res3.ExitCode)): $($res3.Output)"
        }
        Write-Output "[OK] Bound: $pPath (applyChild=$applyChild, rule='$RuleName')"
    }

    if ($PruneOldVersions -and $PrunePaths.Count -gt 0) {
        foreach ($oldP in $PrunePaths) {
            if ([string]::IsNullOrWhiteSpace($oldP) -or $oldP -eq $claudeExe -or $oldP -eq $coworkExe) {
                continue
            }
            $rdel = Invoke-FortCli -ExePath $fortExe -OutFile $outFile -CmdArgs @('prog', 'del', $oldP)
            if ($rdel.ExitCode -eq 0) {
                Write-Output "[OK] Pruned old target: $oldP"
            } else {
                Write-Output "[INFO] Skipped prune '$oldP' (rc=$($rdel.ExitCode))"
            }
        }
    }

    Write-Output "[OK] Synced Claude Desktop v$($claudeInfo.Version) with Fort Firewall rule '$RuleName'."
    exit 0
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
