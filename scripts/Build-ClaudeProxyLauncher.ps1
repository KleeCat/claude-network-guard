[CmdletBinding()]
param(
    [string]$OutDir = 'D:\Apps\FortFirewall',
    [string]$SourcePath = '',
    [switch]$CreateDesktopShortcut
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($SourcePath)) {
    $SourcePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ClaudeProxyLauncher.cs'
}
if (-not (Test-Path -LiteralPath $SourcePath)) {
    throw "Launcher C# source not found at '$SourcePath'."
}

$cscExe = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $cscExe)) {
    throw "C# 5 compiler not found at '$cscExe'."
}

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

function Get-LatestClaudeInstallRoot {
    $app = Get-AppxPackage -Name 'Claude' -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -or $_.PackageFullName -like 'Claude_*__pzs8sxrjxfjjc' } |
        Sort-Object Version -Descending |
        Select-Object -First 1
    if ($null -ne $app -and -not [string]::IsNullOrEmpty($app.InstallLocation)) {
        return [string]$app.InstallLocation
    }
    throw "Claude Desktop MSIX installation not found."
}

function Build-MultiSizeIcon {
    param(
        [string]$AssetsDir,
        [string]$IcoOutPath
    )
    $sizes = @(16, 24, 32, 48, 64, 96, 256)
    $pngList = New-Object System.Collections.Generic.List[object]
    foreach ($sz in $sizes) {
        $pngPath = Join-Path $AssetsDir ("Square44x44Logo.targetsize-$sz" + '_altform-unplated.png')
        if (Test-Path -LiteralPath $pngPath) {
            $bytes = [System.IO.File]::ReadAllBytes($pngPath)
            $pngList.Add([PSCustomObject]@{ Size = $sz; Bytes = $bytes })
        }
    }
    if ($pngList.Count -eq 0) {
        return $false
    }

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    # ICONDIR header: reserved(0), type(1=icon), count
    $bw.Write([uint16]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]$pngList.Count)

    $offset = 6 + (16 * $pngList.Count)
    foreach ($item in $pngList) {
        $dim = if ($item.Size -ge 256) { [byte]0 } else { [byte]$item.Size }
        $bw.Write($dim)
        $bw.Write($dim)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([uint16]1)
        $bw.Write([uint16]32)
        $bw.Write([uint32]$item.Bytes.Length)
        $bw.Write([uint32]$offset)
        $offset += $item.Bytes.Length
    }
    foreach ($item in $pngList) {
        $bw.Write($item.Bytes)
    }
    $bw.Flush()
    [System.IO.File]::WriteAllBytes($IcoOutPath, $ms.ToArray())
    $bw.Dispose()
    $ms.Dispose()
    return $true
}

$icoPath = Join-Path $OutDir 'ClaudeApp.ico'
$exePath = Join-Path $OutDir 'ClaudeProxyLauncher.exe'

$installRoot = Get-LatestClaudeInstallRoot
$assetsDir = Join-Path $installRoot 'assets'
$hasIcon = $false
if (Test-Path -LiteralPath $assetsDir) {
    $hasIcon = Build-MultiSizeIcon -AssetsDir $assetsDir -IcoOutPath $icoPath
}
if ($hasIcon) {
    Write-Output "[OK] Built multi-size color icon: $icoPath"
} else {
    Write-Warning "MSIX assets not found; compiling launcher without custom icon."
}

$cscArgs = @('/nologo', '/target:winexe', '/optimize+')
if ($hasIcon) {
    $cscArgs += ('"/win32icon:' + $icoPath + '"')
}
$cscArgs += '/r:System.Windows.Forms.dll'
$cscArgs += ('"/out:' + $exePath + '"')
$cscArgs += ('"' + $SourcePath + '"')

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $cscExe
$psi.Arguments = ($cscArgs -join ' ')
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true

$proc = [System.Diagnostics.Process]::Start($psi)
$stdout = $proc.StandardOutput.ReadToEnd()
$stderr = $proc.StandardError.ReadToEnd()
$proc.WaitForExit()
if ($proc.ExitCode -ne 0) {
    throw "csc.exe failed (rc=$($proc.ExitCode)):`n$stdout`n$stderr"
}
Write-Output "[OK] Compiled native launcher: $exePath"

if ($CreateDesktopShortcut) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnkPath = Join-Path $desktop 'Claude (Proxy).lnk'
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($lnkPath)
    $sc.TargetPath = $exePath
    $sc.WorkingDirectory = $OutDir
    $sc.IconLocation = "$exePath,0"
    $sc.Save()
    Write-Output "[OK] Created desktop shortcut: $lnkPath"
    Write-Output "[INFO] Pin to Windows 11 taskbar from Explorer/Desktop context menu; optionally align PKEY_AppUserModel_ID to Claude_pzs8sxrjxfjjc!Claude for single-icon grouping."
}
exit 0
