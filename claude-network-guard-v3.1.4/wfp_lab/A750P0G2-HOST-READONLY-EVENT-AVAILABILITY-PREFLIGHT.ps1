# A750 P0G2 HOST launcher: bounded, read-only WFP event availability check.
# Source-only launcher draft. Uses only the hash-pinned read-only observer artifact.
# It never changes WFP options/objects, audit policy, VM network, or generates traffic.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop

$repo = 'KleeCat/claude-network-guard'
$runId = 40874132642
$artifactName = 'p0g2-readonly-observer'
$expectedExeSha256 = 'A66C10F9E35D1F594E083F8623B5B471DE316C4AF0862CEC917D7C8C7BD8234B'
$expectedExeBytes = 289792
$expectedSourceSha256 = '201E3FDD0BED505D8D40BBD107C57FC265B51AA38487F2F6510D0D4080530711'
$expectedSourceBytes = 16693
$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baselineCheckpointId = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalCheckpointId = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$runTag = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$hostStage = Join-Path 'D:\VSBT22' ('A750P0G2-ReadonlyObserver-392ED038-' + $runTag)
$guestFolderName = 'CNG-A750-P0G2-ReadonlyObserver-' + $runTag
$guestBudgetSeconds = 40
$hostBudgetSeconds = 50

function Assert-A750P0G2HostGuard {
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
        -not [string]::Equals([string]$h[0].Path, $disk, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $disk -PathType Leaf) -or
        $dv.Count -ne 1 -or
        -not [string]::IsNullOrWhiteSpace([string]$dv[0].Path) -or
        $cp.Count -ne 1 -or [string]$cp[0].Id -ne $baselineCheckpointId -or
        $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
        [string]$old.State -ne 'Off' -or
        $oc.Count -ne 1 -or [string]$oc[0].Id -ne $originalCheckpointId -or
        $sw.Count -ne 0) {
        throw 'A750P0G2_ABORT_HOST_VM_ISOLATION'
    }
}

function Get-A750P0G2Sha256 {
    param([Parameter(Mandatory=$true)][string]$Path)
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

$ghCommand = Get-Command gh.exe -ErrorAction Stop
$gh = $ghCommand.Source
Assert-A750P0G2HostGuard
Write-Host 'A750P0G2_HOST_PREFLIGHT_PASSED=True'
Write-Host ('P0G2_RUN_TAG=' + $runTag)

if (Test-Path -LiteralPath $hostStage) {
    throw 'A750P0G2_ABORT_HOST_STAGE_ALREADY_EXISTS'
}
New-Item -ItemType Directory -Path $hostStage -ErrorAction Stop | Out-Null
$artifactDir = Join-Path $hostStage 'artifact'
New-Item -ItemType Directory -Path $artifactDir -ErrorAction Stop | Out-Null
$downloadOutput = @(& $gh run download $runId --repo $repo --name $artifactName --dir $artifactDir 2>&1)
if ($LASTEXITCODE -ne 0) {
    throw ('A750P0G2_ABORT_ARTIFACT_DOWNLOAD: ' + [string]::Join(' ', [string[]]$downloadOutput))
}
$expectedFiles = @('P0G2-ReadonlyObserver.exe', 'manifest.txt')
$actualFiles = @(Get-ChildItem -LiteralPath $artifactDir -File -Recurse -ErrorAction Stop |
    ForEach-Object { $_.Name } | Sort-Object)
if (($actualFiles -join '|') -cne (($expectedFiles | Sort-Object) -join '|')) {
    throw 'A750P0G2_ABORT_ARTIFACT_FILE_SET'
}
$hostExe = Join-Path $artifactDir 'P0G2-ReadonlyObserver.exe'
$manifestPath = Join-Path $artifactDir 'manifest.txt'
$manifest = @(Get-Content -LiteralPath $manifestPath -ErrorAction Stop)
if ($manifest -cnotcontains ('SHA256=' + $expectedExeSha256) -or
    $manifest -cnotcontains ('BYTES=' + $expectedExeBytes) -or
    $manifest -cnotcontains ('SOURCE_SHA256=' + $expectedSourceSha256) -or
    $manifest -cnotcontains ('SOURCE_BYTES=' + $expectedSourceBytes) -or
    $manifest -cnotcontains ('RUN_ID=' + $runId) -or
    $manifest -cnotcontains 'LINKED_NOT_RUN=True' -or
    $manifest -cnotcontains 'WFP_WRITES=0' -or
    $manifest -cnotcontains 'OPTION_WRITES=0' -or
    $manifest -cnotcontains 'NETWORK_PROBES=0') {
    throw 'A750P0G2_ABORT_ARTIFACT_MANIFEST'
}
if ((Get-Item -LiteralPath $hostExe -ErrorAction Stop).Length -ne $expectedExeBytes -or
    (Get-A750P0G2Sha256 -Path $hostExe) -cne $expectedExeSha256) {
    throw 'A750P0G2_ABORT_ARTIFACT_EXE_HASH'
}
Write-Host ('A750P0G2_ARTIFACT_SHA256=' + $expectedExeSha256)
Write-Host ('A750P0G2_ARTIFACT_BYTES=' + $expectedExeBytes)

$session = $null
$job = $null
$credential = $null
$guestDirectory = $null
$guestExe = $null
$observerResult = $null
$primaryError = $null
$sessionClosed = $true
$finalGuardPassed = $false
$finalGuardError = $null
$hostTimeoutCleanupPassed = $false
$guestAccessed = $false
$finalGuestGuardPassed = $false
$finalGuestGuardError = $null
try {
    $credential = Get-Credential -Message 'Disposable offline Guest local administrator (read-only P0G2 WFP event availability check)'
    if ($null -eq $credential) {
        throw 'A750P0G2_ABORT_CREDENTIAL_CANCELLED'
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
            LocalAppData = $env:LOCALAPPDATA
            TimeZone = [TimeZoneInfo]::Local.Id
            Utc = [DateTime]::UtcNow.ToString('o')
            LocalTime = [DateTimeOffset]::Now.ToString('o')
        }
    }
    if ($guestInfo.ComputerName -cne 'DESKTOP-PKUS0NG' -or
        [int]$guestInfo.Build -ne 26300 -or
        [int]$guestInfo.PhysicalNICs -ne 0 -or
        -not [bool]$guestInfo.IsAdministrator -or
        $guestInfo.TimeZone -cne 'China Standard Time' -or
        [string]::IsNullOrWhiteSpace([string]$guestInfo.LocalAppData)) {
        throw 'A750P0G2_ABORT_GUEST_IDENTITY_OR_ISOLATION'
    }
    Write-Host ('A750P0G2_GUEST_UTC=' + $guestInfo.Utc)
    Write-Host ('A750P0G2_GUEST_LOCAL_TIME=' + $guestInfo.LocalTime)
    Write-Host ('A750P0G2_GUEST_TIMEZONE=' + $guestInfo.TimeZone)
    Write-Host ('A750P0G2_GUEST_PHYSICAL_NICS=' + $guestInfo.PhysicalNICs)

    $guestDirectory = Join-Path ([string]$guestInfo.LocalAppData) $guestFolderName
    $guestExe = Join-Path $guestDirectory 'P0G2-ReadonlyObserver.exe'
    $guestPrepared = Invoke-Command -Session $session -ArgumentList $guestDirectory -ErrorAction Stop -ScriptBlock {
        param([string]$Directory)
        if (Test-Path -LiteralPath $Directory) {
            throw 'A750P0G2_ABORT_GUEST_STAGE_ALREADY_EXISTS'
        }
        New-Item -ItemType Directory -Path $Directory -ErrorAction Stop | Out-Null
        [pscustomobject]@{ Directory = $Directory; Created = $true }
    }
    if (-not $guestPrepared.Created) {
        throw 'A750P0G2_ABORT_GUEST_STAGE_CREATE'
    }
    Copy-Item -LiteralPath $hostExe -Destination $guestExe -ToSession $session -ErrorAction Stop
    $guestPin = Invoke-Command -Session $session -ArgumentList $guestExe,$expectedExeSha256,$expectedExeBytes -ErrorAction Stop -ScriptBlock {
        param([string]$Path,[string]$ExpectedHash,[long]$ExpectedBytes)
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        [pscustomobject]@{ Path = $Path; Bytes = [long]$item.Length; SHA256 = $hash }
    }
    if ([long]$guestPin.Bytes -ne $expectedExeBytes -or
        [string]$guestPin.SHA256 -cne $expectedExeSha256) {
        throw 'A750P0G2_ABORT_GUEST_EXE_HASH'
    }
    Write-Host ('A750P0G2_GUEST_EXE_SHA256=' + $guestPin.SHA256)

    $job = Invoke-Command -Session $session -AsJob -ArgumentList $guestExe,$guestDirectory,$guestBudgetSeconds -ErrorAction Stop -ScriptBlock {
        param([string]$Exe,[string]$Directory,[int]$BudgetSeconds)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $stdout = Join-Path $Directory 'observer.stdout.txt'
        $stderr = Join-Path $Directory 'observer.stderr.txt'
        $pidFile = Join-Path $Directory 'observer.pid.txt'
        if ((Test-Path -LiteralPath $stdout) -or
            (Test-Path -LiteralPath $stderr) -or
            (Test-Path -LiteralPath $pidFile)) {
            throw 'A750P0G2_ABORT_GUEST_OUTPUT_ALREADY_EXISTS'
        }
        $process = Start-Process -FilePath $Exe -WorkingDirectory $Directory -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
        [IO.File]::WriteAllText($pidFile,[string]$process.Id,[Text.Encoding]::ASCII)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt $BudgetSeconds) {
            $process.Refresh()
            if ($process.HasExited) { break }
            Start-Sleep -Milliseconds 200
        }
        $process.Refresh()
        $timedOut = $false
        $processExited = $process.HasExited
        if (-not $processExited) {
            $cim = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $process.Id) -ErrorAction Stop
            if ($null -eq $cim -or
                -not [string]::Equals([string]$cim.ExecutablePath,$Exe,[StringComparison]::OrdinalIgnoreCase)) {
                throw 'A750P0G2_ABORT_TIMEOUT_PID_IDENTITY'
            }
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            $processExited = $process.WaitForExit(3000)
            $timedOut = $true
        } else {
            $process.WaitForExit()
        }
        $exitCode = $null
        if ($processExited -and -not $timedOut) {
            $process.Refresh()
            $exitCode = [int]$process.ExitCode
        }
        $rawLines = @()
        if (Test-Path -LiteralPath $stdout -PathType Leaf) {
            $rawLines = @(Get-Content -LiteralPath $stdout -ErrorAction Stop)
        }
        $allowedKeys = @(
            'P0G2_CLASSIFICATION','P0G2_REASON','P0G2_COLLECTION_ENABLED','P0G2_KEYWORD_MASK',
            'P0G2_WINDOW_SECONDS','P0G2_WINDOW_START_FILETIME','P0G2_WINDOW_END_FILETIME','P0G2_EVENTS_ENUMERATED','P0G2_CLASSIFY_DROP_RECORDS',
            'P0G2_CLASSIFY_ALLOW_RECORDS','P0G2_COMPLETE_CORRELATABLE_EVENTS',
            'P0G2_TARGET_IDENTITY_COMPLETE_EVENTS','P0G2_NONTARGET_IDENTITY_COMPLETE_EVENTS',
            'P0G2_MALFORMED_OR_INCOMPLETE_RECORDS','P0G2_ENUMERATION_TRUNCATED',
            'P0G2_API_CLEANUP_PASSED','P0G2_RAW_EVENT_FIELDS_EXPORTED','P0G2_WFP_POLICY_WRITES',
            'P0G2_WFP_OPTION_WRITES','P0G2_NETWORK_PROBES','P0G2_ATTRIBUTION_PROVED',
            'P0G2_COMPLETED','P0G2_ERROR_CODE'
        )
        $summary = @()
        $unexpectedOutput = $false
        foreach ($line in $rawLines) {
            if ($line -match '^([A-Z0-9_]+)=([A-Za-z0-9_:-]+)$' -and $allowedKeys -ccontains $matches[1]) {
                $summary += $line
            } else {
                $unexpectedOutput = $true
            }
        }
        $stdoutHash = $null
        $stderrHash = $null
        if (Test-Path -LiteralPath $stdout -PathType Leaf) {
            $stdoutHash = (Get-FileHash -LiteralPath $stdout -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        }
        if (Test-Path -LiteralPath $stderr -PathType Leaf) {
            $stderrHash = (Get-FileHash -LiteralPath $stderr -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        }
        [pscustomobject]@{
            Pid = [int]$process.Id
            TimedOut = [bool]$timedOut
            ProcessExited = [bool]$processExited
            ExitCode = $exitCode
            OutputLines = [string[]]$summary
            UnexpectedOutput = [bool]$unexpectedOutput
            StdoutSHA256 = $stdoutHash
            StderrSHA256 = $stderrHash
            GuestDirectory = $Directory
        }
    }
    $completedJob = Wait-Job -Job $job -Timeout $hostBudgetSeconds
    if ($null -eq $completedJob) {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        $cleanupJob = Invoke-Command -Session $session -AsJob -ArgumentList $guestDirectory,$guestExe -ErrorAction Stop -ScriptBlock {
            param([string]$Directory,[string]$Exe)
            $pidFile = Join-Path $Directory 'observer.pid.txt'
            if (-not (Test-Path -LiteralPath $pidFile -PathType Leaf)) {
                [pscustomobject]@{ CleanupConfirmed = $true; Reason = 'NO_PID_FILE' }
                return
            }
            $pidText = [IO.File]::ReadAllText($pidFile).Trim()
            $processId = 0
            if (-not [int]::TryParse($pidText,[ref]$processId) -or $processId -le 0) {
                [pscustomobject]@{ CleanupConfirmed = $false; Reason = 'PID_FILE_INVALID' }
                return
            }
            $cim = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $processId) -ErrorAction Stop
            if ($null -eq $cim) {
                [pscustomobject]@{ CleanupConfirmed = $true; Reason = 'PROCESS_ALREADY_EXITED' }
                return
            }
            if (-not [string]::Equals([string]$cim.ExecutablePath,$Exe,[StringComparison]::OrdinalIgnoreCase)) {
                [pscustomobject]@{ CleanupConfirmed = $false; Reason = 'PID_IMAGE_MISMATCH' }
                return
            }
            Stop-Process -Id $processId -Force -ErrorAction Stop
            Start-Sleep -Milliseconds 250
            $after = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $processId) -ErrorAction SilentlyContinue
            [pscustomobject]@{ CleanupConfirmed = ($null -eq $after); Reason = 'HOST_TIMEOUT_STOP_ATTEMPTED' }
        }
        $cleanupDone = Wait-Job -Job $cleanupJob -Timeout 8
        if ($null -ne $cleanupDone) {
            $cleanupValue = @(Receive-Job -Job $cleanupJob -ErrorAction Stop)
            if ($cleanupValue.Count -eq 1 -and $cleanupValue[0].CleanupConfirmed) {
                $hostTimeoutCleanupPassed = $true
            }
        }
        Stop-Job -Job $cleanupJob -ErrorAction SilentlyContinue
        Remove-Job -Job $cleanupJob -Force -ErrorAction SilentlyContinue
        throw 'A750P0G2_ABORT_HOST_TIMEOUT'
    }
    $received = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($received.Count -ne 1) {
        throw 'A750P0G2_ABORT_REMOTE_RESULT_COUNT'
    }
    $observerResult = $received[0]
    if ($observerResult.TimedOut -or -not $observerResult.ProcessExited) {
        throw 'A750P0G2_ABORT_GUEST_WATCHDOG_TIMEOUT'
    }
    if ($observerResult.UnexpectedOutput) {
        throw 'A750P0G2_ABORT_UNEXPECTED_OUTPUT_SHAPE'
    }
    if ([string]::IsNullOrWhiteSpace([string]$observerResult.StdoutSHA256)) {
        throw 'A750P0G2_ABORT_STDOUT_HASH_MISSING'
    }
    $summaryMap = @{}
    foreach ($line in @($observerResult.OutputLines)) {
        $parts = $line -split '=',2
        if ($parts.Count -ne 2 -or $summaryMap.ContainsKey($parts[0])) {
            throw 'A750P0G2_ABORT_DUPLICATE_OR_MALFORMED_SUMMARY'
        }
        $summaryMap[$parts[0]] = $parts[1]
    }
    foreach ($required in @('P0G2_CLASSIFICATION','P0G2_API_CLEANUP_PASSED','P0G2_WFP_POLICY_WRITES',
        'P0G2_WFP_OPTION_WRITES','P0G2_NETWORK_PROBES','P0G2_RAW_EVENT_FIELDS_EXPORTED',
        'P0G2_ATTRIBUTION_PROVED','P0G2_COMPLETED')) {
        if (-not $summaryMap.ContainsKey($required)) {
            throw ('A750P0G2_ABORT_REQUIRED_SUMMARY_MISSING_' + $required)
        }
    }
    if ($summaryMap['P0G2_CLASSIFICATION'] -cnotin @(
        'AVAILABLE_FOR_FUTURE_CASE_REVIEW','NO_USABLE_EXISTING_EVENTS','UNAVAILABLE_OR_INCONCLUSIVE')) {
        throw 'A750P0G2_ABORT_CLASSIFICATION_INVALID'
    }
    if ($summaryMap['P0G2_WFP_POLICY_WRITES'] -cne '0' -or
        $summaryMap['P0G2_WFP_OPTION_WRITES'] -cne '0' -or
        $summaryMap['P0G2_NETWORK_PROBES'] -cne '0' -or
        $summaryMap['P0G2_RAW_EVENT_FIELDS_EXPORTED'] -cne 'false' -or
        $summaryMap['P0G2_ATTRIBUTION_PROVED'] -cne 'false' -or
        $summaryMap['P0G2_API_CLEANUP_PASSED'] -cne 'true' -or
        $summaryMap['P0G2_COMPLETED'] -cne 'true') {
        throw 'A750P0G2_ABORT_SAFETY_MARKER_MISMATCH'
    }
    if ([int]$observerResult.ExitCode -notin @(0,3)) {
        throw 'A750P0G2_ABORT_OBSERVER_EXIT_CODE'
    }
    foreach ($line in @($observerResult.OutputLines)) {
        Write-Host $line
    }
    Write-Host ('P0G2_OBSERVER_STDOUT_SHA256=' + $observerResult.StdoutSHA256)
    if ($observerResult.StderrSHA256) {
        Write-Host ('P0G2_OBSERVER_STDERR_SHA256=' + $observerResult.StderrSHA256)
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
            if (-not $primaryError) { $primaryError = 'A750P0G2_ABORT_SESSION_CLOSE_FAILED' }
        }
    }
    if ($guestAccessed -and $null -ne $credential) {
        $finalSession = $null
        try {
            $finalSession = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
            $finalGuestState = Invoke-Command -Session $finalSession -ArgumentList $guestDirectory,$expectedExeSha256 -ErrorAction Stop -ScriptBlock {
                param([string]$Directory,[string]$ExpectedExeHash)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
                $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                $principal = New-Object Security.Principal.WindowsPrincipal($identity)
                $files = @()
                $nestedDirectories = @()
                $exeHash = $null
                $observerProcessStillRunning = $false
                $observerPidIdentityMismatch = $false
                if (-not [string]::IsNullOrWhiteSpace($Directory) -and (Test-Path -LiteralPath $Directory -PathType Container)) {
                    $files = @(Get-ChildItem -LiteralPath $Directory -File -Recurse -ErrorAction Stop)
                    $nestedDirectories = @(Get-ChildItem -LiteralPath $Directory -Directory -Recurse -ErrorAction Stop)
                    $allowedNames = @('P0G2-ReadonlyObserver.exe','observer.stdout.txt','observer.stderr.txt','observer.pid.txt')
                    $unexpectedFiles = @($files | Where-Object { $allowedNames -cnotcontains $_.Name })
                    $exe = Join-Path $Directory 'P0G2-ReadonlyObserver.exe'
                    if (Test-Path -LiteralPath $exe -PathType Leaf) {
                        $exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
                    }
                    $pidFile = Join-Path $Directory 'observer.pid.txt'
                    if (Test-Path -LiteralPath $pidFile -PathType Leaf) {
                        $pidText = [IO.File]::ReadAllText($pidFile).Trim()
                        $observerPid = 0
                        if (-not [int]::TryParse($pidText,[ref]$observerPid) -or $observerPid -le 0) {
                            $observerPidIdentityMismatch = $true
                        } else {
                            $running = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $observerPid) -ErrorAction Stop
                            if ($null -ne $running) {
                                if ([string]::Equals([string]$running.ExecutablePath,$exe,[StringComparison]::OrdinalIgnoreCase)) {
                                    $observerProcessStillRunning = $true
                                } else {
                                    $observerPidIdentityMismatch = $true
                                }
                            }
                        }
                    }
                    $matchingObserverProcesses = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
                        Where-Object { [string]::Equals([string]$_.ExecutablePath,$exe,[StringComparison]::OrdinalIgnoreCase) })
                    if ($matchingObserverProcesses.Count -gt 0) {
                        $observerProcessStillRunning = $true
                    }
                } else {
                    $unexpectedFiles = @()
                }
                [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Build = [Environment]::OSVersion.Version.Build
                    PhysicalNICs = $physical.Count
                    IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                    TimeZone = [TimeZoneInfo]::Local.Id
                    UnexpectedFileCount = $unexpectedFiles.Count
                    NestedDirectoryCount = $nestedDirectories.Count
                    ObserverExeSHA256 = $exeHash
                    ObserverProcessStillRunning = $observerProcessStillRunning
                    ObserverPidIdentityMismatch = $observerPidIdentityMismatch
                }
            }
            if ($finalGuestState.ComputerName -cne 'DESKTOP-PKUS0NG' -or
                [int]$finalGuestState.Build -ne 26300 -or
                [int]$finalGuestState.PhysicalNICs -ne 0 -or
                -not [bool]$finalGuestState.IsAdministrator -or
                $finalGuestState.TimeZone -cne 'China Standard Time' -or
                [int]$finalGuestState.UnexpectedFileCount -ne 0 -or
                [int]$finalGuestState.NestedDirectoryCount -ne 0 -or
                [bool]$finalGuestState.ObserverProcessStillRunning -or
                [bool]$finalGuestState.ObserverPidIdentityMismatch -or
                ([string]$finalGuestState.ObserverExeSHA256 -cne $expectedExeSha256)) {
                throw 'A750P0G2_ABORT_FINAL_GUEST_GUARD'
            }
            $finalGuestGuardPassed = $true
        } catch {
            $finalGuestGuardPassed = $false
            $finalGuestGuardError = $_.Exception.Message
            if (-not $primaryError) { $primaryError = 'A750P0G2_ABORT_FINAL_GUEST_GUARD' }
        } finally {
            if ($null -ne $finalSession) {
                try {
                    Remove-PSSession -Session $finalSession -ErrorAction Stop
                } catch {
                    $finalGuestGuardPassed = $false
                    $finalGuestGuardError = 'A750P0G2_ABORT_FINAL_GUEST_SESSION_CLOSE'
                    if (-not $primaryError) { $primaryError = 'A750P0G2_ABORT_FINAL_GUEST_SESSION_CLOSE' }
                }
            }
        }
    } else {
        $finalGuestGuardPassed = $true
    }
    try {
        Assert-A750P0G2HostGuard
        $finalGuardPassed = $true
    } catch {
        $finalGuardPassed = $false
        $finalGuardError = $_.Exception.Message
    }
}

if (-not $finalGuestGuardPassed) {
    throw ('A750P0G2_ABORT_FINAL_GUEST_GUARD: ' + [string]$finalGuestGuardError)
}
if (-not $finalGuardPassed) {
    throw ('A750P0G2_ABORT_FINAL_HOST_GUARD: ' + [string]$finalGuardError)
}
if (-not $sessionClosed) {
    throw 'A750P0G2_ABORT_SESSION_CLOSE_FAILED'
}
if ($primaryError) {
    if ($primaryError -eq 'A750P0G2_ABORT_HOST_TIMEOUT' -and $hostTimeoutCleanupPassed -and $finalGuestGuardPassed) {
        Write-Host 'P0G2_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G2_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G2_REASON=HOST_TIMEOUT'
        Write-Host 'P0G2_TIMEOUT_CLEANUP_CONFIRMED=True'
        Write-Host 'P0G2_FINAL_HOST_GUARD_PASSED=True'
    } elseif ($primaryError -eq 'A750P0G2_ABORT_GUEST_WATCHDOG_TIMEOUT' -and
              $null -ne $observerResult -and $observerResult.ProcessExited -and $finalGuestGuardPassed) {
        Write-Host 'P0G2_FINAL_GUEST_GUARD_PASSED=True'
        Write-Host 'P0G2_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE'
        Write-Host 'P0G2_REASON=GUEST_WATCHDOG_TIMEOUT'
        Write-Host 'P0G2_TIMEOUT_PROCESS_STOP_CONFIRMED=True'
        Write-Host 'P0G2_FINAL_HOST_GUARD_PASSED=True'
    }
    throw $primaryError
}
if ($null -eq $observerResult) {
    throw 'A750P0G2_ABORT_NO_OBSERVER_RESULT'
}
Write-Host 'P0G2_FINAL_GUEST_GUARD_PASSED=True'
Write-Host 'P0G2_FINAL_HOST_GUARD_PASSED=True'
Write-Host 'P0G2_HOST_GUEST_GUARD_PASSED=True'
Write-Host 'P0G2_PREFLIGHT_COMPLETED=True'
Write-Host 'P0G2_PRODUCTION_NO_GO=True'
