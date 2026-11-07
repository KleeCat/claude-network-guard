param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$control = 'C:\CDKTemp\CNG-A704-IPC-20261107'
$record = Get-Content -LiteralPath (Join-Path $control 'guest-vm-created.json') -Raw | ConvertFrom-Json
$boot = Get-Content -LiteralPath (Join-Path $control '004.finished.json') -Raw | ConvertFrom-Json
$ready = Get-Content -LiteralPath (Join-Path $control 'guest-boot-ready.json') -Raw | ConvertFrom-Json
$hygiene = Get-Content -LiteralPath (Join-Path $control 'guest-setup-clean.json') -Raw | ConvertFrom-Json
if (-not $boot.Succeeded -or $record.Name -cne 'CNG-A704-IPC' -or $record.Id -cne $ready.Id -or
    $record.Id -cne $hygiene.Id -or -not $hygiene.Hygiene.UnattendedCredentialRemoved -or -not $hygiene.Hygiene.AutoLogonDisabled) { throw 'A704_RUN_BOOT_RECEIPT' }
$runtime = Join-Path $control 'runtime'
$review = Get-Content -LiteralPath (Join-Path $runtime 'runtime-review.json') -Raw | ConvertFrom-Json
$writer = Join-Path $runtime 'CNG-A704-Writer.exe'
$guest = Join-Path $runtime 'Guest-RunA704.ps1'
if ($review.Schema -cne 'CNG_A704_RUNTIME_REVIEW_V1' -or $review.Nonce -cnotmatch '^[a-f0-9]{32}$' -or
    $review.WriterSHA256 -cnotmatch '^[A-F0-9]{64}$' -or $review.GuestScriptSHA256 -cnotmatch '^[A-F0-9]{64}$' -or
    $review.WriterBytes -lt 1024 -or $review.WriterBytes -gt 16MB) { throw 'A704_RUN_RUNTIME_REVIEW' }
foreach ($path in @($runtime,$writer,$guest)) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'A704_RUN_RUNTIME_REPARSE' }
}
if ((Get-FileHash -LiteralPath $writer).Hash -cne $review.WriterSHA256 -or (Get-Item -LiteralPath $writer).Length -ne $review.WriterBytes -or
    (Get-FileHash -LiteralPath $guest).Hash -cne $review.GuestScriptSHA256) { throw 'A704_RUN_RUNTIME_PIN' }
function Get-SealedVM([string]$ExpectedState) {
    $current = Get-VM -Id ([guid]$record.Id)
    $drives = @(Get-VMHardDiskDrive -VM $current)
    if ($current.Name -cne 'CNG-A704-IPC' -or $current.State -ne $ExpectedState -or $current.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $current).Count -ne 0 -or @(Get-VMSnapshot -VM $current).Count -ne 0 -or
        $drives.Count -ne 1 -or $drives[0].Path -cne 'D:\Hyper-V\CNG-A704-IPC-20261107\Guest\Guest.vhdx') { throw 'A704_RUN_VM_SCOPE' }
    return $current
}
$vm = Get-SealedVM 'Off'
$free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory
$minimum = [long](($vm.MemoryStartup + 1536MB) / 1KB)
if ($free -lt $minimum) { throw "A704_RUN_MEMORY_GATE_$free" }
$credential = Import-Clixml -LiteralPath (Join-Path $control 'guest-disposable.dpapi.clixml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'CNG-A704-IPC\A704Lab') { throw 'A704_RUN_CREDENTIAL_SCOPE' }
$export = Join-Path $control ("capture-" + $review.Nonce)
$null = New-Item -Path $export -ItemType Directory
$session = $null
$started = $false
$failure = $null
$shutdownFailure = $null
$receipt = $null
$pre = @{HostNICs=0;VM=[string]$vm.Id;State=[string]$vm.State;FreeKiB=$free;RequiredKiB=$minimum;UTC=[DateTime]::UtcNow.ToString('o')}
$null = $pre | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $export 'host-preflight.json') -Encoding UTF8
try {
    Start-VM -VM $vm | Out-Null
    $started = $true
    $deadline = [DateTime]::UtcNow.AddMinutes(5)
    while ($null -eq $session -and [DateTime]::UtcNow -lt $deadline) {
        $null = Get-SealedVM 'Running'
        try { $session = New-PSSession -VMId $vm.Id -Credential $credential }
        catch { Start-Sleep -Seconds 5 }
    }
    if ($null -eq $session) { throw 'A704_RUN_PS_DIRECT' }
    $prepared = Invoke-Command -Session $session -FilePath $guest -ArgumentList 'Prepare',([string]$review.Nonce),([string]$review.WriterSHA256),([long]$review.WriterBytes)
    $runDir = "C:\CNG-A704-Lab\$($review.Nonce)"
    if ($prepared.Directory -cne $runDir -or $prepared.Scope.Hostname -cne 'CNG-A704-IPC') { throw 'A704_RUN_GUEST_PREPARATION' }
    Copy-Item -LiteralPath $writer -Destination (Join-Path $runDir 'CNG-A704-Writer.exe') -ToSession $session
    $null = Get-SealedVM 'Running'
    $receipt = Invoke-Command -Session $session -FilePath $guest -ArgumentList 'Run',([string]$review.Nonce),([string]$review.WriterSHA256),([long]$review.WriterBytes)
    if ($receipt.Nonce -cne $review.Nonce -or $receipt.Directory -cne $runDir) { throw 'A704_RUN_GUEST_RECEIPT' }
    $stored = @{}
    foreach ($field in @('Nonce','Directory','Before','After','Copies','WriterPID','StartedUTC','FinishedUTC','TimedOut','ExitCode','Failure','Stdout','Stderr','Absence','AbsenceResult','ChildReceipts','ChildCount')) {
        $stored[$field] = $receipt.$field
    }
    $stored | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $export 'guest-runtime.json') -Encoding UTF8
    foreach ($stream in @($receipt.Stdout,$receipt.Stderr,$receipt.Absence,$receipt.ChildReceipts)) {
        if ($stream.Name -cnotin @('a704-native.stdout.txt','a704-native.stderr.txt','a704-absence.txt','a704-child-receipts.zip') -or $stream.SHA256 -cnotmatch '^[A-F0-9]{64}$' -or $stream.Bytes -gt 2MB) { throw 'A704_RUN_STREAM_SCOPE' }
        $local = Join-Path $export $stream.Name
        Copy-Item -LiteralPath (Join-Path $runDir $stream.Name) -Destination $local -FromSession $session
        if ((Get-FileHash -LiteralPath $local).Hash -cne $stream.SHA256 -or (Get-Item -LiteralPath $local).Length -ne $stream.Bytes) { throw 'A704_RUN_STREAM_TRANSFER' }
    }
    $null = Get-SealedVM 'Running'
    if ($receipt.TimedOut -or $null -ne $receipt.Failure -or $receipt.ExitCode -ne 0 -or $receipt.Stdout.Bytes -eq 0 -or $receipt.Stderr.Bytes -ne 0 -or
        $receipt.AbsenceResult.ExitCode -ne 0 -or -not $receipt.AbsenceResult.Matches -or -not $receipt.AbsenceResult.EmptyStderr -or $receipt.ChildCount -ne 112) { throw 'A704_RUN_NATIVE_VERDICT' }
} catch {
    $failure = @{ErrorId=[string]$_.FullyQualifiedErrorId;Message=[string]$_.Exception.Message;Line=$_.InvocationInfo.ScriptLineNumber}
} finally {
    if ($null -ne $session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    if ($started) {
        try {
            $current = Get-SealedVM 'Running'
            Stop-VM -VM $current -Confirm:$false
        } catch { $shutdownFailure = [string]$_.FullyQualifiedErrorId }
    }
    $credential.Password.Dispose()
}
$post = Get-SealedVM 'Off'
@{Nonce=[string]$review.Nonce;WriterSHA256=[string]$review.WriterSHA256;VM=[string]$post.Id;HostNICs=0;State=[string]$post.State;Failure=$failure;ShutdownFailure=$shutdownFailure;UTC=[DateTime]::UtcNow.ToString('o')} |
    ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $export 'host-runtime.json') -Encoding UTF8
if ($null -ne $failure -or $null -ne $shutdownFailure) { throw 'A704_RUN_CAPTURE_OR_SHUTDOWN' }
