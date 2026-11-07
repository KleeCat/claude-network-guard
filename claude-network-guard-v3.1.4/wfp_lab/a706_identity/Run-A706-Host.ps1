param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$control = 'C:\CDKTemp\CNG-A706-Next-0ac39749ce694079b7418b498ff8f12c'
$utf8=New-Object Text.UTF8Encoding($false,$true)
function Get-ProtectedProof {
    $inventory=[IO.File]::ReadAllText((Join-Path $control 'readiness.json'),$utf8)|ConvertFrom-Json
    foreach($prior in @($inventory.VMs|Sort-Object Name)) {
        $vm=Get-VM -Id ([guid]$prior.Id)
        $nics=@(Get-VMNetworkAdapter -VM $vm|Sort-Object Name|ForEach-Object {[ordered]@{Name=$_.Name;SwitchName=$_.SwitchName;SwitchId=[string]$_.SwitchId;MacAddress=$_.MacAddress}})
        $drives=@(Get-VMHardDiskDrive -VM $vm|Sort-Object Path|ForEach-Object {[ordered]@{Path=$_.Path;ControllerType=[string]$_.ControllerType;ControllerNumber=$_.ControllerNumber;ControllerLocation=$_.ControllerLocation}})
        $points=@(Get-VMSnapshot -VM $vm|Sort-Object Id|ForEach-Object {[ordered]@{Id=[string]$_.Id;Name=$_.Name;Type=[string]$_.SnapshotType}})
        if ($vm.Name -cne $prior.Name -or [string]$vm.State -cne $prior.State -or $vm.MemoryStartup -ne $prior.MemoryStartupBytes -or
            ($nics|ConvertTo-Json -Depth 8 -Compress) -cne (@($prior.Adapters|Sort-Object Name)|ConvertTo-Json -Depth 8 -Compress) -or
            ($drives|ConvertTo-Json -Depth 8 -Compress) -cne (@($prior.Disks|Sort-Object Path)|ConvertTo-Json -Depth 8 -Compress) -or
            ($points|ConvertTo-Json -Depth 8 -Compress) -cne (@($prior.Checkpoints|Sort-Object Id)|ConvertTo-Json -Depth 8 -Compress)) {throw 'A706_EXISTING_VM_CHANGED'}
        $labDisk=@()
        if ($vm.Id -in @([guid]'4fd64c9b-5e10-401a-a834-d3996200e315',[guid]'e403742c-3ed6-4148-8a7f-7730d3c88b37')) {
            if ($vm.State -ne 'Off') {throw 'A706_PROTECTED_LAB_NOT_OFF'}
            $labDisk=@(Get-VMHardDiskDrive -VM $vm|Sort-Object Path|ForEach-Object {
                $disk=Get-VHD -Path $_.Path
                [ordered]@{Path=$disk.Path;ParentPath=$disk.ParentPath;Size=$disk.Size;FileSize=$disk.FileSize;Attached=$disk.Attached}
            })
        }
        [ordered]@{Id=[string]$vm.Id;Name=$vm.Name;State=[string]$vm.State;MemoryStartup=$vm.MemoryStartup;Adapters=$nics;Disks=$drives;Checkpoints=$points;ProtectedLabDisk=$labDisk}
    }
}
function Assert-ProtectedUnchanged {
    $current=@(Get-ProtectedProof)
    $baseline=[IO.File]::ReadAllText((Join-Path $control 'a706-protected-baseline.json'),$utf8)|ConvertFrom-Json
    if (($current|ConvertTo-Json -Depth 16 -Compress) -cne (@($baseline.Proof)|ConvertTo-Json -Depth 16 -Compress)) {throw 'A706_PROTECTED_DISK_OR_VM_CHANGED'}
    return ,$current
}

$record = Get-Content -LiteralPath (Join-Path $control 'a706-vm-created.json') -Raw | ConvertFrom-Json
$boot = Get-Content -LiteralPath (Join-Path $control 'a706-boot-complete.json') -Raw | ConvertFrom-Json
$ready = Get-Content -LiteralPath (Join-Path $control 'a706-boot-ready.json') -Raw | ConvertFrom-Json
$hygiene = Get-Content -LiteralPath (Join-Path $control 'a706-setup-clean.json') -Raw | ConvertFrom-Json
if ($record.Schema -cne 'CNG_A706_VM_CREATED_V1' -or $record.Nonce -cne '0ac39749ce694079b7418b498ff8f12c' -or $boot.Schema -cne 'CNG_A706_BOOT_COMPLETE_V1' -or $boot.Id -cne $record.Id -or $boot.Nonce -cne $record.Nonce -or $boot.State -cne 'Off' -or $record.Name -cne 'CNG-A706-Identity-0ac39749' -or $record.Id -cne $ready.Id -or
    $record.Id -cne $hygiene.Id -or -not $hygiene.Hygiene.UnattendedCredentialRemoved -or -not $hygiene.Hygiene.AutoLogonDisabled) { throw 'A706_RUN_BOOT_RECEIPT' }
$runtime = Join-Path $control 'runtime'
$review = Get-Content -LiteralPath (Join-Path $runtime 'runtime-review.json') -Raw | ConvertFrom-Json
$writer = Join-Path $runtime 'CNG-A706-Writer.exe'
$upgrade=Join-Path $runtime 'CNG-A706-Upgrade.exe'
$guest = Join-Path $runtime 'Run-A706-Guest.ps1'
if ($review.Schema -cne 'CNG_A706_RUNTIME_REVIEW_V1' -or $review.Nonce -cnotmatch '^[a-f0-9]{32}$' -or
    $review.WriterSHA256 -cnotmatch '^[A-F0-9]{64}$' -or $review.GuestScriptSHA256 -cnotmatch '^[A-F0-9]{64}$' -or
    $review.WriterBytes -lt 1024 -or $review.WriterBytes -gt 16MB -or $review.UpgradeSHA256 -cnotmatch '^[A-F0-9]{64}$' -or $review.UpgradeBytes -lt 1024 -or $review.UpgradeBytes -gt 16MB -or $review.OwnerNonce -cne '0ac39749ce694079b7418b498ff8f12c') { throw 'A706_RUN_RUNTIME_REVIEW' }
foreach ($path in @($runtime,$writer,$upgrade,$guest)) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'A706_RUN_RUNTIME_REPARSE' }
}
if ((Get-FileHash -LiteralPath $writer).Hash -cne $review.WriterSHA256 -or (Get-Item -LiteralPath $writer).Length -ne $review.WriterBytes -or
    (Get-FileHash -LiteralPath $guest).Hash -cne $review.GuestScriptSHA256 -or (Get-FileHash -LiteralPath $upgrade).Hash -cne $review.UpgradeSHA256 -or (Get-Item -LiteralPath $upgrade).Length -ne $review.UpgradeBytes -or (Get-FileHash -LiteralPath (Join-Path $runtime 'A706.cpp')).Hash -cne $review.SourceSHA256 -or (Get-FileHash -LiteralPath $PSCommandPath).Hash -cne $review.HostScriptSHA256) { throw 'A706_RUN_RUNTIME_PIN' }
function Get-SealedVM([string]$ExpectedState) {
    $current = Get-VM -Id ([guid]$record.Id)
    $drives = @(Get-VMHardDiskDrive -VM $current)
    if ($current.Name -cne 'CNG-A706-Identity-0ac39749' -or $current.State -ne $ExpectedState -or $current.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $current).Count -ne 0 -or @(Get-VMSnapshot -VM $current).Count -ne 0 -or
        $drives.Count -ne 1 -or $drives[0].Path -cne 'D:\Hyper-V\CNG-A706-Identity-20261107-0ac39749ce694079b7418b498ff8f12c\Guest\Guest.vhdx') { throw 'A706_RUN_VM_SCOPE' }
    if ($current.MemoryStartup -ne 1792MB) {throw 'A706_RUN_VM_MEMORY_CONFIG'}
    return $current
}
$null=Assert-ProtectedUnchanged
$vm = Get-SealedVM 'Off'
$free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory
$minimum = [long](($vm.MemoryStartup + 1536MB) / 1KB)
if ($free -lt $minimum) { throw "A706_RUN_MEMORY_GATE_$free" }
$credential = Import-Clixml -LiteralPath (Join-Path $control 'guest-disposable.dpapi.clixml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'CNG-A706-LAB\A706Lab') { throw 'A706_RUN_CREDENTIAL_SCOPE' }
$export = Join-Path $control ("capture-" + $review.Nonce)
$null = New-Item -Path $export -ItemType Directory
foreach($leaf in @('a706-vm-created.json','a706-boot-complete.json','a706-setup-clean.json')) {
    $from=Join-Path $control $leaf;$to=Join-Path $export $leaf
    Copy-Item -LiteralPath $from -Destination $to
    if ((Get-FileHash -LiteralPath $from).Hash -cne (Get-FileHash -LiteralPath $to).Hash) {throw 'A706_BOUNDARY_RECORD_COPY'}
}
$session = $null
$started = $false
$failure = $null
$shutdownFailure = $null
$receipt = $null
$pre = @{VMNICs=0;VM=[string]$vm.Id;State=[string]$vm.State;FreeKiB=$free;RequiredKiB=$minimum;Protected=@(Get-ProtectedProof);Switches=@(Get-VMSwitch|Sort-Object Name|Select-Object Name,Id,SwitchType);UTC=[DateTime]::UtcNow.ToString('o')}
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
    if ($null -eq $session) { throw 'A706_RUN_PS_DIRECT' }
    $prepared = Invoke-Command -Session $session -FilePath $guest -ArgumentList 'Prepare',([string]$review.Nonce),([string]$review.WriterSHA256),([long]$review.WriterBytes),([string]$review.UpgradeSHA256),([long]$review.UpgradeBytes),([string]$review.OwnerNonce)
    $runDir = "C:\CNG-A706\$($review.Nonce)"
    if ($prepared.Directory -cne $runDir -or $prepared.Scope.Hostname -cne 'CNG-A706-LAB') { throw 'A706_RUN_GUEST_PREPARATION' }
    Copy-Item -LiteralPath $writer -Destination (Join-Path $runDir 'CNG-A706-Writer.exe') -ToSession $session
    Copy-Item -LiteralPath $upgrade -Destination (Join-Path $runDir 'CNG-A706-Upgrade.exe') -ToSession $session
    $null = Get-SealedVM 'Running'
    $receipt = Invoke-Command -Session $session -FilePath $guest -ArgumentList 'Run',([string]$review.Nonce),([string]$review.WriterSHA256),([long]$review.WriterBytes),([string]$review.UpgradeSHA256),([long]$review.UpgradeBytes),([string]$review.OwnerNonce)
    if ($receipt.Nonce -cne $review.Nonce -or $receipt.Directory -cne $runDir) { throw 'A706_RUN_GUEST_RECEIPT' }
    $stored = @{}
    foreach ($field in @('Nonce','Directory','Before','After','Copies','WriterPID','StartedUTC','FinishedUTC','TimedOut','ExitCode','Failure','Stdout','Stderr','Absence','AbsenceResult','ChildReceipts','ChildCount','CaseCount','BranchCount','Collection','FinalCopies')) {
        $stored[$field] = $receipt.$field
    }
    $stored | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $export 'guest-runtime.json') -Encoding UTF8
    foreach ($stream in @($receipt.Stdout,$receipt.Stderr,$receipt.Absence,$receipt.ChildReceipts)) {
        if ($stream.Name -cnotin @('a706-native.stdout.txt','a706-native.stderr.txt','a706-absence.txt','a706-child-receipts.zip') -or $stream.SHA256 -cnotmatch '^[A-F0-9]{64}$' -or $stream.Bytes -gt 2MB) { throw 'A706_RUN_STREAM_SCOPE' }
        $local = Join-Path $export $stream.Name
        Copy-Item -LiteralPath (Join-Path $runDir $stream.Name) -Destination $local -FromSession $session
        if ((Get-FileHash -LiteralPath $local).Hash -cne $stream.SHA256 -or (Get-Item -LiteralPath $local).Length -ne $stream.Bytes) { throw 'A706_RUN_STREAM_TRANSFER' }
    }
    if (@($receipt.FinalCopies).Count -ne 5) {throw 'A706_FINAL_PE_COUNT'}
    foreach($proof in @($receipt.FinalCopies)) {
        if ($proof.Name -cnotin @('CNG-A706-Writer.exe','CNG-A706-Upgrade.exe','CNG-A706-A.exe','CNG-A706-B.exe','CNG-A706-C.exe')) {throw 'A706_FINAL_PE_NAME'}
        $expected=if($proof.Name -cin @('CNG-A706-A.exe','CNG-A706-Upgrade.exe')) {$review.UpgradeSHA256} else {$review.WriterSHA256}
        if ($proof.SHA256 -cne $expected) {throw 'A706_FINAL_PE_VERSION'}
        $local=Join-Path $export $proof.Name
        Copy-Item -LiteralPath (Join-Path $runDir $proof.Name) -Destination $local -FromSession $session
        if ((Get-FileHash -LiteralPath $local).Hash -cne $proof.SHA256 -or (Get-Item -LiteralPath $local).Length -ne $proof.Bytes) {throw 'A706_FINAL_PE_TRANSFER'}
    }
    $null = Get-SealedVM 'Running'
    if ($receipt.TimedOut -or $null -ne $receipt.Failure -or $receipt.ExitCode -ne 0 -or $receipt.Stdout.Bytes -eq 0 -or $receipt.Stderr.Bytes -ne 0 -or
        $receipt.AbsenceResult.ExitCode -ne 0 -or -not $receipt.AbsenceResult.Matches -or -not $receipt.AbsenceResult.EmptyStderr -or $receipt.ChildCount -ne 29 -or $receipt.CaseCount -ne 24 -or $receipt.BranchCount -ne 5 -or $receipt.Collection.Original -ne $receipt.Collection.Restored -or $receipt.Collection.Prepared -ne 1 -or -not $receipt.AbsenceResult.IndependentCollectionMatches) { throw 'A706_RUN_NATIVE_VERDICT' }
} catch {
    $failure = @{ErrorId=[string]$_.FullyQualifiedErrorId;Message=[string]$_.Exception.Message;Line=$_.InvocationInfo.ScriptLineNumber}
    if ($null -ne $session) {
        foreach($leaf in @('a706-native.stdout.txt','a706-native.stderr.txt','a706-absence.txt','a706-child-receipts.zip')) {
            if (-not (Test-Path -LiteralPath (Join-Path $export $leaf))) {
                try {Copy-Item -LiteralPath (Join-Path ("C:\CNG-A706\"+$review.Nonce) $leaf) -Destination (Join-Path $export $leaf) -FromSession $session -ErrorAction Stop} catch {}
            }
        }
    }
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
$null=Assert-ProtectedUnchanged
@{Nonce=[string]$review.Nonce;WriterSHA256=[string]$review.WriterSHA256;VM=[string]$post.Id;VMNICs=0;State=[string]$post.State;Failure=$failure;ShutdownFailure=$shutdownFailure;Protected=@(Get-ProtectedProof);Switches=@(Get-VMSwitch|Sort-Object Name|Select-Object Name,Id,SwitchType);UTC=[DateTime]::UtcNow.ToString('o')} |
    ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $export 'host-runtime.json') -Encoding UTF8
if ($null -ne $failure -or $null -ne $shutdownFailure) { throw 'A706_RUN_CAPTURE_OR_SHUTDOWN' }
