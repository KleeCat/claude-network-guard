# Dormant HOST helpers for the exact offline Guest experiment. No entry action.
# Policy code is returned as a ScriptBlock and runs only through PowerShell
# Direct in the approved Guest. This file never imports the native policy library
# into the HOST process. Software waits do not establish an OS hard deadline.
Set-StrictMode -Version Latest
$script:CFA1HostScriptPath=$PSCommandPath

function ConvertFrom-CFA1Json {
    param([Parameter(Mandatory=$true,ValueFromPipeline=$true)][string]$InputObject)
    process {
        # Timestamp text is evidence. Never repair a DateTime after parsing: that
        # loses the original spelling and could bypass the strict UTC validator.
        $converter=Get-Command Microsoft.PowerShell.Utility\ConvertFrom-Json -CommandType Cmdlet -ErrorAction Stop
        if($converter.Parameters.ContainsKey('DateKind')){
            return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -DateKind String -ErrorAction Stop
        }
        if($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1){
            return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -ErrorAction Stop
        }
        throw 'CFA1_JSON_RUNTIME_REQUIRES_WINDOWS_POWERSHELL_51_OR_POWERSHELL_75'
    }
}

function Test-CFA1HostInteger {
    param($Value,[long]$Minimum,[long]$Maximum)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and
        $Value -ge $Minimum -and $Value -le $Maximum)
}

function Assert-CFA1HostSnapshot {
    param($Snapshot)
    if($null -eq $Snapshot){throw 'CFA1_HOST_SNAPSHOT_MISSING'}
    $names=@('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw',
        'PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')
    foreach($name in $names){
        if($Snapshot -is [Collections.IDictionary]){
            if(-not $Snapshot.Contains($name)){throw 'CFA1_HOST_SNAPSHOT_FIELD'}
        } elseif(@($Snapshot.PSObject.Properties.Name) -cnotcontains $name){throw 'CFA1_HOST_SNAPSHOT_FIELD'}
    }
    if($Snapshot.ConnectionGuid -cne '0CCE9226-69AE-11D9-BED3-505054503030' -or
        $Snapshot.PacketDropGuid -cne '0CCE9225-69AE-11D9-BED3-505054503030' -or
        $Snapshot.UserSid -isnot [string] -or $Snapshot.UserSid -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$'){
        throw 'CFA1_HOST_SNAPSHOT_IDENTITY'
    }
    foreach($prefix in @('Connection','PacketDrop','Effective')){
        $raw=$Snapshot.($prefix+'Raw');$semantic=$Snapshot.($prefix+'Semantic')
        if(-not (Test-CFA1HostInteger $raw 0 4) -or -not (Test-CFA1HostInteger $semantic 0 3)){
            throw 'CFA1_HOST_SNAPSHOT_MASK_TYPE'
        }
        $expected=[int]$raw;if($expected -eq 4){$expected=0}
        if($semantic -ne $expected){throw 'CFA1_HOST_SNAPSHOT_MASK_MEANING'}
    }
    [DateTime]$captured=[DateTime]::MinValue
    if($Snapshot.CapturedUtc -isnot [string] -or
        -not [DateTime]::TryParseExact($Snapshot.CapturedUtc,'o',[Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind,[ref]$captured) -or $captured.Kind -ne [DateTimeKind]::Utc){
        throw 'CFA1_HOST_SNAPSHOT_TIME'
    }
}

function ConvertTo-CFA1HostSnapshot {
    param($Snapshot)
    Assert-CFA1HostSnapshot $Snapshot
    $record=[ordered]@{}
    foreach($name in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw',
        'PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')){$record[$name]=$Snapshot.$name}
    # PowerShell Direct adds transport metadata. Only these ten observed policy
    # fields enter the immutable Guest request and its strict shape validator.
    return [pscustomobject]$record
}

function Test-CFA1HostPolicyRestored {
    param($Before,$After)
    Assert-CFA1HostSnapshot $Before
    Assert-CFA1HostSnapshot $After
    # The API can report disabled policy as raw0 or raw4. This admission compares
    # semantics while retaining both raw observations in the saved evidence.
    return ($Before.ConnectionGuid -ceq $After.ConnectionGuid -and
        $Before.PacketDropGuid -ceq $After.PacketDropGuid -and $Before.UserSid -ceq $After.UserSid -and
        $Before.ConnectionSemantic -eq $After.ConnectionSemantic -and
        $Before.PacketDropRaw -eq $After.PacketDropRaw -and $Before.PacketDropSemantic -eq $After.PacketDropSemantic -and
        $Before.EffectiveSemantic -eq $After.EffectiveSemantic)
}

function Assert-CFA1HostExactVm {
    param([string]$RequiredState,[switch]$AllowContainmentState)
    if(($RequiredState -cnotin @('Off','Running') -and -not $AllowContainmentState) -or $RequiredState -cnotmatch '^[A-Za-z]{2,32}$'){throw 'CFA1_HOST_VM_STATE_ARGUMENT'}
    $vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
    $vm=Get-VM -Id $vmId -ErrorAction Stop
    $drives=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $old=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnapshots=@(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $oldConnected=@(Get-VMNetworkAdapter -VM $old -ErrorAction Stop | Where-Object{-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if([string]$vm.Id -cne [string]$vmId -or $vm.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$vm.State -cne $RequiredState -or $adapters.Count -ne 0 -or $drives.Count -ne 1 -or
        -not [string]::Equals([string]$drives[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
        $dvd.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
        $snapshots.Count -ne 1 -or [string]$snapshots[0].Id -cne 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f' -or
        $snapshots[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or [string]$old.State -cne 'Off' -or
        $oldSnapshots.Count -ne 1 -or [string]$oldSnapshots[0].Id -cne 'ab477f2d-9128-49e1-925b-4986a78e5d5b' -or
        $oldConnected.Count -ne 0){throw 'CFA1_HOST_EXACT_VM_ISOLATION_CHANGED'}
    return [pscustomobject]@{VmId=[string]$vmId;Name=$vm.Name;State=[string]$vm.State;
        Adapters=$adapters.Count;Disk=[string]$drives[0].Path;CheckpointId=[string]$snapshots[0].Id;
        OriginalState=[string]$old.State;OriginalCheckpointId=[string]$oldSnapshots[0].Id;
        Utc=[DateTime]::UtcNow.ToString('o')}
}

function Invoke-CFA1HostRecoveryBeforeOff {
    param([Collections.IDictionary]$State,[Collections.IDictionary]$Actions)
    # Actions are operator-created closures, never serialized request commands.
    # Their real implementation uses the exact VMId above. Fakes exercise the
    # same sequencing without Hyper-V, credentials, processes or audit access.
    foreach($name in @('CancelNativeAndWait','RestoreGuestPolicy','QueryGuestPolicy','PersistRecovery','StopVm','RestoreMemory')){
        if(-not $Actions.Contains($name) -or $Actions[$name] -isnot [scriptblock]){throw 'CFA1_HOST_RECOVERY_ACTION_SET'}
    }
    foreach($name in @('MutationPossible','BeforeExported','NativeRequested','NativeCompletionVerified','CoordinatorLaunchAttempted','CoordinatorCompletionVerified','WatchdogCompletionVerified','VmStartAttempted')){
        if(-not $State.Contains($name) -or $State[$name] -isnot [bool]){throw 'CFA1_HOST_RECOVERY_STATE_TYPE'}
    }
    if(-not $State.Contains('PrimaryError') -or ($null -ne $State.PrimaryError -and $State.PrimaryError -isnot [string])){throw 'CFA1_HOST_PRIMARY_TYPE'}
    $errors=New-Object 'Collections.Generic.List[string]'
    $record=[ordered]@{Schema='CNG_CFA1_HOST_RECOVERY_V1';PrimaryError=$State.PrimaryError;CleanupErrors=@();
        NativeCompletionVerified=$State.NativeCompletionVerified;CoordinatorCompletionVerified=$State.CoordinatorCompletionVerified;WatchdogCompletionVerified=$State.WatchdogCompletionVerified;PolicyObservedOriginal=$false;RestoreAttempted=$false;PolicyRestored=$false;
        IndependentFinalSnapshot=$null;GuestRestoreResult=$null;RecoveryPersisted=$false;VmOffAttempted=$false;
        VmOffConfirmed=$false;MemoryRestored=$false;Success=$false;ProductionAuthorized=$false;HardDeadlineProved=$false}
    if(($State.NativeRequested -and -not $record.NativeCompletionVerified) -or ($State.CoordinatorLaunchAttempted -and (-not $record.CoordinatorCompletionVerified -or -not $record.WatchdogCompletionVerified))){
        try{
            $cancel=& $Actions.CancelNativeAndWait
            if($null -eq $cancel){throw 'CFA1_HOST_CANCELLATION_UNVERIFIED'}
            if($State.CoordinatorLaunchAttempted){
                if($cancel.CoordinatorCompletionVerified -isnot [bool] -or -not $cancel.CoordinatorCompletionVerified){throw 'CFA1_HOST_COORDINATOR_COMPLETION_UNKNOWN'}
                $record.CoordinatorCompletionVerified=$true;$State.CoordinatorCompletionVerified=$true
                if($cancel.WatchdogCompletionVerified -isnot [bool] -or -not $cancel.WatchdogCompletionVerified){throw 'CFA1_HOST_WATCHDOG_COMPLETION_UNKNOWN'}
                $record.WatchdogCompletionVerified=$true;$State.WatchdogCompletionVerified=$true
            }
            if($State.NativeRequested){
                if($cancel.NativeCompletionVerified -isnot [bool] -or -not $cancel.NativeCompletionVerified){throw 'CFA1_HOST_NATIVE_COMPLETION_UNKNOWN'}
                $record.NativeCompletionVerified=$true;$State.NativeCompletionVerified=$true
            }
        }catch{$errors.Add('NATIVE_CANCEL:'+ $_.Exception.Message)}
    }
    if($State.MutationPossible){
        try{
            if(-not $State.BeforeExported){throw 'CFA1_HOST_BEFORE_NOT_EXPORTED'}
            Assert-CFA1HostSnapshot $State.Before
            $record.RestoreAttempted=$true
            $restore=& $Actions.RestoreGuestPolicy
            $record.GuestRestoreResult=$restore
            if($null -eq $restore -or $restore.PolicyRestored -isnot [bool] -or -not $restore.PolicyRestored){
                throw 'CFA1_HOST_GUEST_RESTORE_UNVERIFIED'
            }
            if($restore.Success -isnot [bool] -or -not $restore.Success -or
                $null -ne $restore.PrimaryError -or @($restore.CleanupErrors).Count){throw 'CFA1_HOST_GUEST_RESTORE_ERROR'}
        }catch{$errors.Add('POLICY_RESTORE:'+ $_.Exception.Message)}
        # A failed restore invocation may still have changed policy. Always make
        # a separate observation; an exception never initializes this to true.
        try{
            if(-not $State.BeforeExported){throw 'CFA1_HOST_BEFORE_NOT_EXPORTED'}
            $after=& $Actions.QueryGuestPolicy
            $record.IndependentFinalSnapshot=$after
            $record.PolicyObservedOriginal=Test-CFA1HostPolicyRestored $State.Before $after
            if(-not $record.PolicyObservedOriginal){throw 'CFA1_HOST_FINAL_POLICY_DIFFERS'}
            if($State.CoordinatorLaunchAttempted -and (-not $record.CoordinatorCompletionVerified -or -not $record.WatchdogCompletionVerified)){throw 'CFA1_HOST_COORDINATOR_OR_WATCHDOG_MAY_STILL_ARM'}
            $record.PolicyRestored=$true
        }catch{$record.PolicyRestored=$false;$errors.Add('POLICY_FINAL_QUERY:'+ $_.Exception.Message)}
    } else {
        # No policy mutation was authorized/attempted. This is an explicit scope
        # fact, not a fabricated restoration observation.
        $record.PolicyRestored=$false
    }
    $record.CleanupErrors=@($errors.ToArray())
    try{& $Actions.PersistRecovery ([pscustomobject]$record) | Out-Null;$record.RecoveryPersisted=$true}
    catch{$errors.Add('RECOVERY_PERSIST:'+ $_.Exception.Message)}
    # Even failed restoration is attempted and recorded before containment.
    # VM shutdown does not restore persistent audit policy and cannot erase the
    # separate PolicyRestored=false disposition.
    if($State.VmStartAttempted){
        $record.VmOffAttempted=$true
        try{
            $off=& $Actions.StopVm
            if($null -eq $off -or $off.VmOffConfirmed -isnot [bool] -or -not $off.VmOffConfirmed){throw 'CFA1_HOST_VM_OFF_UNVERIFIED'}
            $record.VmOffConfirmed=$true
        }catch{$errors.Add('VM_OFF:'+ $_.Exception.Message)}
    }
    try{
        if($State.VmStartAttempted -and -not $record.VmOffConfirmed){throw 'CFA1_HOST_MEMORY_REQUIRES_CONFIRMED_OFF'}
        $memory=& $Actions.RestoreMemory
        if($null -eq $memory -or $memory.MemoryRestored -isnot [bool] -or -not $memory.MemoryRestored){throw 'CFA1_HOST_MEMORY_UNVERIFIED'}
        $record.MemoryRestored=$true
    }catch{$errors.Add('MEMORY_RESTORE:'+ $_.Exception.Message)}
    $record.CleanupErrors=@($errors.ToArray())
    $record.Success=($null -eq $record.PrimaryError -and $errors.Count -eq 0 -and
        (-not $State.NativeRequested -or $record.NativeCompletionVerified) -and
        (-not $State.CoordinatorLaunchAttempted -or ($record.CoordinatorCompletionVerified -and $record.WatchdogCompletionVerified)) -and
        (-not $State.MutationPossible -or $record.PolicyRestored) -and
        (-not $State.VmStartAttempted -or $record.VmOffConfirmed) -and $record.MemoryRestored -and $record.RecoveryPersisted)
    return [pscustomobject]$record
}

function Get-CFA1HostGuestPolicyScript {
    # Called ONLY with Invoke-Command -Session for the exact zero-NIC VM.
    # Observe precedes request creation. Restore validates the HOST-exported
    # prelaunch request hash and baseline, so loss before the coordinator writes
    # its operation cannot disable the independent recovery path.
    return {
        param([string]$StageRoot,[string]$Nonce,[string]$NativeSha256,[string]$ExpectedGuestSid,
            [string]$Action,[string]$ExpectedRequestSha256,[string]$BeforeJson)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        # PowerShell Direct serializes this block without HOST function scope.
        function ConvertFrom-CFA1Json {
            param([Parameter(Mandatory=$true,ValueFromPipeline=$true)][string]$InputObject)
            process {
                $converter=Get-Command Microsoft.PowerShell.Utility\ConvertFrom-Json -CommandType Cmdlet -ErrorAction Stop
                if($converter.Parameters.ContainsKey('DateKind')){
                    return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -DateKind String -ErrorAction Stop
                }
                if($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1){
                    return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -ErrorAction Stop
                }
                throw 'CFA1_JSON_RUNTIME_REQUIRES_WINDOWS_POWERSHELL_51_OR_POWERSHELL_75'
            }
        }
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $NativeSha256 -cnotmatch '^[A-F0-9]{64}$' -or
            $Action -cnotin @('Observe','Restore')){throw 'CFA1_GUEST_RECOVERY_ARGUMENTS'}
        $expected=Join-Path $env:LOCALAPPDATA ('CNG-TcpTuple-Audit-V1-'+$Nonce)
        if($StageRoot -cne $expected -or [IO.Path]::GetFullPath($StageRoot) -cne $StageRoot){throw 'CFA1_GUEST_RECOVERY_STAGE'}
        $cursor=$StageRoot
        while($cursor){
            $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_GUEST_RECOVERY_REPARSE'}
            $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
        }
        $path=Join-Path $StageRoot 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'
        $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $NativeSha256){throw 'CFA1_GUEST_RECOVERY_NATIVE_HASH'}
            if(((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_GUEST_RECOVERY_NATIVE_REPARSE'}
            $tokens=$null;$errors=$null
            $ast=[Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($path),[ref]$tokens,[ref]$errors)
            if(@($errors).Count){throw 'CFA1_GUEST_RECOVERY_NATIVE_PARSE'}
            foreach($definition in @($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})){
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            $null=Assert-CFA1GuestGuard -ExpectedGuestSid $ExpectedGuestSid
            if($Action -ceq 'Observe'){return Get-CFA1PolicySnapshot}
            if($ExpectedRequestSha256 -cnotmatch '^[A-F0-9]{64}$' -or $BeforeJson.Length -gt 8192){throw 'CFA1_GUEST_RECOVERY_OPERATION_ARGUMENTS'}
            $operationPath=Join-Path $StageRoot 'request.json'
            $opPin=[IO.File]::Open($operationPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                if($opPin.Length -lt 1 -or $opPin.Length -gt 131072){throw 'CFA1_GUEST_RECOVERY_REQUEST_SIZE'}
                if((Get-FileHash -LiteralPath $operationPath -Algorithm SHA256).Hash -cne $ExpectedRequestSha256){throw 'CFA1_GUEST_RECOVERY_OPERATION_HASH'}
                if(((Get-Item -LiteralPath $operationPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_GUEST_RECOVERY_OPERATION_REPARSE'}
                $operation=[IO.File]::ReadAllText($operationPath)|ConvertFrom-CFA1Json
                $before=$BeforeJson|ConvertFrom-CFA1Json
                if($operation.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_REQUEST_V1' -or $operation.Nonce -cne $Nonce -or
                    $operation.NativeLibrarySha256 -cne $NativeSha256 -or $operation.ExpectedGuestSid -cne $ExpectedGuestSid){throw 'CFA1_GUEST_RECOVERY_OPERATION_BINDING'}
                foreach($name in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw',
                    'PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')){
                    if($operation.ExpectedBefore.$name -cne $before.$name){throw 'CFA1_GUEST_RECOVERY_BEFORE_BINDING'}
                }
                $lease=Get-CFA1LeaseSemantic -Snapshot $before
                # A launch might fail before arming. Only the watchdog's durable
                # own-mutation intent permits a write-capable fallback. A drift
                # that merely equals the planned lease is not owned by this run.
                $allowSet=$false
                $watchdogOperation=Join-Path $StageRoot 'watchdog-operation.json'
                $mutationPath=Join-Path $StageRoot 'watchdog-mutation.json'
                if((Test-Path -LiteralPath $watchdogOperation -PathType Leaf) -and (Test-Path -LiteralPath $mutationPath -PathType Leaf)){
                    foreach($file in @($watchdogOperation,$mutationPath)){
                        $item=Get-Item -LiteralPath $file -Force
                        if($item.Length -lt 1 -or $item.Length -gt 65536 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_GUEST_RECOVERY_MUTATION_FILE'}
                    }
                    $opRaw=[IO.File]::ReadAllBytes($watchdogOperation);$sha=[Security.Cryptography.SHA256]::Create()
                    try{$opHash=[BitConverter]::ToString($sha.ComputeHash($opRaw)).Replace('-','')}finally{$sha.Dispose()}
                    $wdOperation=[Text.Encoding]::UTF8.GetString($opRaw)|ConvertFrom-CFA1Json
                    $mutation=[IO.File]::ReadAllText($mutationPath)|ConvertFrom-CFA1Json
                    if($wdOperation.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $wdOperation.Nonce -cne $Nonce -or
                        $wdOperation.StageRoot -cne $StageRoot -or $wdOperation.NativeLibrarySha256 -cne $NativeSha256 -or
                        $wdOperation.WatchdogSha256 -cne $operation.WatchdogSha256 -or
                        $wdOperation.GuestScriptSha256 -cne $operation.GuestScriptSha256 -or
                        $wdOperation.RunnerSha256 -cne $operation.RunnerSha256 -or
                        $wdOperation.ExpectedGuestSid -cne $ExpectedGuestSid -or $wdOperation.LeaseSemantic -ne $lease -or
                        $mutation.Schema -cne 'CNG_CFA1_WATCHDOG_MUTATION_V1' -or $mutation.Nonce -cne $Nonce -or
                        $mutation.OperationSha256 -cne $opHash -or $mutation.MutationMayHaveHappened -isnot [bool] -or
                        -not $mutation.MutationMayHaveHappened -or $mutation.LeaseSemantic -ne $lease){throw 'CFA1_GUEST_RECOVERY_MUTATION_BINDING'}
                    foreach($name in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')){
                        if($wdOperation.Before.$name -cne $before.$name){throw 'CFA1_GUEST_RECOVERY_MUTATION_BEFORE'}
                    }
                    $allowSet=$true
                }
                return Restore-CFA1ConnectionPolicy -Before $before -LeaseSemantic $lease -AllowSet:$allowSet
            }finally{$opPin.Dispose()}
        }finally{$pin.Dispose()}
    }
}

function Write-CFA1HostNewBytes {
    param([string]$Path,[byte[]]$Bytes)
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
function Write-CFA1HostNewJson {
    param([string]$Path,$Value)
    Write-CFA1HostNewBytes $Path ([Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Depth 64 -Compress)))
}
function Get-CFA1HostSha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}finally{$sha.Dispose()}
}
function Get-CFA1HostGuestEvidenceScript {
    return {
        param([string]$Root,[string]$Nonce)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or
            $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-TcpTuple-Audit-V1-'+$Nonce))){throw 'CFA1_EVIDENCE_STAGE'}
        $files=New-Object 'Collections.Generic.List[object]';$total=0L
        foreach($name in @('watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json',
            'watchdog-enabled.json','coordinator-enabled.json','rehearsal-exit.json','native-completion.json',
            'watchdog-finished.json','result.json','coordinator.stdout.txt','coordinator.stderr.txt')){
            $path=Join-Path $Root $name
            if(-not (Test-Path -LiteralPath $path -PathType Leaf)){continue}
            if(((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_EVIDENCE_REPARSE'}
            $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                if($stream.Length -gt 8388608){throw 'CFA1_EVIDENCE_FILE_BOUND'}
                $raw=[IO.File]::ReadAllBytes($path);$total+=$raw.Length
                if($total -gt 12582912){throw 'CFA1_EVIDENCE_TOTAL_BOUND'}
                $sha=[Security.Cryptography.SHA256]::Create()
                try{$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
                $files.Add([pscustomobject]@{Name=$name;Bytes=$raw.Length;Sha256=$hash;ContentBase64=[Convert]::ToBase64String($raw)})
            }finally{$stream.Dispose()}
        }
        return [pscustomobject]@{Nonce=$Nonce;Files=@($files.ToArray());CoordinatorExited=$global:CFA1HostCoordinator.HasExited;
            CoordinatorExitCode=$(if($global:CFA1HostCoordinator.HasExited){$global:CFA1HostCoordinator.ExitCode}else{$null})}
    }
}
function Save-CFA1HostEvidenceEnvelope {
    param($Envelope,[string]$Nonce,[string]$OutputRoot,[switch]$AllowExisting)
    $allowed=@('watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','watchdog-enabled.json',
        'coordinator-enabled.json','rehearsal-exit.json','native-completion.json','watchdog-finished.json','result.json',
        'coordinator.stdout.txt','coordinator.stderr.txt')
    # PowerShell Direct deserializes an object[] property as ArrayList. Accept
    # only these materialized collection implementations, bounded before any
    # enumeration. General IEnumerable/IList admission could execute arbitrary
    # enumerators or accept strings, dictionaries and scalar wrappers.
    $files=$Envelope.Files
    $materialized=($null -ne $files -and (($files -is [Array] -and $files.Rank -eq 1) -or
        ($files -is [Collections.ArrayList] -and $files.GetType() -eq [Collections.ArrayList]) -or
        ($files -is [Collections.Generic.List[object]] -and $files.GetType() -eq [Collections.Generic.List[object]])))
    if($Envelope.Nonce -cne $Nonce -or $Envelope.CoordinatorExited -isnot [bool] -or
        -not $materialized -or $files.Count -gt $allowed.Count){throw 'CFA1_HOST_EVIDENCE_ENVELOPE'}
    $decoded=@{};$seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal);$total=0L
    foreach($row in $files){
        if($row.Name -isnot [string] -or $row.Name -cnotin $allowed -or -not $seen.Add($row.Name) -or
            -not (Test-CFA1HostInteger $row.Bytes 0 8388608) -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            $row.ContentBase64 -isnot [string] -or $row.ContentBase64.Length -gt 11184812){throw 'CFA1_HOST_EVIDENCE_FILE_SHAPE'}
        $raw=[Convert]::FromBase64String($row.ContentBase64);$total+=$raw.Length
        if($total -gt 12582912 -or $raw.Length -ne $row.Bytes -or (Get-CFA1HostSha256 $raw) -cne $row.Sha256){throw 'CFA1_HOST_EVIDENCE_HASH_OR_BOUND'}
        $path=Join-Path $OutputRoot $row.Name
        if($AllowExisting -and (Test-Path -LiteralPath $path -PathType Leaf)){
            $item=Get-Item -LiteralPath $path -Force
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -ne $raw.Length -or
                (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $row.Sha256){throw 'CFA1_HOST_EXISTING_EVIDENCE_CHANGED'}
        }else{Write-CFA1HostNewBytes $path $raw}
        if($row.Name.EndsWith('.json',[StringComparison]::Ordinal)){$decoded[$row.Name]=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-CFA1Json}
    }
    return $decoded
}
function Assert-CFA1HostExperimentEvidence {
    param([Collections.IDictionary]$Decoded,$Operation,$Before,$Launch,[string]$OperationHash,$CoordinatorExitCode)
    if(-not (Test-CFA1HostInteger $CoordinatorExitCode 0 ([int]::MaxValue))){throw 'CFA1_HOST_COORDINATOR_EXIT_TYPE'}
    foreach($name in @('watchdog-operation.json','watchdog-prepared.json','watchdog-enabled.json','coordinator-enabled.json','watchdog-finished.json')){
        if(-not $Decoded.Contains($name)){throw ('CFA1_HOST_REQUIRED_EVIDENCE:'+ $name)}
    }
    $op=$Decoded['watchdog-operation.json'];$prepared=$Decoded['watchdog-prepared.json'];$enabled=$Decoded['watchdog-enabled.json']
    $independent=$Decoded['coordinator-enabled.json'];$finished=$Decoded['watchdog-finished.json']
    $mode='Traffic';$leaseMs=240000;if($Operation.Mode -ceq 'RestoreRehearsal'){$mode='Rehearsal';$leaseMs=5000}
    $lease=([int]$Before.ConnectionSemantic -bor 2);$changed=($lease -ne $Before.ConnectionSemantic)
    if($op.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $op.Nonce -cne $Operation.Nonce -or
        $op.Mode -cne $mode -or $op.StageRoot -cne $Operation.GuestStageRoot -or
        $op.ParentPid -ne $Launch.Pid -or [string]$op.ParentCreatedFileTime -cne [string]$Launch.CreatedFileTime -or
        -not [string]::Equals($op.ParentImagePath,$Launch.ImagePath,[StringComparison]::OrdinalIgnoreCase) -or $op.ExpectedGuestSid -cne $Operation.ExpectedGuestSid -or
        $op.LeaseSemantic -ne $lease -or $op.LeaseMs -ne $leaseMs){throw 'CFA1_HOST_WATCHDOG_OPERATION_BINDING'}
    $hashByName=@{};foreach($row in $Operation.Payload){$hashByName[$row.Name]=$row.Sha256}
    foreach($pair in @(@('NativeLibrarySha256','NATIVE'),@('WatchdogSha256','WATCHDOG'),@('GuestScriptSha256','GUEST'),@('RunnerSha256','RUNNER'))){
        $sourceName='A750P0-CONNECTION-FAILURE-AUDIT-V1-'+$pair[1]+'.ps1'
        if($pair[1] -cin @('WATCHDOG','GUEST')){$sourceName='A750P0-TCP-TUPLE-AUDIT-V1-'+$pair[1]+'.ps1'}
        if($op.($pair[0]) -cne $hashByName[$sourceName]){throw 'CFA1_HOST_WATCHDOG_SOURCE_BINDING'}
    }
    Assert-CFA1HostSnapshot $op.Before
    foreach($field in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')){
        if($op.Before.$field -cne $Before.$field -or $prepared.Before.$field -cne $Before.$field){throw 'CFA1_HOST_WATCHDOG_BEFORE_BINDING'}
    }
    foreach($pair in @(@($prepared,'PREPARED'),@($enabled,'ENABLED'),@($finished,'FINISHED'))){
        $receipt=$pair[0];$kind=$pair[1]
        if($receipt.Schema -cne ('CNG_CFA1_WATCHDOG_'+$kind+'_V1') -or $receipt.Nonce -cne $Operation.Nonce -or $receipt.OperationSha256 -cne $OperationHash){throw 'CFA1_HOST_WATCHDOG_RECEIPT_BINDING'}
        $identity=$receipt.WatchdogIdentity
        if(-not (Test-CFA1HostInteger $identity.Pid 1 ([int]::MaxValue)) -or $identity.Pid -eq $Launch.Pid -or
            [string]$identity.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or -not [string]::Equals($identity.ImagePath,$Launch.ImagePath,[StringComparison]::OrdinalIgnoreCase) -or
            $identity.Pid -ne $prepared.WatchdogIdentity.Pid -or [string]$identity.CreatedFileTime -cne [string]$prepared.WatchdogIdentity.CreatedFileTime){throw 'CFA1_HOST_WATCHDOG_IDENTITY_BINDING'}
    }
    if($prepared.Prepared -isnot [bool] -or -not $prepared.Prepared -or $prepared.LeaseSemantic -ne $lease -or
        $prepared.LeaseMs -ne $leaseMs -or $enabled.Enabled -isnot [bool] -or -not $enabled.Enabled -or
        $enabled.Changed -isnot [bool] -or $enabled.Changed -ne $changed -or
        $finished.Prepared -isnot [bool] -or -not $finished.Prepared -or $finished.Enabled -isnot [bool] -or -not $finished.Enabled -or
        $finished.Changed -isnot [bool] -or $finished.Changed -ne $changed -or
        $finished.PolicyRestored -isnot [bool] -or -not $finished.PolicyRestored -or
        $finished.PacketDropUnchanged -isnot [bool] -or -not $finished.PacketDropUnchanged){throw 'CFA1_HOST_WATCHDOG_POLICY_CLAIMS'}
    if($independent.Schema -cne 'CNG_CFA1_COORDINATOR_ENABLED_V1' -or $independent.Nonce -cne $Operation.Nonce -or
        $independent.OperationSha256 -cne $OperationHash){throw 'CFA1_HOST_INDEPENDENT_ENABLED_BINDING'}
    foreach($snapshot in @($enabled.Snapshot,$independent.Snapshot)){
        Assert-CFA1HostSnapshot $snapshot
        if($snapshot.UserSid -cne $Before.UserSid -or $snapshot.ConnectionSemantic -ne $lease -or
            ($snapshot.EffectiveSemantic -band 2) -ne 2 -or ($snapshot.EffectiveSemantic -band 1) -ne ($Before.EffectiveSemantic -band 1) -or
            $snapshot.PacketDropRaw -ne $Before.PacketDropRaw -or $snapshot.PacketDropSemantic -ne $Before.PacketDropSemantic){throw 'CFA1_HOST_ENABLED_SNAPSHOT'}
    }
    if(-not (Test-CFA1HostPolicyRestored $Before $finished.FinalSnapshot)){throw 'CFA1_HOST_WATCHDOG_FINAL_SNAPSHOT'}
    if($changed){
        if(-not $Decoded.Contains('watchdog-mutation.json')){throw 'CFA1_HOST_OWN_MUTATION_INTENT_MISSING'}
        $intent=$Decoded['watchdog-mutation.json']
        if($intent.Schema -cne 'CNG_CFA1_WATCHDOG_MUTATION_V1' -or $intent.Nonce -cne $Operation.Nonce -or
            $intent.OperationSha256 -cne $OperationHash -or $intent.MutationMayHaveHappened -isnot [bool] -or
            -not $intent.MutationMayHaveHappened -or $intent.LeaseSemantic -ne $lease){throw 'CFA1_HOST_OWN_MUTATION_INTENT_BINDING'}
    }
    foreach($field in @('UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')){
        if($finished.$field -isnot [bool] -or $finished.$field -ne $false){throw 'CFA1_HOST_WATCHDOG_BROAD_CLAIM'}
    }
    if($Operation.Mode -ceq 'RestoreRehearsal'){
        if(-not $Decoded.Contains('rehearsal-exit.json') -or $Decoded.Contains('native-completion.json') -or $Decoded.Contains('result.json')){throw 'CFA1_HOST_REHEARSAL_TRAFFIC_EVIDENCE'}
        $exit=$Decoded['rehearsal-exit.json']
        if($CoordinatorExitCode -ne 73 -or $finished.Reason -cne 'ParentExited' -or $finished.PrimaryError -cne 'CFA1_PARENTEXITED' -or
            @($finished.CleanupErrors).Count -or $finished.RehearsalRestorationVerified -isnot [bool] -or -not $finished.RehearsalRestorationVerified -or
            $finished.Success -isnot [bool] -or $finished.Success -ne $false -or $finished.NativeCompletion -cne 'Unverified' -or
            $exit.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1' -or $exit.Nonce -cne $Operation.Nonce -or $exit.Mode -cne 'RestoreRehearsal' -or
            $exit.OperationSha256 -cne $OperationHash -or $exit.Classification -cne 'REHEARSAL_INTENTIONAL_COORDINATOR_EXIT' -or
            $exit.NativeAttempted -isnot [bool] -or $exit.NativeAttempted -ne $false -or
            $null -ne $exit.Native -or $null -ne $exit.NativeRunner -or $null -ne $exit.ActiveWindow -or $null -ne $exit.Security5157){throw 'CFA1_HOST_REHEARSAL_NOT_ESTABLISHED'}
    }else{
        if($CoordinatorExitCode -ne 0 -or $finished.Success -isnot [bool] -or -not $finished.Success -or
            $finished.Reason -cne 'NormalStop' -or $finished.NativeCompletion -cne 'Verified' -or
            $null -ne $finished.PrimaryError -or @($finished.CleanupErrors).Count -or -not $Decoded.Contains('result.json')){throw 'CFA1_HOST_EXECUTE_DISPOSITION'}
        if(-not $Decoded.Contains('native-completion.json')){throw 'CFA1_HOST_NATIVE_COMPLETION_MISSING'}
        $completion=$Decoded['native-completion.json'];$result=$Decoded['result.json']
        if($completion.Schema -cne 'CNG_CFA1_NATIVE_COMPLETION_V1' -or $completion.Nonce -cne $Operation.Nonce -or
            $completion.OperationSha256 -cne $OperationHash -or $completion.NativeCompletion -cne 'Verified' -or
            $null -ne $completion.PrimaryError -or @($completion.CleanupErrors).Count){throw 'CFA1_HOST_NATIVE_COMPLETION_BINDING'}
        foreach($field in @('NativeAttempted','ContainmentVerified','WatchdogOutsideJobBeforeResume','WatchdogOutsideJobAfterEmpty')){
            if($completion.$field -isnot [bool] -or -not $completion.$field){throw 'CFA1_HOST_NATIVE_COMPLETION_CLAIM'}
        }
        if($result.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1' -or $result.Nonce -cne $Operation.Nonce -or $result.Mode -cne 'Execute' -or
            $result.OperationSha256 -cne $OperationHash -or $result.NativeCompletion -cne 'Verified' -or
            $result.Success -isnot [bool] -or -not $result.Success -or $null -ne $result.PrimaryError -or @($result.CleanupErrors).Count){throw 'CFA1_HOST_GUEST_RESULT_DISPOSITION'}
        foreach($field in @('WatchdogPrepared','WatchdogEnabled','NativeAttempted','PolicyRestored','PacketDropUnchanged')){
            if($result.$field -isnot [bool] -or -not $result.$field){throw 'CFA1_HOST_GUEST_RESULT_CLAIM'}
        }
        foreach($runner in @($result.NativeRunner,$completion.RunnerResult)){
            foreach($field in @('Started','ContainmentVerified','WatchdogIdentityHeld','WatchdogOutsideJobBeforeResume','WatchdogOutsideJobAfterEmpty')){
                if($runner.$field -isnot [bool] -or -not $runner.$field){throw 'CFA1_HOST_RUNNER_CLAIM'}
            }
            if($runner.TimedOut -isnot [bool] -or $runner.TimedOut -ne $false -or $null -ne $runner.PrimaryError -or @($runner.CleanupErrors).Count){throw 'CFA1_HOST_RUNNER_ERROR'}
        }
        foreach($field in @('ProcessIdentityProved','HardDeadlineProved','ProductionAuthorized')){
            if($result.$field -isnot [bool] -or $result.$field -ne $false){throw 'CFA1_HOST_GUEST_BROAD_CLAIM'}
        }
        if($result.Native.AuditPolicyChanged -isnot [bool] -or $result.Native.AuditPolicyChanged -ne $false -or
            $result.AuditPolicyChangedByLease -isnot [bool] -or $result.AuditPolicyChangedByLease -ne $changed){throw 'CFA1_HOST_LEASE_CHANGE_SCOPE'}
    }
}

function Invoke-CFA1HostBoundedCommand {
    [CmdletBinding()]
    param($Session,[scriptblock]$ScriptBlock,[object[]]$ArgumentList,
        [ValidateRange(1,30)][int]$TimeoutSeconds,[Collections.Generic.List[object]]$PendingJobs,
        [Collections.Generic.List[string]]$CleanupErrors)
    $remoteJob=Invoke-Command -Session $Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -AsJob -ErrorAction Stop
    $PendingJobs.Add($remoteJob)
    $primary=$null;$values=New-Object 'Collections.Generic.List[object]'
    try{
        if($null -eq (Wait-Job -Job $remoteJob -Timeout $TimeoutSeconds -ErrorAction Stop)){throw 'CFA1_HOST_REMOTE_SOFTWARE_WAIT_TIMEOUT'}
        if([string]$remoteJob.State -cnotin @('Completed','Failed','Stopped')){throw 'CFA1_HOST_REMOTE_NONTERMINAL_RETURN'}
        Receive-Job -Job $remoteJob -ErrorAction Stop|ForEach-Object{$values.Add($_)}
    }catch{$primary=$_}
    finally{
        if([string]$remoteJob.State -cin @('Completed','Failed','Stopped')){
            try{Remove-Job -Job $remoteJob -Force -ErrorAction Stop;$null=$PendingJobs.Remove($remoteJob)}
            catch{
                if($null -ne $CleanupErrors){$CleanupErrors.Add('REMOTE_JOB_RELEASE:'+ $_.Exception.Message)}
                elseif($null -eq $primary){$primary=$_}
            }
        }
    }
    if($null -ne $primary){throw $primary}
    return $values.ToArray()
}

# Exact closed descriptor for one reviewed TCP tuple experiment build. It is
# data, never an arbitrary executable, entrypoint or scriptblock selector.
function Assert-CFA1TcpTupleProperties {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('TCP_TUPLE_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('TCP_TUPLE_SHAPE_'+$Label)}}
}
function Test-CFA1TcpTupleInteger {
    param($Value,[long]$Minimum,[long]$Maximum)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and $Value -ge $Minimum -and $Value -le $Maximum)
}
function Assert-CFA1TcpTupleDescriptor {
    param($Value)
    Assert-CFA1TcpTupleProperties $Value @('BuildNonce','RequestRoot','RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256','SourceManifestSha256','ToolBindings') 'DESCRIPTOR'
    if($Value.BuildNonce -isnot [string] -or $Value.BuildNonce -cnotmatch '^[a-f0-9]{32}$' -or
       $Value.RequestRoot -isnot [string] -or $Value.RequestRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-A750P0-TcpTuple-Diagnostic-V1-Package-'+$Value.BuildNonce)){
        throw 'TCP_TUPLE_BUILD_ROOT'
    }
    foreach($field in @('RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256','SourceManifestSha256')){
        if($Value.$field -isnot [string] -or $Value.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'TCP_TUPLE_DESCRIPTOR_PIN'}
    }
    if($Value.DriverSha256 -cne '848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131' -or
       $Value.ReaderSha256 -cne 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C'){
        throw 'TCP_TUPLE_FIXED_DRIVER_READER'
    }
    if($Value.ToolBindings -isnot [Array] -or @($Value.ToolBindings).Count -ne 2){throw 'TCP_TUPLE_TOOL_SET'}
    $toolNonce=$null
    for($index=0;$index -lt 2;$index++){
        $tool=$Value.ToolBindings[$index];$role=@('Target','NonTarget')[$index]
        Assert-CFA1TcpTupleProperties $tool @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'TOOL'
        if($tool.Role -cne $role -or $tool.Path -isnot [string] -or
           $tool.Path -cnotmatch '^C:\\Users\\Kleecat\\AppData\\Local\\CNG-A750P0-Diagnostic-Preparation-([a-f0-9]{32})\\build\\CNG-TcpTupleProbe-Diagnostic-V1-(Target|NonTarget)\.exe$'){
            throw 'TCP_TUPLE_TOOL_PATH'
        }
        $capturedNonce=$Matches[1];$capturedRole=$Matches[2]
        if($capturedRole -cne $role -or ($null -ne $toolNonce -and $toolNonce -cne $capturedNonce)){throw 'TCP_TUPLE_TOOL_PREPARATION'}
        $toolNonce=$capturedNonce
        if(-not (Test-CFA1TcpTupleInteger $tool.Bytes 512 2097152) -or
           -not (Test-CFA1TcpTupleInteger $tool.AppIdBytes 2 8192) -or ($tool.AppIdBytes % 2) -ne 0 -or
           $tool.Sha256 -isnot [string] -or $tool.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
           $tool.AppIdSha256 -isnot [string] -or $tool.AppIdSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TCP_TUPLE_TOOL_IDENTITY'}
    }
    if($Value.ToolBindings[0].Sha256 -ceq $Value.ToolBindings[1].Sha256 -or
       $Value.ToolBindings[0].AppIdSha256 -ceq $Value.ToolBindings[1].AppIdSha256){throw 'TCP_TUPLE_DISTINCT_TOOL_IDENTITIES'}
}
function Assert-CFA1TcpTupleRowsEqual {
    param($Actual,$Expected,[string[]]$Fields,[string]$Label)
    if($Actual -isnot [Array] -or $Expected -isnot [Array] -or $Actual.Count -ne $Expected.Count){throw ('TCP_TUPLE_ROWS_'+$Label)}
    for($index=0;$index -lt $Expected.Count;$index++){
        Assert-CFA1TcpTupleProperties $Actual[$index] $Fields $Label
        Assert-CFA1TcpTupleProperties $Expected[$index] $Fields $Label
        foreach($field in $Fields){
            if($Actual[$index].$field -cne $Expected[$index].$field -or
               $Actual[$index].$field.GetType() -ne $Expected[$index].$field.GetType()){throw ('TCP_TUPLE_ROWS_'+$Label)}
        }
    }
}
function Assert-CFA1TcpTupleStaticReceipt {
    param($Receipt,$Descriptor)
    Assert-CFA1TcpTupleDescriptor $Descriptor
    if($Receipt.schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_REVIEW_V1' -or
       $Receipt.mode -cne 'BuildOnly' -or $Receipt.build_nonce -cne $Descriptor.BuildNonce -or
       $Receipt.request_sha256 -cne $Descriptor.RequestSha256 -or $Receipt.source_manifest_sha256 -cne $Descriptor.SourceManifestSha256 -or
       $Receipt.exact_build_result_sha256 -cne $Descriptor.BuildResultSha256 -or $Receipt.exact_exe_sha256 -cne $Descriptor.ExeSha256){
        throw 'TCP_TUPLE_STATIC_RECEIPT_BINDING'
    }
    foreach($field in @('object_format_passed','pe_protections_passed','imports_passed','fixed_stack_frames_passed')){
        if($Receipt.$field -isnot [bool] -or $Receipt.$field -ne $true){throw 'TCP_TUPLE_STATIC_RECEIPT_PASS'}
    }
    foreach($field in @('persisted_guest_result_bytes_read_by_reviewer','guest_api_observations_independently_requeried','host_executed_images','candidate_executed','guest_accessed_by_reviewer','wfp_or_audit_changed_by_reviewer','production_authorized')){
        if($Receipt.$field -isnot [bool] -or $Receipt.$field -ne $false){throw 'TCP_TUPLE_STATIC_RECEIPT_LIMIT'}
    }
    Assert-CFA1TcpTupleRowsEqual $Receipt.tool_bindings $Descriptor.ToolBindings @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'TOOLS'
    if($Receipt.sources -isnot [Array] -or $Receipt.sources.Count -ne 19){throw 'TCP_TUPLE_STATIC_SOURCE_COUNT'}
}

function Invoke-CFA1HostAction {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][PSCredential]$Credential,[Parameter(Mandatory=$true)][string]$ControlRoot,
        [Parameter(Mandatory=$true)][string]$OperationPath,[Parameter(Mandatory=$true)][string]$ExpectedOperationSha256)
    $ErrorActionPreference='Stop'
    if($ExpectedOperationSha256 -cnotmatch '^[A-F0-9]{64}$' -or
        $ControlRoot -cnotmatch '^C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}$' -or
        [IO.Path]::GetDirectoryName($OperationPath) -cne $ControlRoot){throw 'CFA1_HOST_ACTION_ARGUMENTS'}
    $pins=New-Object 'Collections.Generic.List[object]';$cleanup=New-Object 'Collections.Generic.List[string]'
    $state=@{MutationPossible=$false;BeforeExported=$false;Before=$null;NativeRequested=$false;NativeCompletionVerified=$false;CoordinatorLaunchAttempted=$false;CoordinatorCompletionVerified=$false;WatchdogCompletionVerified=$false;
        VmStartAttempted=$false;PrimaryError=$null;MemoryTouched=$false;MemoryBefore=$null;EmergencyVmOff=$false}
    $remoteJobs=New-Object 'Collections.Generic.List[object]'
    $sourceBinding=$null;$session=$null;$requestHash=$null;$operation=$null;$tag=$null;$evidence=$null;$guestResult=$null;$recovery=$null
    try{
        $pins.Add([IO.File]::Open($OperationPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        if($pins[0].Length -lt 1 -or $pins[0].Length -gt 65536 -or
            (Get-FileHash -LiteralPath $OperationPath -Algorithm SHA256).Hash -cne $ExpectedOperationSha256){throw 'CFA1_HOST_OPERATION_HASH'}
        $operation=[IO.File]::ReadAllText($OperationPath)|ConvertFrom-CFA1Json
        Assert-CFA1TcpTupleProperties $operation @('Schema','Nonce','Mode','VmId','ExpectedGuestSid','GuestStageRoot','AutomaticRetry','ProductionAuthorized','Payload','TcpTupleV1','RehearsalReceiptPath','RehearsalReceiptSha256') 'HOST_OPERATION'
        Assert-CFA1TcpTupleDescriptor $operation.TcpTupleV1
        if($operation.Schema -cne 'CNG_TCP_TUPLE_AUDIT_HOST_OPERATION_V1' -or $operation.Nonce -cnotmatch '^[a-f0-9]{32}$' -or
            $operation.Mode -cnotin @('RestoreRehearsal','Execute') -or
            $operation.VmId -cne '4fd64c9b-5e10-401a-a834-d3996200e315' -or
            $operation.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or
            $operation.GuestStageRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-TcpTuple-Audit-V1-'+$operation.Nonce) -or
            $operation.AutomaticRetry -isnot [bool] -or $operation.AutomaticRetry -ne $false -or
            $operation.ProductionAuthorized -isnot [bool] -or $operation.ProductionAuthorized -ne $false){throw 'CFA1_HOST_OPERATION_BINDING'}
        $tag='tcp-tuple-audit-v1-'+$operation.Nonce
        if($OperationPath -cne (Join-Path $ControlRoot ($tag+'-operation.json'))){throw 'CFA1_HOST_OPERATION_PATH'}
        $inputRoot=Join-Path $ControlRoot ($tag+'-input')
        $outputRoot=Join-Path $ControlRoot ($tag+'-evidence')
        if(Test-Path -LiteralPath $outputRoot){throw 'CFA1_HOST_OUTPUT_REUSE'}
        [IO.Directory]::CreateDirectory($outputRoot)|Out-Null
        $payloadNames=@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1',
            'A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',
            'A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1','A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1','tcp-tuple-static-receipt.json')
        if($operation.Payload -isnot [Array] -or @($operation.Payload).Count -ne $payloadNames.Count){throw 'CFA1_HOST_PAYLOAD_SET'}
        $uploads=New-Object 'Collections.Generic.List[object]';$sourceHashes=@{}
        for($index=0;$index -lt $payloadNames.Count;$index++){
            $row=$operation.Payload[$index]
            if($row.Name -cne $payloadNames[$index] -or -not (Test-CFA1HostInteger $row.Bytes 1 131072) -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_HOST_PAYLOAD_SHAPE'}
            $path=Join-Path $inputRoot $row.Name
            $cursor=$path
            while($cursor){
                if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_HOST_INPUT_REPARSE'}
                $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
            }
            $pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $raw=[IO.File]::ReadAllBytes($path)
            if($raw.Length -ne $row.Bytes -or (Get-CFA1HostSha256 $raw) -cne $row.Sha256){throw 'CFA1_HOST_PAYLOAD_HASH'}
            $sourceHashes[$row.Name]=$row.Sha256
            $uploads.Add([pscustomobject]@{Name=$row.Name;Sha256=$row.Sha256;ContentBase64=[Convert]::ToBase64String($raw)})
        }
        foreach($pair in @(@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97'),
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1','7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'),
            @('A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1',$operation.TcpTupleV1.DriverSha256),
            @('A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1',$operation.TcpTupleV1.ReaderSha256),
            @('tcp-tuple-static-receipt.json',$operation.TcpTupleV1.StaticReceiptSha256))){
            if($sourceHashes[$pair[0]] -cne $pair[1]){throw 'TCP_TUPLE_HOST_PAYLOAD_PIN'}
        }
        $staticReceipt=[IO.File]::ReadAllText((Join-Path $inputRoot 'tcp-tuple-static-receipt.json'))|ConvertFrom-CFA1Json
        Assert-CFA1TcpTupleStaticReceipt $staticReceipt $operation.TcpTupleV1
        $sourceBinding=[pscustomobject][ordered]@{
            HostModuleSha256=(Get-FileHash -LiteralPath $script:CFA1HostScriptPath -Algorithm SHA256).Hash
            NativeLibrarySha256=$sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1']
            RunnerSha256=$sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1']
            WatchdogSha256=$sourceHashes['A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1']
            GuestScriptSha256=$sourceHashes['A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1']
            DriverSha256=$operation.TcpTupleV1.DriverSha256
            RequestSha256=$operation.TcpTupleV1.RequestSha256
            BuildResultSha256=$operation.TcpTupleV1.BuildResultSha256
            ExeSha256=$operation.TcpTupleV1.ExeSha256
            StaticReceiptSha256=$operation.TcpTupleV1.StaticReceiptSha256
            SourceManifestSha256=$operation.TcpTupleV1.SourceManifestSha256
        }
        if($operation.Mode -ceq 'Execute'){
            if($operation.RehearsalReceiptPath -cnotmatch '^C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}\\tcp-tuple-audit-v1-[a-f0-9]{32}-finished\.json$' -or
                $operation.RehearsalReceiptSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_HOST_REHEARSAL_PREREQUISITE_PATH'}
            $pins.Add([IO.File]::Open($operation.RehearsalReceiptPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            if((Get-FileHash -LiteralPath $operation.RehearsalReceiptPath -Algorithm SHA256).Hash -cne $operation.RehearsalReceiptSha256){throw 'CFA1_HOST_REHEARSAL_PREREQUISITE_HASH'}
            $rehearsal=[IO.File]::ReadAllText($operation.RehearsalReceiptPath)|ConvertFrom-CFA1Json
            Assert-CFA1TcpTupleProperties $rehearsal.SourceBinding @($sourceBinding.PSObject.Properties.Name) 'REHEARSAL_SOURCE_BINDING'
            foreach($field in @($sourceBinding.PSObject.Properties.Name)){
                if($rehearsal.SourceBinding.$field -isnot [string] -or $rehearsal.SourceBinding.$field -cne $sourceBinding.$field){throw 'TCP_TUPLE_REHEARSAL_SOURCE_MISMATCH'}
            }
            if($rehearsal.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $rehearsal.Nonce -ceq $operation.Nonce -or
               [IO.Path]::GetDirectoryName($operation.RehearsalReceiptPath) -cne $ControlRoot -or
               [IO.Path]::GetFileName($operation.RehearsalReceiptPath) -cne ('tcp-tuple-audit-v1-'+$rehearsal.Nonce+'-finished.json')){throw 'TCP_TUPLE_REHEARSAL_IDENTITY'}
            if($rehearsal.Schema -cne 'CNG_TCP_TUPLE_AUDIT_HOST_FINISHED_V1' -or $rehearsal.Mode -cne 'RestoreRehearsal' -or
                $rehearsal.RehearsalAccepted -isnot [bool] -or -not $rehearsal.RehearsalAccepted -or
                $rehearsal.Recovery.PolicyRestored -isnot [bool] -or -not $rehearsal.Recovery.PolicyRestored -or
                $null -ne $rehearsal.PrimaryError -or @($rehearsal.CleanupErrors).Count -or
                $rehearsal.Recovery.VmOffConfirmed -isnot [bool] -or -not $rehearsal.Recovery.VmOffConfirmed -or
                $rehearsal.Recovery.MemoryRestored -isnot [bool] -or -not $rehearsal.Recovery.MemoryRestored){throw 'CFA1_HOST_REHEARSAL_NOT_ACCEPTED'}
        }
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-before.json')) (Assert-CFA1HostExactVm 'Off')
        $memory=Get-VMMemory -VM (Get-VM -Id ([guid]$operation.VmId)) -ErrorAction Stop
        $state.MemoryBefore=[pscustomobject]@{Startup=[long]$memory.Startup;Minimum=[long]$memory.Minimum;Maximum=[long]$memory.Maximum;
            DynamicMemoryEnabled=[bool]$memory.DynamicMemoryEnabled;Buffer=[int]$memory.Buffer;Priority=[int]$memory.Priority}
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        if($memory.DynamicMemoryEnabled -or [long]$memory.Startup -ne 4294967296L -or [long]$os.FreePhysicalMemory -lt 3145728L){throw 'CFA1_HOST_MEMORY_PREFLIGHT_REQUIRES_REVIEW'}
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-memory-before.json')) $state.MemoryBefore
        $state.MemoryTouched=$true
        Set-VMMemory -VM (Get-VM -Id ([guid]$operation.VmId)) -StartupBytes 2147483648L -ErrorAction Stop
        $during=Get-VMMemory -VM (Get-VM -Id ([guid]$operation.VmId)) -ErrorAction Stop
        if([long]$during.Startup -ne 2147483648L){throw 'CFA1_HOST_TEMP_MEMORY'}
        foreach($field in @('Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')){if($during.$field -ne $state.MemoryBefore.$field){throw 'CFA1_HOST_TEMP_MEMORY_OTHER_FIELD'}}
        $state.VmStartAttempted=$true
        Start-VM -VM (Get-VM -Id ([guid]$operation.VmId)) -Confirm:$false -ErrorAction Stop|Out-Null
        $null=Assert-CFA1HostExactVm 'Running'
        $null=Wait-VM -VM (Get-VM -Id ([guid]$operation.VmId)) -For Heartbeat -Timeout 60 -ErrorAction Stop
        Start-Sleep -Seconds 30
        $session=New-PSSession -VMId ([guid]$operation.VmId) -Credential $Credential -ErrorAction Stop
        # Stage only fixed source/text names; no exported image runs on HOST.
        $null=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 30 -ArgumentList $operation.GuestStageRoot,$operation.Nonce,@($uploads.ToArray()),$operation.ExpectedGuestSid -ScriptBlock {
            param($Root,$Nonce,$Files,$Sid)
            $ErrorActionPreference='Stop';Set-StrictMode -Version Latest
            if($env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or $env:LOCALAPPDATA -cne 'C:\Users\Kleecat\AppData\Local' -or
                $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-TcpTuple-Audit-V1-'+$Nonce)) -or $Nonce -cnotmatch '^[a-f0-9]{32}$'){
                throw 'CFA1_UPLOAD_EXACT_GUEST'
            }
            $cursor=$env:LOCALAPPDATA
            while($cursor){if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CFA1_UPLOAD_REPARSE'};$next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next}
            $reservation=[IO.File]::Open($Root+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{
                if(Test-Path -LiteralPath $Root){throw 'CFA1_UPLOAD_STAGE_EXISTS'}
                $actual=[Security.Principal.WindowsIdentity]::GetCurrent()
                try{if($actual.User.Value -cne $Sid){throw 'CFA1_UPLOAD_SID'}}finally{$actual.Dispose()}
                $acl=New-Object Security.AccessControl.DirectorySecurity
                $owner=New-Object Security.Principal.SecurityIdentifier($Sid)
                $acl.SetOwner($owner);$acl.SetAccessRuleProtection($true,$false)
                foreach($principal in @($owner,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))){
                    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
                }
                [IO.Directory]::CreateDirectory($Root,$acl)|Out-Null
                foreach($row in $Files){
                    if($row.Name -cnotmatch '^(?:A750P0-CONNECTION-FAILURE-AUDIT-V1-(?:NATIVE|RUNNER)\.ps1|A750P0-TCP-TUPLE-AUDIT-V1-(?:WATCHDOG|GUEST)\.ps1|A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST\.ps1|A750P0-DIAGNOSTIC-SECURITY5157-READ\.ps1|tcp-tuple-static-receipt\.json)$'){
                        throw 'CFA1_UPLOAD_NAME'
                    }
                    $raw=[Convert]::FromBase64String($row.ContentBase64)
                    if($raw.Length -lt 1 -or $raw.Length -gt 131072){throw 'CFA1_UPLOAD_BYTES'}
                    $sha=[Security.Cryptography.SHA256]::Create();try{$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
                    if($hash -cne $row.Sha256){throw 'CFA1_UPLOAD_HASH'}
                    $stream=[IO.File]::Open((Join-Path $Root $row.Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                    try{$stream.Write($raw,0,$raw.Length);$stream.Flush($true)}finally{$stream.Dispose()}
                }
            }finally{$reservation.Dispose()}
        } -ErrorAction Stop
        $policyScript=Get-CFA1HostGuestPolicyScript
        $nativeHash=$sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1']
        $before=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock $policyScript -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$nativeHash,$operation.ExpectedGuestSid,'Observe','','' -ErrorAction Stop
        $before=ConvertTo-CFA1HostSnapshot $before
        $state.Before=$before
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-policy-before.json')) $before
        $state.BeforeExported=$true
        $request=[ordered]@{Schema='CNG_TCP_TUPLE_AUDIT_GUEST_REQUEST_V1';Nonce=$operation.Nonce;Mode=$operation.Mode;
            ExpectedGuestSid=$operation.ExpectedGuestSid;ExpectedBefore=$before;NativeLibrarySha256=$nativeHash;
            WatchdogSha256=$sourceHashes['A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1'];
            GuestScriptSha256=$sourceHashes['A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1'];
            RunnerSha256=$sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1'];TcpTupleV1=$operation.TcpTupleV1}
        $requestBytes=[Text.Encoding]::UTF8.GetBytes(($request|ConvertTo-Json -Depth 24 -Compress));$requestHash=Get-CFA1HostSha256 $requestBytes
        Write-CFA1HostNewBytes (Join-Path $ControlRoot ($tag+'-request.json')) $requestBytes
        $state.MutationPossible=$true;$state.NativeRequested=($operation.Mode -ceq 'Execute');$state.CoordinatorLaunchAttempted=$true
        $launch=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$operation.Mode,([Convert]::ToBase64String($requestBytes)),$requestHash,$request.GuestScriptSha256 -ScriptBlock {
            param($Root,$Nonce,$Mode,$RequestBase64,$RequestHash,$GuestHash)
            $ErrorActionPreference='Stop'
            $raw=[Convert]::FromBase64String($RequestBase64);$sha=[Security.Cryptography.SHA256]::Create()
            try{$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
            if($hash -cne $RequestHash){throw 'CFA1_LAUNCH_REQUEST_HASH'}
            $path=Join-Path $Root 'request.json';$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($raw,0,$raw.Length);$stream.Flush($true)}finally{$stream.Dispose()}
            $guest=Join-Path $Root 'A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1'
            if((Get-FileHash -LiteralPath $guest -Algorithm SHA256).Hash -cne $GuestHash){throw 'CFA1_LAUNCH_GUEST_HASH'}
            $shell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$guest+'" -Mode '+$Mode+' -StageRoot "'+$Root+'" -ExpectedRequestSha256 '+$RequestHash+' -ExecutionNonce '+$Nonce
            $global:CFA1HostCoordinator=Start-Process -FilePath $shell -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Root 'coordinator.stdout.txt') -RedirectStandardError (Join-Path $Root 'coordinator.stderr.txt') -ErrorAction Stop
            $null=$global:CFA1HostCoordinator.Handle
            return [pscustomobject]@{Pid=$global:CFA1HostCoordinator.Id;CreatedFileTime=$global:CFA1HostCoordinator.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture);ImagePath=$shell}
        } -ErrorAction Stop
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-coordinator.json')) $launch
        $clock=[Diagnostics.Stopwatch]::StartNew();$budget=300000L;if($operation.Mode -ceq 'RestoreRehearsal'){$budget=45000L}
        $done=$false;$earlyCoordinatorFailure=$false
        while($clock.ElapsedMilliseconds -lt $budget){
            $status=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 5 -ArgumentList $operation.GuestStageRoot -ScriptBlock {
                param($Root)
                [pscustomobject]@{CoordinatorExited=$global:CFA1HostCoordinator.HasExited;
                    WatchdogFinished=(Test-Path -LiteralPath (Join-Path $Root 'watchdog-finished.json') -PathType Leaf);
                    ResultWritten=(Test-Path -LiteralPath (Join-Path $Root 'result.json') -PathType Leaf)}
            } -ErrorAction Stop
            if($status.CoordinatorExited -is [bool] -and $status.CoordinatorExited){$state.CoordinatorCompletionVerified=$true}
            if($state.CoordinatorCompletionVerified -and $status.WatchdogFinished -is [bool] -and $status.WatchdogFinished){$done=$true;break}
            # A failed coordinator can exit before any watchdog is created.
            # Export its durable failure now; recovery must still independently
            # settle every possible writer before claiming policy restoration.
            if($state.CoordinatorCompletionVerified -and $status.ResultWritten -is [bool] -and $status.ResultWritten){
                $earlyCoordinatorFailure=$true;$done=$true;break
            }
            Start-Sleep -Milliseconds 250
        }
        if(-not $done){throw 'CFA1_HOST_COORDINATOR_OR_WATCHDOG_WAIT_TIMEOUT'}
        $evidence=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestEvidenceScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce -ErrorAction Stop
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-returned.json')) $evidence
        $decoded=Save-CFA1HostEvidenceEnvelope $evidence $operation.Nonce $outputRoot
        if($earlyCoordinatorFailure){
            if(-not $evidence.CoordinatorExited -or -not (Test-CFA1HostInteger $evidence.CoordinatorExitCode 0 ([int]::MaxValue)) -or
                -not $decoded.Contains('result.json')){throw 'CFA1_HOST_EARLY_GUEST_FAILURE_EVIDENCE'}
            $guestResult=$decoded['result.json']
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-guest-result.json')) $guestResult
            if($guestResult.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1' -or $guestResult.Nonce -cne $operation.Nonce -or
                $guestResult.Mode -cne $operation.Mode -or $guestResult.Classification -cne 'FAILED_CLOSED' -or
                $guestResult.Success -isnot [bool] -or $guestResult.Success -ne $false -or
                $guestResult.PrimaryError -isnot [string] -or [string]::IsNullOrWhiteSpace($guestResult.PrimaryError) -or
                $guestResult.PrimaryError.Length -gt 512){throw 'CFA1_HOST_EARLY_GUEST_FAILURE_BINDING'}
            throw $guestResult.PrimaryError
        }
        $opRaw=[IO.File]::ReadAllBytes((Join-Path $outputRoot 'watchdog-operation.json'));$opHash=Get-CFA1HostSha256 $opRaw
        Assert-CFA1HostExperimentEvidence $decoded $operation $before $launch $opHash $evidence.CoordinatorExitCode
        $state.WatchdogCompletionVerified=$true
        if($operation.Mode -ceq 'Execute'){
            $guestResult=$decoded['result.json']
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-guest-result.json')) $guestResult
            if($guestResult.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1' -or $guestResult.Nonce -cne $operation.Nonce -or
                $guestResult.Mode -cne 'Execute' -or $guestResult.OperationSha256 -cne $opHash){throw 'CFA1_HOST_GUEST_RESULT_BINDING'}
            if($guestResult.NativeCompletion -ceq 'Verified' -and $guestResult.NativeRunner.ContainmentVerified -is [bool] -and $guestResult.NativeRunner.ContainmentVerified){$state.NativeCompletionVerified=$true}
            if($guestResult.Success -isnot [bool] -or -not $guestResult.Success -or $null -ne $guestResult.PrimaryError -or @($guestResult.CleanupErrors).Count){throw 'CFA1_HOST_GUEST_RESULT_REQUIRES_REVIEW'}
        }
    }catch{$state.PrimaryError=[string]$_.Exception.Message}
    finally{
        if($null -ne $operation -and $null -ne $tag){
            $actions=@{
                CancelNativeAndWait={
                    if($null -eq $session){throw 'CFA1_HOST_RECOVERY_SESSION_UNAVAILABLE'}
                    return Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ArgumentList $operation.GuestStageRoot,$operation.Nonce -ScriptBlock {
                        param($Root,$Nonce)
                        $ErrorActionPreference='Stop'
                        # This remote cancellation block also has no HOST scope.
                        function ConvertFrom-CFA1Json {
                            param([Parameter(Mandatory=$true,ValueFromPipeline=$true)][string]$InputObject)
                            process {
                                $converter=Get-Command Microsoft.PowerShell.Utility\ConvertFrom-Json -CommandType Cmdlet -ErrorAction Stop
                                if($converter.Parameters.ContainsKey('DateKind')){
                                    return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -DateKind String -ErrorAction Stop
                                }
                                if($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1){
                                    return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -ErrorAction Stop
                                }
                                throw 'CFA1_JSON_RUNTIME_REQUIRES_WINDOWS_POWERSHELL_51_OR_POWERSHELL_75'
                            }
                        }
                        $hash=$null
                        $opPath=Join-Path $Root 'watchdog-operation.json'
                        if(Test-Path -LiteralPath $opPath){
                            $raw=[IO.File]::ReadAllBytes($opPath);$sha=[Security.Cryptography.SHA256]::Create();try{$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
                            $cancel=Join-Path $Root 'cancel.request.json'
                            if(-not (Test-Path -LiteralPath $cancel)){
                                $value=@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$Nonce;OperationSha256=$hash}
                                $bytes=[Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Compress));$temp=$cancel+'.host-publishing'
                                $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                                try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
                                try{[IO.File]::Move($temp,$cancel)}catch{if(-not (Test-Path -LiteralPath $cancel)){throw}}
                            }
                        }
                        if($null -ne $global:CFA1HostCoordinator -and -not $global:CFA1HostCoordinator.HasExited){
                            $null=$global:CFA1HostCoordinator.WaitForExit(5000)
                            if(-not $global:CFA1HostCoordinator.HasExited){$global:CFA1HostCoordinator.Kill();$null=$global:CFA1HostCoordinator.WaitForExit(2000)}
                        }
                        $watchdogSettled=$false
                        $coordinatorDone=($null -ne $global:CFA1HostCoordinator -and $global:CFA1HostCoordinator.HasExited)
                        if($coordinatorDone -and -not (Test-Path -LiteralPath $opPath -PathType Leaf)){$watchdogSettled=$true}
                        if($null -ne $hash){
                            $wdPath=Join-Path $Root 'watchdog-finished.json';$wdClock=[Diagnostics.Stopwatch]::StartNew()
                            while(-not (Test-Path -LiteralPath $wdPath -PathType Leaf) -and $wdClock.ElapsedMilliseconds -lt 5000){Start-Sleep -Milliseconds 25}
                            if(Test-Path -LiteralPath $wdPath -PathType Leaf){
                                $wdFinish=[IO.File]::ReadAllText($wdPath)|ConvertFrom-CFA1Json
                                $watchdogSettled=($wdFinish.Schema -ceq 'CNG_CFA1_WATCHDOG_FINISHED_V1' -and $wdFinish.Nonce -ceq $Nonce -and $wdFinish.OperationSha256 -ceq $hash)
                            }
                        }
                        $completionPath=Join-Path $Root 'native-completion.json'
                        if(Test-Path -LiteralPath $completionPath){
                            $completion=[IO.File]::ReadAllText($completionPath)|ConvertFrom-CFA1Json
                            if($completion.Schema -ceq 'CNG_CFA1_NATIVE_COMPLETION_V1' -and $hash -cmatch '^[A-F0-9]{64}$' -and
                                $completion.OperationSha256 -ceq $hash -and $completion.Nonce -ceq $Nonce -and
                                $completion.NativeAttempted -is [bool] -and $completion.NativeAttempted -and
                                $null -eq $completion.PrimaryError -and @($completion.CleanupErrors).Count -eq 0 -and
                                $completion.NativeCompletion -ceq 'Verified' -and $completion.ContainmentVerified -is [bool] -and $completion.ContainmentVerified -and
                                $completion.WatchdogOutsideJobBeforeResume -is [bool] -and $completion.WatchdogOutsideJobBeforeResume -and
                                $completion.WatchdogOutsideJobAfterEmpty -is [bool] -and $completion.WatchdogOutsideJobAfterEmpty){return [pscustomobject]@{NativeCompletionVerified=$true;CoordinatorCompletionVerified=$coordinatorDone;WatchdogCompletionVerified=$watchdogSettled}}
                        }
                        return [pscustomobject]@{NativeCompletionVerified=$false;CoordinatorCompletionVerified=$coordinatorDone;WatchdogCompletionVerified=$watchdogSettled}
                    } -ErrorAction Stop
                }
                RestoreGuestPolicy={
                    if($null -eq $session -or $null -eq $requestHash){throw 'CFA1_HOST_RECOVERY_REQUEST_UNAVAILABLE'}
                    $beforeJson=$state.Before|ConvertTo-Json -Depth 8 -Compress
                    Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestPolicyScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$nativeHash,$operation.ExpectedGuestSid,'Restore',$requestHash,$beforeJson -ErrorAction Stop
                }
                QueryGuestPolicy={
                    if($null -eq $session){throw 'CFA1_HOST_FINAL_QUERY_SESSION_UNAVAILABLE'}
                    Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestPolicyScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$nativeHash,$operation.ExpectedGuestSid,'Observe','','' -ErrorAction Stop
                }
                PersistRecovery={
                    param($Record)
                    Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-recovery-before-off.json')) $Record
                    if($state.CoordinatorLaunchAttempted -and $null -eq $evidence -and $null -ne $session){
                        $partial=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestEvidenceScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce -ErrorAction Stop
                        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-recovery-returned.json')) $partial
                        $null=Save-CFA1HostEvidenceEnvelope $partial $operation.Nonce $outputRoot -AllowExisting
                    }
                }
                StopVm={
                    $current=Get-VM -Id ([guid]$operation.VmId) -ErrorAction Stop
                    $null=Assert-CFA1HostExactVm ([string]$current.State) -AllowContainmentState
                    if([string]$current.State -cnotin @('Off','Running')){$state.EmergencyVmOff=$true}
                    if([string]$current.State -cne 'Off'){
                        if(($state.NativeRequested -and -not $state.NativeCompletionVerified) -or ($state.CoordinatorLaunchAttempted -and (-not $state.CoordinatorCompletionVerified -or -not $state.WatchdogCompletionVerified))){$state.EmergencyVmOff=$true}
                        if(-not $state.EmergencyVmOff){
                            try{
                                $shutdown=Stop-VM -VM $current -AsJob -Confirm:$false -ErrorAction Stop
                                try{$done=Wait-Job -Job $shutdown -Timeout 45 -ErrorAction Stop;if($null -eq $done){throw 'CFA1_HOST_NORMAL_OFF_TIMEOUT'}}finally{if([string]$shutdown.State -notin @('Running','NotStarted')){Remove-Job -Job $shutdown -Force -ErrorAction Stop}}
                                if([string](Get-VM -Id ([guid]$operation.VmId)).State -cne 'Off'){throw 'CFA1_HOST_NORMAL_OFF_FAILED'}
                            }catch{$state.EmergencyVmOff=$true;$cleanup.Add('NORMAL_VM_OFF:'+ $_.Exception.Message)}
                        }
                        if($state.EmergencyVmOff -and [string](Get-VM -Id ([guid]$operation.VmId)).State -cne 'Off'){
                            Stop-VM -VM (Get-VM -Id ([guid]$operation.VmId)) -TurnOff -Force -Confirm:$false -ErrorAction Stop
                        }
                    }
                    $null=Assert-CFA1HostExactVm 'Off'
                    return [pscustomobject]@{VmOffConfirmed=$true}
                }
                RestoreMemory={
                    if($state.MemoryTouched){
                        $null=Assert-CFA1HostExactVm 'Off'
                        Set-VMMemory -VM (Get-VM -Id ([guid]$operation.VmId)) -StartupBytes ([long]$state.MemoryBefore.Startup) -ErrorAction Stop
                        $after=Get-VMMemory -VM (Get-VM -Id ([guid]$operation.VmId)) -ErrorAction Stop
                        foreach($field in @('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')){if($after.$field -ne $state.MemoryBefore.$field){throw ('CFA1_HOST_MEMORY_RESTORE:'+ $field)}}
                        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-memory-restored.json')) ([ordered]@{Restored=$true;Memory=$state.MemoryBefore})
                    }
                    return [pscustomobject]@{MemoryRestored=$true}
                }
            }
            try{$recovery=Invoke-CFA1HostRecoveryBeforeOff $state $actions}catch{$cleanup.Add('HOST_RECOVERY:'+ $_.Exception.Message)}
        }
        # Timed-out jobs remain explicit unknown work until exact-VM containment;
        # never wait indefinitely for their cancellation acknowledgement.
        foreach($remoteJob in @($remoteJobs.ToArray())){try{if([string]$remoteJob.State -cin @('Completed','Failed','Stopped')){Remove-Job -Job $remoteJob -Force -ErrorAction Stop}}catch{$cleanup.Add('REMOTE_JOB_CLEANUP:'+ $_.Exception.Message)}}
        if($null -ne $session){try{Remove-PSSession -Session $session -ErrorAction Stop}catch{$cleanup.Add('SESSION_CLEANUP:'+ $_.Exception.Message)}}
        foreach($pin in $pins){try{$pin.Dispose()}catch{$cleanup.Add('PIN_CLEANUP:'+ $_.Exception.Message)}}
        if($null -ne $operation -and $null -ne $tag){
            $rehearsalAccepted=($operation.Mode -ceq 'RestoreRehearsal' -and $null -eq $state.PrimaryError -and $cleanup.Count -eq 0 -and $null -ne $recovery -and $recovery.Success -and $recovery.PolicyRestored)
            $finished=[ordered]@{Schema='CNG_TCP_TUPLE_AUDIT_HOST_FINISHED_V1';Nonce=$operation.Nonce;Mode=$operation.Mode;PrimaryError=$state.PrimaryError;SourceBinding=$sourceBinding;
                CleanupErrors=@($cleanup.ToArray());Recovery=$recovery;RehearsalAccepted=$rehearsalAccepted;
                EmergencyVmOff=$state.EmergencyVmOff;AutomaticRetry=$false;HostImagesExecuted=$false;HostAuditChanged=$false;
                ProductionAuthorized=$false;HardDeadlineProved=$false;Utc=[DateTime]::UtcNow.ToString('o')}
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-finished.json')) $finished
        }
    }
    if($null -ne $state.PrimaryError -or $cleanup.Count -or $null -eq $recovery -or -not $recovery.Success){throw 'CFA1_HOST_OPERATION_REQUIRES_REVIEW'}
    return [pscustomobject]$finished
}
