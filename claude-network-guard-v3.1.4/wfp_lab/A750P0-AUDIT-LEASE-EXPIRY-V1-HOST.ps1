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
    if(@($Snapshot.PSObject.Properties).Count -ne $names.Count){throw 'ALE_HOST_SNAPSHOT_SHAPE'}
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
    $record=[ordered]@{}
    foreach($name in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw',
        'PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')){$record[$name]=$Snapshot.$name}
    # PowerShell Direct adds transport metadata. Only these ten observed policy
    # fields enter the immutable Guest request and its strict shape validator.
    Assert-CFA1HostSnapshot ([pscustomobject]$record)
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
    $record=[ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_RECOVERY';PrimaryError=$State.PrimaryError;CleanupErrors=@();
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
            if($State.CoordinatorLaunchAttempted -and (-not $record.CoordinatorCompletionVerified -or -not $record.WatchdogCompletionVerified)){throw 'ALE_WRITERS_UNSETTLED_NO_FALLBACK'}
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
        function Assert-CngAleRecoveryProperties {
            param($Value,[string[]]$Names)
            if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw 'ALE_RECOVERY_SHAPE'}
            foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw 'ALE_RECOVERY_SHAPE'}}
        }
        function Assert-CngAleRecoveryIntent {
            param($Operation,$Intent,[string]$Hash,[string]$Nonce,[string]$Root,$Request,$Before,$HeldWatchdog,$HeldCoordinator)
            Assert-CngAleRecoveryProperties $Operation @('Schema','Nonce','Mode','ParentPid','ParentCreatedFileTime','ParentImagePath','StageRoot','Before','LeaseSemantic','LeaseMs','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')
            Assert-CngAleRecoveryProperties $Intent @('Schema','Nonce','OperationSha256','WatchdogIdentity','MutationMayHaveHappened','LeaseSemantic')
            foreach($field in @('Schema','Nonce','Mode','ParentCreatedFileTime','ParentImagePath','StageRoot','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')){if($Operation.$field -isnot [string]){throw 'ALE_RECOVERY_OPERATION_TYPE'}}
            foreach($field in @('Schema','Nonce','OperationSha256')){if($Intent.$field -isnot [string]){throw 'ALE_RECOVERY_INTENT_TYPE'}}
            if($Operation.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $Operation.Nonce -cne $Nonce -or $Operation.StageRoot -cne $Root -or $Operation.Mode -cne 'Rehearsal' -or
               ($Operation.LeaseMs -isnot [int] -and $Operation.LeaseMs -isnot [long]) -or $Operation.LeaseMs -ne 5000 -or ($Operation.LeaseSemantic -isnot [int] -and $Operation.LeaseSemantic -isnot [long]) -or $Operation.LeaseSemantic -ne 2 -or
               $Intent.Schema -cne 'CNG_CFA1_WATCHDOG_MUTATION_V1' -or $Intent.Nonce -cne $Nonce -or $Intent.OperationSha256 -cne $Hash -or
               $Intent.MutationMayHaveHappened -isnot [bool] -or -not $Intent.MutationMayHaveHappened -or ($Intent.LeaseSemantic -isnot [int] -and $Intent.LeaseSemantic -isnot [long]) -or $Intent.LeaseSemantic -ne 2){throw 'ALE_RECOVERY_OWNED_LEASE'}
            foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')){if($Operation.$field -cne $Request.$field){throw 'ALE_RECOVERY_SOURCE_BINDING'}}
            Assert-CngAleRecoveryProperties $Operation.Before @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')
            foreach($field in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')){
                if(($Operation.Before.$field|ConvertTo-Json -Compress) -cne ($Before.$field|ConvertTo-Json -Compress)){throw 'ALE_RECOVERY_BEFORE_BINDING'}
            }
            foreach($id in @($HeldWatchdog,$HeldCoordinator,$Intent.WatchdogIdentity)){
                Assert-CngAleRecoveryProperties $id @('Pid','CreatedFileTime','ImagePath')
                if(($id.Pid -isnot [int] -and $id.Pid -isnot [long]) -or $id.Pid -lt 1 -or $id.Pid -gt [int]::MaxValue -or $id.CreatedFileTime -isnot [string] -or $id.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $id.ImagePath -isnot [string] -or $id.ImagePath -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'){throw 'ALE_RECOVERY_HELD_IDENTITY'}
            }
            foreach($field in @('Pid','CreatedFileTime','ImagePath')){if($Intent.WatchdogIdentity.$field -cne $HeldWatchdog.$field){throw 'ALE_RECOVERY_INTENT_WATCHDOG_IDENTITY'}}
            if($Operation.ParentPid -isnot [int] -or $Operation.ParentPid -ne $HeldCoordinator.Pid -or $Operation.ParentCreatedFileTime -cne $HeldCoordinator.CreatedFileTime -or $Operation.ParentImagePath -cne $HeldCoordinator.ImagePath){throw 'ALE_RECOVERY_COORDINATOR_IDENTITY'}
        }
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $NativeSha256 -cnotmatch '^[A-F0-9]{64}$' -or
            $Action -cnotin @('Observe','Restore')){throw 'CFA1_GUEST_RECOVERY_ARGUMENTS'}
        $expected=Join-Path $env:LOCALAPPDATA ('CNG-Audit-Lease-Expiry-V1-'+$Nonce)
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
                if($operation.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST' -or $operation.Nonce -cne $Nonce -or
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
                    Assert-CngAleRecoveryIntent $wdOperation $mutation $opHash $Nonce $StageRoot $operation $before $global:CngAleHostWatchdogIdentity $global:CngAleHostCoordinatorIdentity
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
            $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-Audit-Lease-Expiry-V1-'+$Nonce))){throw 'CFA1_EVIDENCE_STAGE'}
        function Assert-CngAleStageEntries {
            param([object[]]$Entries)
            $allowed=@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1',
                'request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json','coordinator-after-watchdog.json','rehearsal-exit.json','result.json')
            $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach($entry in $Entries){
                if($entry.Name -isnot [string] -or $entry.Name -cnotin $allowed -or $entry.PSIsContainer -isnot [bool] -or $entry.PSIsContainer -or -not $seen.Add($entry.Name)){throw 'ALE_EVIDENCE_UNEXPECTED_STAGE_ENTRY'}
            }
        }
        $files=New-Object 'Collections.Generic.List[object]';$total=0L
        Assert-CngAleStageEntries @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop)
        foreach($name in @('request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json',
            'enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json',
            'watchdog-observation.json','coordinator-after-watchdog.json','rehearsal-exit.json','result.json')){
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
        return [pscustomobject]@{Nonce=$Nonce;Files=@($files.ToArray());CoordinatorExited=($null -ne $global:CFA1HostCoordinator -and $global:CFA1HostCoordinator.HasExited);
            CoordinatorExitCode=$(if($null -ne $global:CFA1HostCoordinator -and $global:CFA1HostCoordinator.HasExited){$global:CFA1HostCoordinator.ExitCode}else{$null});
            WatchdogExited=($null -ne $global:CngAleHostWatchdog -and $global:CngAleHostWatchdog.HasExited);
            WatchdogExitCode=$(if($null -ne $global:CngAleHostWatchdog -and $global:CngAleHostWatchdog.HasExited){$global:CngAleHostWatchdog.ExitCode}else{$null});
            CoordinatorIdentity=$global:CngAleHostCoordinatorIdentity;WatchdogIdentity=$global:CngAleHostWatchdogIdentity;Runtime=$global:CngAleHostRuntime}

    }
}
function Save-CFA1HostEvidenceEnvelope {
    param($Envelope,[string]$Nonce,[string]$OutputRoot,[switch]$AllowExisting,[switch]$RequireExisting)
    Assert-CngAleProperties $Envelope @('Nonce','Files','CoordinatorExited','CoordinatorExitCode','WatchdogExited','WatchdogExitCode','CoordinatorIdentity','WatchdogIdentity','Runtime') 'ENVELOPE'
    $allowed=@('request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json',
        'watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json',
        'coordinator-after-watchdog.json','rehearsal-exit.json','result.json')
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
        Assert-CngAleProperties $row @('Name','Bytes','Sha256','ContentBase64') 'RAW_ROW'
        if($row.Name -isnot [string] -or $row.Name -cnotin $allowed -or -not $seen.Add($row.Name) -or
            -not (Test-CFA1HostInteger $row.Bytes 1 1048576) -or $row.Sha256 -isnot [string] -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            $row.ContentBase64 -isnot [string] -or $row.ContentBase64.Length -gt 1398104){throw 'CFA1_HOST_EVIDENCE_FILE_SHAPE'}
        $raw=[Convert]::FromBase64String($row.ContentBase64);$total+=$raw.Length
        if($total -gt 12582912 -or $raw.Length -ne $row.Bytes -or (Get-CFA1HostSha256 $raw) -cne $row.Sha256){throw 'CFA1_HOST_EVIDENCE_HASH_OR_BOUND'}
        $path=Join-Path $OutputRoot $row.Name
        if($RequireExisting -and -not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'ALE_HOST_ORIGINAL_RAW_MISSING_NO_BACKFILL'}
        if($AllowExisting -and (Test-Path -LiteralPath $path -PathType Leaf)){
            $item=Get-Item -LiteralPath $path -Force
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -ne $raw.Length -or
                (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $row.Sha256){throw 'CFA1_HOST_EXISTING_EVIDENCE_CHANGED'}
        }else{Write-CFA1HostNewBytes $path $raw}
        if($row.Name.EndsWith('.json',[StringComparison]::Ordinal)){$jsonText=[Text.Encoding]::UTF8.GetString($raw);Assert-CngAleJsonNoDuplicateKeys $jsonText;$decoded[$row.Name]=$jsonText|ConvertFrom-CFA1Json}
    }
    return $decoded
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
        $operationText=[IO.File]::ReadAllText($OperationPath);Assert-CngAleJsonNoDuplicateKeys $operationText;$operation=$operationText|ConvertFrom-CFA1Json
        Assert-CngAleProperties $operation @('Schema','Nonce','Mode','VmId','ExpectedGuestSid','GuestStageRoot','AutomaticRetry','ProductionAuthorized','Payload','RehearsalReceiptPath','RehearsalReceiptSha256') 'HOST_OPERATION'
        foreach($field in @('Schema','Nonce','Mode','VmId','ExpectedGuestSid','GuestStageRoot','RehearsalReceiptPath','RehearsalReceiptSha256')){if($operation.$field -isnot [string]){throw 'ALE_HOST_OPERATION_STRING'}}
        if($operation.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_HOST_OPERATION' -or $operation.Nonce -cnotmatch '^[a-f0-9]{32}$' -or
            $operation.Mode -cnotin @('RestoreRehearsal','LeaseExpiryWhileAlive') -or
            $operation.VmId -cne '4fd64c9b-5e10-401a-a834-d3996200e315' -or
            $operation.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or
            $operation.GuestStageRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+$operation.Nonce) -or
            $operation.AutomaticRetry -isnot [bool] -or $operation.AutomaticRetry -ne $false -or
            $operation.ProductionAuthorized -isnot [bool] -or $operation.ProductionAuthorized -ne $false){throw 'CFA1_HOST_OPERATION_BINDING'}
        $tag='audit-lease-expiry-v1-'+$operation.Nonce
        if($OperationPath -cne (Join-Path $ControlRoot ($tag+'-operation.json'))){throw 'CFA1_HOST_OPERATION_PATH'}
        $inputRoot=Join-Path $ControlRoot ($tag+'-input')
        $outputRoot=Join-Path $ControlRoot ($tag+'-evidence')
        if(Test-Path -LiteralPath $outputRoot){throw 'CFA1_HOST_OUTPUT_REUSE'}
        [IO.Directory]::CreateDirectory($outputRoot)|Out-Null
        $payloadNames=@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',
            'A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1')
        if($operation.Payload -isnot [Array] -or @($operation.Payload).Count -ne $payloadNames.Count){throw 'CFA1_HOST_PAYLOAD_SET'}
        $uploads=New-Object 'Collections.Generic.List[object]';$sourceHashes=@{}
        for($index=0;$index -lt $payloadNames.Count;$index++){
            $row=$operation.Payload[$index]
            Assert-CngAleProperties $row @('Name','Bytes','Sha256') 'PAYLOAD_ROW'
            if($row.Name -isnot [string] -or $row.Sha256 -isnot [string]){throw 'ALE_HOST_PAYLOAD_STRING'}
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
        if($sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'] -cne 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97' -or
           $sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1'] -cne '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'){throw 'ALE_HOST_FROZEN_PAYLOAD_PIN'}
        $sourceBinding=New-CngAleSourceBinding $sourceHashes (Get-FileHash -LiteralPath $script:CFA1HostScriptPath -Algorithm SHA256).Hash $operation.Payload
        if($operation.Mode -ceq 'LeaseExpiryWhileAlive'){
            if($operation.RehearsalReceiptPath -cnotmatch ('^'+[regex]::Escape($ControlRoot)+'\\audit-lease-expiry-v1-[a-f0-9]{32}-finished\.json$') -or
                $operation.RehearsalReceiptSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_HOST_REHEARSAL_PREREQUISITE_PATH'}
            $pins.Add([IO.File]::Open($operation.RehearsalReceiptPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            if((Get-FileHash -LiteralPath $operation.RehearsalReceiptPath -Algorithm SHA256).Hash -cne $operation.RehearsalReceiptSha256){throw 'CFA1_HOST_REHEARSAL_PREREQUISITE_HASH'}
            $rehearsal=[IO.File]::ReadAllText($operation.RehearsalReceiptPath)|ConvertFrom-CFA1Json
            Assert-CngAleRehearsalTicket $rehearsal $sourceBinding $operation $ControlRoot
            Assert-CngAleRehearsalRawClosure $rehearsal $operation.RehearsalReceiptPath
        } elseif($operation.RehearsalReceiptPath -cne '' -or $operation.RehearsalReceiptSha256 -cne ''){throw 'ALE_REHEARSAL_PREREQUISITE_UNEXPECTED'}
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
            # Also covers a launch command that never begins in this session.
            $global:CFA1HostCoordinator=$null;$global:CngAleHostWatchdog=$null;$global:CngAleHostWatchdogIdentity=$null
            $global:CngAleHostRuntime=$null;$global:CngAleHostCoordinatorIdentity=$null;$global:CngAleHostImageObservation=$null
            function Assert-CngAleUploadName {
                param($Name)
                if($Name -isnot [string] -or $Name -cnotmatch '^(?:A750P0-CONNECTION-FAILURE-AUDIT-V1-(?:NATIVE|RUNNER)\.ps1|A750P0-AUDIT-LEASE-EXPIRY-V1-(?:WATCHDOG|GUEST|HOST)\.ps1)$'){throw 'CFA1_UPLOAD_NAME'}
            }
            if($env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or $env:LOCALAPPDATA -cne 'C:\Users\Kleecat\AppData\Local' -or
                $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-Audit-Lease-Expiry-V1-'+$Nonce)) -or $Nonce -cnotmatch '^[a-f0-9]{32}$'){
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
                    Assert-CngAleUploadName $row.Name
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
        if($before.UserSid -cne $operation.ExpectedGuestSid -or $before.ConnectionSemantic -ne 0 -or $before.EffectiveSemantic -ne 0 -or $before.PacketDropSemantic -ne 0){throw 'ALE_BEFORE_NOT_FIXED_ZERO'}
        $state.Before=$before
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-policy-before.json')) $before
        $state.BeforeExported=$true
        $request=[ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST';Nonce=$operation.Nonce;Mode=$operation.Mode;
            ExpectedGuestSid=$operation.ExpectedGuestSid;ExpectedBefore=$before;NativeLibrarySha256=$nativeHash;
            WatchdogSha256=$sourceHashes['A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1'];
            GuestScriptSha256=$sourceHashes['A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1'];
            RunnerSha256=$sourceHashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1'];HostScriptSha256=$sourceBinding.HostModuleSha256}
        $requestBytes=[Text.Encoding]::UTF8.GetBytes(($request|ConvertTo-Json -Depth 24 -Compress));$requestHash=Get-CFA1HostSha256 $requestBytes
        Write-CFA1HostNewBytes (Join-Path $ControlRoot ($tag+'-request.json')) $requestBytes
        $state.MutationPossible=$true;$state.NativeRequested=$false;$state.CoordinatorLaunchAttempted=$true
        $launch=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$operation.Mode,([Convert]::ToBase64String($requestBytes)),$requestHash,$request.GuestScriptSha256,$nativeHash -ScriptBlock {
            param($Root,$Nonce,$Mode,$RequestBase64,$RequestHash,$GuestHash,$NativeHash)
            $ErrorActionPreference='Stop';Set-StrictMode -Version Latest
            # Unknown launch completion stays unverified, including prelaunch errors.
            $global:CFA1HostCoordinator=$null;$global:CngAleHostWatchdog=$null;$global:CngAleHostWatchdogIdentity=$null
            $global:CngAleHostRuntime=$null;$global:CngAleHostCoordinatorIdentity=$null;$global:CngAleHostImageObservation=$null
            function Assert-CngAleProcessImageIdentity {
                param($Reported,$Native,$Expected=$null)
                foreach($id in @($Reported,$Native,$Expected)){
                    if($null -eq $id){if($null -eq $Expected -and $null -ne $Reported -and $null -ne $Native){continue};throw 'ALE_IMAGE_IDENTITY_SHAPE'}
                    if(@($id.PSObject.Properties).Count -ne 3){throw 'ALE_IMAGE_IDENTITY_SHAPE'}
                    foreach($name in @('Pid','CreatedFileTime','ImagePath')){if(@($id.PSObject.Properties.Name) -cnotcontains $name){throw 'ALE_IMAGE_IDENTITY_SHAPE'}}
                    if(($id.Pid -isnot [int] -and $id.Pid -isnot [long]) -or $id.Pid -lt 1 -or $id.Pid -gt [int]::MaxValue -or $id.CreatedFileTime -isnot [string] -or $id.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $id.ImagePath -isnot [string]){throw 'ALE_IMAGE_IDENTITY_TYPE'}
                }
                $fixed='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                if($Native.ImagePath -cne $fixed -or $Reported.ImagePath -cnotmatch '^[\x20-\x7e]+$' -or -not [string]::Equals($Reported.ImagePath,$fixed,[StringComparison]::OrdinalIgnoreCase)){throw 'ALE_IMAGE_PATH'}
                if($Reported.Pid -cne $Native.Pid -or $Reported.CreatedFileTime -cne $Native.CreatedFileTime){throw 'ALE_IMAGE_PROCESS_BINDING'}
                if($null -ne $Expected){foreach($name in @('Pid','CreatedFileTime','ImagePath')){if($Native.$name -cne $Expected.$name){throw 'ALE_IMAGE_EXPECTED_IDENTITY'}}}
            }
            $raw=[Convert]::FromBase64String($RequestBase64);$sha=[Security.Cryptography.SHA256]::Create()
            try{$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')}finally{$sha.Dispose()}
            if($hash -cne $RequestHash){throw 'CFA1_LAUNCH_REQUEST_HASH'}
            $path=Join-Path $Root 'request.json';$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$stream.Write($raw,0,$raw.Length);$stream.Flush($true)}finally{$stream.Dispose()}
            $guest=Join-Path $Root 'A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1'
            if((Get-FileHash -LiteralPath $guest -Algorithm SHA256).Hash -cne $GuestHash){throw 'CFA1_LAUNCH_GUEST_HASH'}
            $nativePath=Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'
            $nativePin=[IO.File]::Open($nativePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                if((Get-FileHash -LiteralPath $nativePath -Algorithm SHA256).Hash -cne $NativeHash){throw 'ALE_LAUNCH_NATIVE_HASH'}
                $cursor=$nativePath
                while($cursor){
                    if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'ALE_LAUNCH_NATIVE_REPARSE'}
                    $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
                }
                $tokens=$null;$errors=$null
                $ast=[Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($nativePath),[ref]$tokens,[ref]$errors)
                if(@($errors).Count){throw 'ALE_LAUNCH_NATIVE_PARSE'}
                $definitions=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})
                if(@($definitions|Where-Object {$_.Name -ceq 'Initialize-CFA1Native'}).Count -ne 1){throw 'ALE_LAUNCH_NATIVE_INITIALIZER'}
                foreach($definition in $definitions){. ([scriptblock]::Create($definition.Extent.Text))}
                Initialize-CFA1Native
            }finally{$nativePin.Dispose()}
            $shell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$guest+'" -Mode '+$Mode+' -StageRoot "'+$Root+'" -ExpectedRequestSha256 '+$RequestHash+' -ExecutionNonce '+$Nonce
            $global:CFA1HostCoordinator=Start-Process -FilePath $shell -ArgumentList $arguments -PassThru -WindowStyle Hidden  -ErrorAction Stop
            $null=$global:CFA1HostCoordinator.Handle
            $coordinatorMain=[pscustomobject]@{Pid=$global:CFA1HostCoordinator.Id;CreatedFileTime=$global:CFA1HostCoordinator.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture);ImagePath=$global:CFA1HostCoordinator.MainModule.FileName}
            $coordinatorNative=$null
            try{
                $coordinatorNative=[CngCfa1.Native]::OpenHeld($coordinatorMain.Pid,$coordinatorMain.CreatedFileTime,$shell)
                $nativeIdentity=[pscustomobject]@{Pid=$coordinatorNative.Pid;CreatedFileTime=$coordinatorNative.CreatedFileTime;ImagePath=$coordinatorNative.ImagePath}
                Assert-CngAleProcessImageIdentity $coordinatorMain $nativeIdentity
                $global:CngAleHostCoordinatorIdentity=$nativeIdentity
            }finally{if($null -ne $coordinatorNative){$coordinatorNative.Dispose()}}
            $actualImage=$global:CngAleHostCoordinatorIdentity.ImagePath
            $image=Get-Item -LiteralPath $actualImage -Force -ErrorAction Stop
            $global:CngAleHostRuntime=[pscustomobject]@{WindowsVersion=[Environment]::OSVersion.Version.ToString();PowerShellVersion=$PSVersionTable.PSVersion.ToString();PSEdition=$PSVersionTable.PSEdition;
                ImagePath=$actualImage;ImageBytes=[long]$image.Length;ImageSha256=(Get-FileHash -LiteralPath $actualImage -Algorithm SHA256).Hash;ImageFileVersion=$image.VersionInfo.FileVersion;
                CoordinatorIdentity=$global:CngAleHostCoordinatorIdentity;WatchdogIdentity=$null}
            # Hold the exact independent watchdog while it is alive. Missing the
            # opening window is a refusal, never replaced by a finished receipt.
            $holdClock=[Diagnostics.Stopwatch]::StartNew();$prepared=Join-Path $Root 'watchdog-prepared.json'
            while(-not (Test-Path -LiteralPath $prepared -PathType Leaf) -and $holdClock.ElapsedMilliseconds -lt 15000 -and -not $global:CFA1HostCoordinator.HasExited){Start-Sleep -Milliseconds 5}
            if(-not (Test-Path -LiteralPath $prepared -PathType Leaf)){throw 'ALE_HOST_WATCHDOG_HOLD_NOT_PREPARED'}
            $identity=([IO.File]::ReadAllText($prepared)|Microsoft.PowerShell.Utility\ConvertFrom-Json -ErrorAction Stop).WatchdogIdentity
            if($identity.Pid -isnot [int] -or $identity.Pid -lt 1 -or $identity.CreatedFileTime -isnot [string] -or $identity.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $identity.ImagePath -isnot [string] -or $identity.ImagePath -cne $actualImage){throw 'ALE_HOST_WATCHDOG_HOLD_IDENTITY'}
            $wd=$null;$wdNative=$null
            try{
                $wd=[Diagnostics.Process]::GetProcessById($identity.Pid);$null=$wd.Handle
                $wdMain=[pscustomobject]@{Pid=$wd.Id;CreatedFileTime=$wd.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture);ImagePath=$wd.MainModule.FileName}
                $wdNative=[CngCfa1.Native]::OpenHeld($identity.Pid,$identity.CreatedFileTime,$identity.ImagePath)
                $wdIdentity=[pscustomobject]@{Pid=$wdNative.Pid;CreatedFileTime=$wdNative.CreatedFileTime;ImagePath=$wdNative.ImagePath}
                Assert-CngAleProcessImageIdentity $wdMain $wdIdentity $identity
                $global:CngAleHostWatchdog=$wd;$wd=$null;$global:CngAleHostWatchdogIdentity=$wdIdentity
            }finally{if($null -ne $wdNative){$wdNative.Dispose()};if($null -ne $wd){$wd.Dispose()}}
            $global:CngAleHostRuntime.WatchdogIdentity=$global:CngAleHostWatchdogIdentity
            $global:CngAleHostImageObservation=[pscustomobject]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_LAUNCH_IMAGE_OBSERVATION';Nonce=$Nonce;NativeLibrarySha256=$NativeHash;CoordinatorMainModuleIdentity=$coordinatorMain;CoordinatorNativeIdentity=$global:CngAleHostCoordinatorIdentity;WatchdogMainModuleIdentity=$wdMain;WatchdogNativeIdentity=$global:CngAleHostWatchdogIdentity}
            return $global:CngAleHostCoordinatorIdentity

        } -ErrorAction Stop
        $launch=[pscustomobject]@{Pid=$launch.Pid;CreatedFileTime=$launch.CreatedFileTime;ImagePath=$launch.ImagePath}
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-coordinator.json')) $launch
        $imageObservation=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 5 -ArgumentList $operation.Nonce -ScriptBlock {
            param($Nonce)
            if($null -eq $global:CngAleHostImageObservation -or $global:CngAleHostImageObservation.Nonce -cne $Nonce){throw 'ALE_LAUNCH_IMAGE_OBSERVATION_UNAVAILABLE'}
            return $global:CngAleHostImageObservation
        } -ErrorAction Stop
        Assert-CngAleLaunchImageObservation $imageObservation $operation.Nonce $nativeHash $launch $imageObservation.WatchdogNativeIdentity
        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-launch-image-observation.json')) $imageObservation

        $clock=[Diagnostics.Stopwatch]::StartNew();$budget=45000L
        $done=$false;$earlyCoordinatorFailure=$false
        while($clock.ElapsedMilliseconds -lt $budget){
            $status=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 5 -ArgumentList $operation.GuestStageRoot -ScriptBlock {
                param($Root)
                function Test-CngAleEvidencePublicationReady {
                    param([bool]$WatchdogHeld,[bool]$WatchdogExited,[bool]$FinishedExists,[bool]$ObservationExists)
                    return ($WatchdogHeld -and $WatchdogExited -and $FinishedExists -and $ObservationExists)
                }
                [pscustomobject]@{CoordinatorExited=$global:CFA1HostCoordinator.HasExited;
                    WatchdogFinished=(Test-CngAleEvidencePublicationReady ($null -ne $global:CngAleHostWatchdog) $(if($null -ne $global:CngAleHostWatchdog){$global:CngAleHostWatchdog.HasExited}else{$false}) (Test-Path -LiteralPath (Join-Path $Root 'watchdog-finished.json') -PathType Leaf) (Test-Path -LiteralPath (Join-Path $Root 'watchdog-observation.json') -PathType Leaf));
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
        $evidence=ConvertTo-CngAleEnvelope $evidence
        $decoded=Save-CFA1HostEvidenceEnvelope $evidence $operation.Nonce $outputRoot
        if($earlyCoordinatorFailure){
            if(-not $evidence.CoordinatorExited -or -not (Test-CFA1HostInteger $evidence.CoordinatorExitCode 0 ([int]::MaxValue)) -or
                -not $decoded.Contains('result.json')){throw 'CFA1_HOST_EARLY_GUEST_FAILURE_EVIDENCE'}
            $guestResult=$decoded['result.json']
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-guest-result.json')) $guestResult
            if($guestResult.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT' -or $guestResult.Nonce -cne $operation.Nonce -or
                $guestResult.Mode -cne $operation.Mode -or $guestResult.Classification -cne 'FAILED_CLOSED' -or
                $guestResult.Success -isnot [bool] -or $guestResult.Success -ne $false -or
                $guestResult.PrimaryError -isnot [string] -or [string]::IsNullOrWhiteSpace($guestResult.PrimaryError) -or
                $guestResult.PrimaryError.Length -gt 512){throw 'CFA1_HOST_EARLY_GUEST_FAILURE_BINDING'}
            throw $guestResult.PrimaryError
        }
        $opRaw=[IO.File]::ReadAllBytes((Join-Path $outputRoot 'watchdog-operation.json'));$opHash=Get-CFA1HostSha256 $opRaw
        Assert-CngAleLaunchImageObservation $imageObservation $operation.Nonce $nativeHash $launch $evidence.WatchdogIdentity
        Assert-CFA1HostExperimentEvidence $decoded $operation $before $launch $opHash $evidence.CoordinatorExitCode $evidence $requestHash $sourceBinding
        $state.WatchdogCompletionVerified=$evidence.WatchdogExited
        if($operation.Mode -ceq 'LeaseExpiryWhileAlive'){
            $guestResult=$decoded['result.json']
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-guest-result.json')) $guestResult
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
                        $coordinatorDone=($null -ne $global:CFA1HostCoordinator -and $global:CFA1HostCoordinator.HasExited)
                        $watchdogSettled=$false
                        if($coordinatorDone -and -not (Test-Path -LiteralPath $opPath -PathType Leaf)){$watchdogSettled=$true}
                        if($null -ne $global:CngAleHostWatchdog){
                            $null=$global:CngAleHostWatchdog.WaitForExit(5000)
                            $watchdogSettled=$global:CngAleHostWatchdog.HasExited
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
                    $rawSnapshot=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestPolicyScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce,$nativeHash,$operation.ExpectedGuestSid,'Observe','','' -ErrorAction Stop
                    ConvertTo-CFA1HostSnapshot $rawSnapshot
                }
                PersistRecovery={
                    param($Record)
                    Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-recovery-before-off.json')) $Record
                    if($state.CoordinatorLaunchAttempted -and $null -eq $evidence -and $null -ne $session){
                        $partial=Invoke-CFA1HostBoundedCommand -Session $session -PendingJobs $remoteJobs -CleanupErrors $cleanup -TimeoutSeconds 20 -ScriptBlock (Get-CFA1HostGuestEvidenceScript) -ArgumentList $operation.GuestStageRoot,$operation.Nonce -ErrorAction Stop
                        Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-recovery-returned.json')) $partial
                        $partial=ConvertTo-CngAleEnvelope $partial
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
                    $offSnapshot=Assert-CFA1HostExactVm 'Off'
                    Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-after.json')) $offSnapshot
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
            $rehearsalAccepted=($operation.Mode -ceq 'RestoreRehearsal' -and $null -eq $state.PrimaryError -and $cleanup.Count -eq 0 -and $null -ne $recovery -and $recovery.Success -and $recovery.PolicyRestored -and $recovery.GuestRestoreResult.Decision -ceq 'AlreadyOriginal' -and $recovery.GuestRestoreResult.SetAttempted -is [bool] -and -not $recovery.GuestRestoreResult.SetAttempted -and -not $state.EmergencyVmOff)
            $finished=[ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_FINISHED';Nonce=$operation.Nonce;Mode=$operation.Mode;PrimaryError=$state.PrimaryError;SourceBinding=$sourceBinding;
                CleanupErrors=@($cleanup.ToArray());Recovery=$recovery;RehearsalAccepted=$rehearsalAccepted;SampleAccepted=($operation.Mode -ceq 'LeaseExpiryWhileAlive' -and $rehearsalAccepted -eq $false -and $null -eq $state.PrimaryError -and $cleanup.Count -eq 0 -and $null -ne $recovery -and $recovery.Success -and -not $state.EmergencyVmOff -and $recovery.GuestRestoreResult.Decision -ceq 'AlreadyOriginal' -and -not $recovery.GuestRestoreResult.SetAttempted);
                Payload=$operation.Payload;RequestSha256=$requestHash;ReturnedSha256=$(if(Test-Path -LiteralPath (Join-Path $ControlRoot ($tag+'-returned.json'))){(Get-FileHash -LiteralPath (Join-Path $ControlRoot ($tag+'-returned.json')) -Algorithm SHA256).Hash}else{$null});
                WatchdogFinishedSha256=$(if($null -ne $evidence -and @($evidence.Files|Where-Object {$_.Name -ceq 'watchdog-finished.json'}).Count -eq 1){@($evidence.Files|Where-Object {$_.Name -ceq 'watchdog-finished.json'})[0].Sha256}else{$null});
                EmergencyVmOff=$state.EmergencyVmOff;AutomaticRetry=$false;HostImagesExecuted=$false;HostAuditChanged=$false;
                ProductionAuthorized=$false;HardDeadlineProved=$false;Utc=[DateTime]::UtcNow.ToString('o')}
            Write-CFA1HostNewJson (Join-Path $ControlRoot ($tag+'-finished.json')) $finished
        }
    }
    if($null -ne $state.PrimaryError -or $cleanup.Count -or $null -eq $recovery -or -not $recovery.Success -or $state.EmergencyVmOff -or $recovery.GuestRestoreResult.Decision -cne 'AlreadyOriginal' -or $recovery.GuestRestoreResult.SetAttempted -isnot [bool] -or $recovery.GuestRestoreResult.SetAttempted){throw 'CFA1_HOST_OPERATION_REQUIRES_REVIEW'}
    return [pscustomobject]$finished
}

# Local data-only schema validators; no Guest module is imported on HOST.
function Assert-CFA1GuestProperties {
    param($Value,[string[]]$Names)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw 'CFA1_OBJECT_SHAPE'}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw 'CFA1_OBJECT_SHAPE'}}
}
function Assert-CFA1SameGuestBefore {
    param($Actual,$Expected)
    Assert-CFA1HostSnapshot $Actual;Assert-CFA1HostSnapshot $Expected
    foreach($field in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')){
        if([string]$Actual.$field -ine [string]$Expected.$field){throw ('CFA1_BEFORE_MISMATCH:'+ $field)}
    }
}
function Assert-CFA1LeaseReadback {
    param($Snapshot,$Before,[int]$LeaseSemantic)
    Assert-CFA1HostSnapshot $Snapshot
    if($Snapshot.UserSid -cne $Before.UserSid -or $Snapshot.ConnectionSemantic -ne $LeaseSemantic -or
       ($Snapshot.EffectiveSemantic -band 2) -ne 2 -or ($Snapshot.EffectiveSemantic -band 1) -ne ($Before.EffectiveSemantic -band 1) -or
       $Snapshot.PacketDropRaw -ne $Before.PacketDropRaw -or $Snapshot.PacketDropSemantic -ne $Before.PacketDropSemantic){throw 'CFA1_LEASE_READBACK_OR_EFFECTIVE_FAILED'}
}
function Assert-CFA1GuestRestoredSnapshot {
    param($Snapshot,$Before)
    Assert-CFA1HostSnapshot $Snapshot
    if($Snapshot.UserSid -cne $Before.UserSid -or $Snapshot.ConnectionSemantic -ne $Before.ConnectionSemantic -or
       $Snapshot.PacketDropRaw -ne $Before.PacketDropRaw -or $Snapshot.PacketDropSemantic -ne $Before.PacketDropSemantic -or
       $Snapshot.EffectiveSemantic -ne $Before.EffectiveSemantic){throw 'CFA1_FINAL_POLICY_UNVERIFIED'}
}
function Assert-CFA1CoordinatorReceiptBinding {
    param($Value,[string]$Kind,$Held)
    if($Value.Schema -cne ('CNG_CFA1_WATCHDOG_'+$Kind+'_V1') -or $Value.Nonce -cne $Held.Nonce -or
       $Value.OperationSha256 -cne $Held.OperationSha256){throw 'CFA1_RECEIPT_BINDING'}
    $identity=$Value.WatchdogIdentity
    Assert-CFA1GuestProperties $identity @('Pid','CreatedFileTime','ImagePath')
    if($identity.Pid -isnot [ValueType] -or $identity.Pid -is [bool] -or $identity.CreatedFileTime -isnot [string]){throw 'CFA1_RECEIPT_PROCESS_IDENTITY_TYPE'}
    if($identity.Pid -ne $Held.Identity.Pid -or [string]$identity.CreatedFileTime -cne [string]$Held.Identity.CreatedFileTime -or
       $identity.ImagePath -cne $Held.Identity.ImagePath){throw 'CFA1_RECEIPT_PROCESS_IDENTITY'}
}
function Assert-CFA1GuestMutationIntent {
    param($Value,$Held,$Before)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','WatchdogIdentity','MutationMayHaveHappened','LeaseSemantic')
    foreach($field in @('Schema','Nonce','OperationSha256')){
        if($Value.$field -isnot [string]){throw 'CFA1_MUTATION_INTENT_STRING_TYPE'}
    }
    Assert-CFA1CoordinatorReceiptBinding $Value 'MUTATION' $Held
    if($Value.MutationMayHaveHappened -isnot [bool] -or $Value.MutationMayHaveHappened -ne $true -or
       $Value.LeaseSemantic -isnot [ValueType] -or $Value.LeaseSemantic -is [bool] -or
       [decimal]$Value.LeaseSemantic -ne ([int]$Before.ConnectionSemantic -bor 2)){throw 'CFA1_MUTATION_INTENT_LEASE'}
}
function Test-CngAleInteger {
    param($Value,[long]$Minimum=0,[long]$Maximum=[long]::MaxValue)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and $Value -ge $Minimum -and $Value -le $Maximum)
}
function Assert-CngAleIdentity {
    param($Value,$Expected)
    Assert-CFA1GuestProperties $Value @('Pid','CreatedFileTime','ImagePath')
    if(-not (Test-CngAleInteger $Value.Pid 1 ([int]::MaxValue)) -or $Value.CreatedFileTime -isnot [string] -or $Value.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $Value.ImagePath -isnot [string] -or $Value.ImagePath -cnotmatch '^C:\\[^\x00-\x1f]+\.exe$'){throw 'ALE1_PROCESS_IDENTITY'}
    if($null -ne $Expected){foreach($field in @('Pid','CreatedFileTime','ImagePath')){if($Value.$field -cne $Expected.$field){throw 'ALE1_PROCESS_IDENTITY_BINDING'}}}
}
function Assert-CFA1GuestRequest {
    param($Request,[string]$Operation,[string]$Nonce)
    Assert-CFA1GuestProperties $Request @('Schema','Nonce','Mode','ExpectedGuestSid','ExpectedBefore','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')
    foreach($name in @('Schema','Nonce','Mode','ExpectedGuestSid','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')){if($Request.$name -isnot [string]){throw 'ALE1_REQUEST_STRING'}}
    if($Request.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST' -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Request.Nonce -cne $Nonce -or $Operation -cnotin @('RestoreRehearsal','LeaseExpiryWhileAlive') -or $Request.Mode -cne $Operation){throw 'ALE1_REQUEST_BINDING'}
    Assert-CFA1HostSnapshot $Request.ExpectedBefore
    if($Request.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or $Request.ExpectedBefore.UserSid -cne $Request.ExpectedGuestSid -or $Request.ExpectedBefore.ConnectionSemantic -ne 0 -or $Request.ExpectedBefore.EffectiveSemantic -ne 0 -or $Request.ExpectedBefore.PacketDropSemantic -ne 0){throw 'ALE1_FIXED_BASELINE'}
    foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')){if($Request.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_SOURCE_PIN'}}
    if($Request.NativeLibrarySha256 -cne 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97' -or $Request.RunnerSha256 -cne '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'){throw 'ALE1_FROZEN_SOURCE_PIN'}
}
function Assert-CngAleReceiptShape {
    param($Value,[string]$Kind,$Held)
    $names=@('Schema','Nonce','OperationSha256','WatchdogIdentity')
    switch -CaseSensitive ($Kind){
        'PREPARED' {$names+=@('Prepared','Before','LeaseSemantic','LeaseMs')}
        'MUTATION' {$names+=@('MutationMayHaveHappened','LeaseSemantic')}
        'ENABLED' {$names+=@('Enabled','Changed','MutationMayHaveHappened','Snapshot')}
        default {throw 'ALE1_RECEIPT_KIND'}
    }
    Assert-CFA1GuestProperties $Value $names
    foreach($field in @('Schema','Nonce','OperationSha256')){if($Value.$field -isnot [string]){throw 'ALE1_RECEIPT_STRING'}}
    Assert-CFA1CoordinatorReceiptBinding $Value $Kind $Held
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    if($Kind -ceq 'PREPARED'){
        if($Value.Prepared -isnot [bool] -or -not $Value.Prepared -or -not (Test-CngAleInteger $Value.LeaseSemantic 2 2) -or -not (Test-CngAleInteger $Value.LeaseMs 5000 5000)){throw 'ALE1_PREPARED_FLAGS'}
        Assert-CFA1HostSnapshot $Value.Before
    }
    if($Kind -ceq 'ENABLED'){
        foreach($field in @('Enabled','Changed','MutationMayHaveHappened')){if($Value.$field -isnot [bool] -or -not $Value.$field){throw 'ALE1_ENABLED_FLAGS'}}
        Assert-CFA1HostSnapshot $Value.Snapshot
    }
    if($Kind -ceq 'MUTATION'){
        if($Value.MutationMayHaveHappened -isnot [bool] -or -not $Value.MutationMayHaveHappened -or -not (Test-CngAleInteger $Value.LeaseSemantic 2 2)){throw 'ALE1_MUTATION_FLAGS'}
    }
}
function Assert-CngAleFinished {
    param($Value,$Held,$Before,[string]$Mode='LeaseExpiryWhileAlive')
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','WatchdogIdentity','Success','PolicyRestored','PacketDropUnchanged','Reason','PrimaryError','CleanupErrors','FinalSnapshot','NativeCompletion','Prepared','Enabled','Changed','MutationMayHaveHappened','RehearsalRestorationVerified','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')
    foreach($field in @('Schema','Nonce','OperationSha256','Reason','PrimaryError','NativeCompletion')){if($Value.$field -isnot [string]){throw 'ALE1_FINISHED_STRING'}}
    Assert-CFA1CoordinatorReceiptBinding $Value 'FINISHED' $Held
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    foreach($name in @('Prepared','Enabled','Changed','MutationMayHaveHappened','PolicyRestored','PacketDropUnchanged')){if($Value.$name -isnot [bool] -or $Value.$name -ne $true){throw 'ALE1_FINISHED_TRUE_FLAGS'}}
    foreach($name in @('Success','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')){if($Value.$name -isnot [bool] -or $Value.$name -ne $false){throw 'ALE1_FINISHED_FALSE_FLAGS'}}
    $reason='LeaseExpired';$primary='CFA1_LEASEEXPIRED';$rehearsal=$false;if($Mode -ceq 'RestoreRehearsal'){$reason='ParentExited';$primary='CFA1_PARENTEXITED';$rehearsal=$true}
    if($Value.RehearsalRestorationVerified -isnot [bool] -or $Value.RehearsalRestorationVerified -ne $rehearsal -or $Value.Reason -cne $reason -or $Value.PrimaryError -cne $primary -or $Value.NativeCompletion -cne 'Unverified' -or $Value.CleanupErrors -isnot [Array] -or $Value.CleanupErrors.Count){throw 'ALE1_FINISHED_EXPECTED_EXPIRY'}
    Assert-CFA1GuestRestoredSnapshot $Value.FinalSnapshot $Before
}
function Assert-CngAleObservation {
    param($Value,$Held,$Request,$Finished)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','CoreSha256','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','WatchdogIdentity','ParentIdentity','Clock','Frequency','ObservationComplete','Dropped','Truncated','Malformed','PrimaryError','CleanupErrors','LeaseStartCoreNowMs','Events')
    foreach($field in @('Schema','Nonce','OperationSha256','CoreSha256','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','Clock')){if($Value.$field -isnot [string]){throw 'ALE1_OBSERVATION_STRING'}}
    if($Value.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_WATCHDOG_OBSERVATION' -or $Value.Nonce -cne $Held.Nonce -or $Value.OperationSha256 -cne $Held.OperationSha256 -or $Value.CoreSha256 -cne '9DAB8719B51E907686B95AE507156528CFC3A26707345ACE2AB2F2E69A13FF00'){throw 'ALE1_OBSERVATION_BINDING'}
    foreach($name in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')){if($Value.$name -cne $Request.$name){throw 'ALE1_OBSERVATION_SOURCE'}}
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    Assert-CngAleIdentity $Value.ParentIdentity $Held.ParentIdentity
    if($Value.Clock -cne 'Stopwatch.GetTimestamp/Frequency' -or -not (Test-CngAleInteger $Value.Frequency 1) -or $Value.ObservationComplete -isnot [bool] -or -not $Value.ObservationComplete -or -not (Test-CngAleInteger $Value.Dropped) -or $Value.Dropped -ne 0 -or $Value.Truncated -isnot [bool] -or $Value.Truncated -or $Value.Malformed -isnot [bool] -or $Value.Malformed -or $null -ne $Value.PrimaryError -or $Value.CleanupErrors -isnot [Array] -or $Value.CleanupErrors.Count){throw 'ALE1_OBSERVATION_INCOMPLETE'}
    if(-not (Test-CngAleInteger $Value.LeaseStartCoreNowMs) -or $Value.Events -isnot [Array] -or $Value.Events.Count -lt 20 -or $Value.Events.Count -gt 2048 -or [Text.Encoding]::UTF8.GetByteCount(($Value|ConvertTo-Json -Depth 48 -Compress)) -gt 1048576){throw 'ALE1_OBSERVATION_BOUNDS'}
    $lastTicks=-1L;$lastCore=-1L;$ordinal=0L;$latestCore=$null;$mutation=$null;$cancel=$null;$enabled=$null;$finishedEvent=$null;$beforeClose=$null;$close=$null;$publication=$null;$lastQuery=$null;$sets=New-Object 'Collections.Generic.List[object]';$setEnds=0;$lastCoreOrdinal=0L;$expiryAlive=$false;$expiryCancelAbsent=$false;$parentEvents=0;$preparedCount=0;$identityCount=0;$openCount=0;$queryCount=0;$pendingSet=$false
    foreach($event in $Value.Events){
        Assert-CFA1GuestProperties $event @('Ordinal','Kind','Utc','Ticks','CoreNowMs','Data');Assert-CFA1GuestProperties $event.Data @('Name','Value','Error')
        $ordinal++
        if($event.Kind -isnot [string] -or -not (Test-CngAleInteger $event.Ordinal 1) -or $event.Ordinal -ne $ordinal -or -not (Test-CngAleInteger $event.Ticks) -or $event.Ticks -lt $lastTicks -or $event.Utc -isnot [string] -or $event.Utc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$' -or $event.Data.Name -isnot [string] -or $null -ne $event.Data.Error){throw 'ALE1_OBSERVATION_EVENT'}
        $utc=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse($event.Utc,[ref]$utc)){throw 'ALE1_OBSERVATION_TIME'}
        $lastTicks=$event.Ticks
        if($event.Kind -ceq 'CoreNowMs'){
            if(-not (Test-CngAleInteger $event.Data.Value) -or $event.Data.Value -lt $lastCore -or $event.CoreNowMs -cne $event.Data.Value){throw 'ALE1_CORE_CLOCK'}
            $lastCore=$event.Data.Value;$latestCore=$lastCore;$lastCoreOrdinal=$event.Ordinal;$expiryAlive=$false;$expiryCancelAbsent=$false
        }
        if(($null -eq $latestCore -and $null -ne $event.CoreNowMs) -or ($null -ne $latestCore -and $event.CoreNowMs -cne $latestCore)){throw 'ALE1_EVENT_CORE_CLOCK'}
        switch -CaseSensitive ($event.Kind){
            'Identity' {$identityCount++;Assert-CngAleIdentity $event.Data.Value $Held.Identity}
            'OpenParent' {$openCount++;Assert-CngAleIdentity $event.Data.Value $Held.ParentIdentity}
            'ParentAlive' {if($event.Data.Value -isnot [bool]){throw 'ALE1_PARENT_NOT_ALIVE'};if(-not $event.Data.Value -and $Request.Mode -ceq 'LeaseExpiryWhileAlive'){throw 'ALE1_PARENT_NOT_ALIVE'};$parentEvents++;if($event.Ordinal -gt $lastCoreOrdinal){$expiryAlive=($event.Data.Value -eq ($Request.Mode -ceq 'LeaseExpiryWhileAlive'))}}
            'BeforeCloseParentAlive' {if($null -ne $beforeClose -or $event.Data.Value -isnot [bool] -or $event.Data.Value -ne ($Request.Mode -ceq 'LeaseExpiryWhileAlive')){throw 'ALE1_CLOSE_PARENT_NOT_ALIVE'};$beforeClose=$event.Ordinal}
            'CloseParent' {if($null -ne $close){throw 'ALE1_DUPLICATE_CLOSE'};$close=$event.Ordinal}
            'Query' {$queryCount++;Assert-CFA1HostSnapshot $event.Data.Value;if($queryCount -le 2){Assert-CFA1SameGuestBefore $event.Data.Value $Request.ExpectedBefore};if($queryCount -eq 3){Assert-CFA1LeaseReadback $event.Data.Value $Request.ExpectedBefore 2};$lastQuery=$event}
            'SetBegin' {if($pendingSet -or -not (Test-CngAleInteger $event.Data.Value 0 3)) {throw 'ALE1_SET_SEMANTIC'};$pendingSet=$true;$sets.Add($event)}
            'SetEnd' {if(-not $pendingSet -or $null -ne $event.Data.Value){throw 'ALE1_SET_END'};$pendingSet=$false;$setEnds++}
            'ReadControl' {
                if($event.Data.Name -cnotin @('enable','stop','cancel')){throw 'ALE1_CONTROL_KIND'}
                if($null -ne $event.Data.Value){
                    Assert-CFA1GuestProperties $event.Data.Value @('Schema','Nonce','OperationSha256');foreach($field in @('Schema','Nonce','OperationSha256')){if($event.Data.Value.$field -isnot [string]){throw 'ALE1_CONTROL_STRING'}}
                    if($event.Data.Name -cne 'enable' -or $event.Data.Value.Schema -cne 'CNG_CFA1_ENABLE_REQUEST_V1' -or $event.Data.Value.Nonce -cne $Held.Nonce -or $event.Data.Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_UNEXPECTED_CONTROL'}
                }
                if($event.Data.Name -ceq 'cancel' -and $null -eq $event.Data.Value -and $event.Ordinal -gt $lastCoreOrdinal){$expiryCancelAbsent=$true}
            }
            'ReceiptPersisted' {
                switch -CaseSensitive ($event.Data.Name){
                    'prepared' {$preparedCount++;Assert-CngAleReceiptShape $event.Data.Value 'PREPARED' $Held;Assert-CFA1SameGuestBefore $event.Data.Value.Before $Request.ExpectedBefore}
                    'mutation' {if($null -ne $mutation -or $latestCore -cne $Value.LeaseStartCoreNowMs){throw 'ALE1_LEASE_START_MAPPING'};Assert-CngAleReceiptShape $event.Data.Value 'MUTATION' $Held;Assert-CFA1GuestMutationIntent $event.Data.Value $Held $Request.ExpectedBefore;$mutation=$event.Ordinal}
                    'enabled' {if($null -ne $enabled){throw 'ALE1_DUPLICATE_ENABLED'};Assert-CngAleReceiptShape $event.Data.Value 'ENABLED' $Held;Assert-CFA1LeaseReadback $event.Data.Value.Snapshot $Request.ExpectedBefore 2;$enabled=$event.Ordinal}
                    'cancel' {if($null -ne $cancel){throw 'ALE1_DUPLICATE_CANCEL'};Assert-CFA1GuestProperties $event.Data.Value @('Schema','Nonce','OperationSha256');foreach($field in @('Schema','Nonce','OperationSha256')){if($event.Data.Value.$field -isnot [string]){throw 'ALE1_CONTROL_STRING'}};if($event.Data.Value.Schema -cne 'CNG_CFA1_CANCEL_REQUEST_V1' -or $event.Data.Value.Nonce -cne $Held.Nonce -or $event.Data.Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_CANCEL_BINDING'};$cancel=$event.Ordinal}
                    'finished' {if($null -ne $finishedEvent -or ($event.Data.Value|ConvertTo-Json -Depth 32 -Compress) -cne ($Finished|ConvertTo-Json -Depth 32 -Compress)){throw 'ALE1_FINISHED_EVENT'};$finishedEvent=$event.Ordinal}
                    default {throw 'ALE1_RECEIPT_KIND'}
                }
            }
            'ObservationPublicationAttempt' {if($null -ne $publication){throw 'ALE1_DUPLICATE_PUBLICATION'};$publication=$event.Ordinal}
            'CoreNowMs' {}
            default {throw 'ALE1_UNKNOWN_EVENT'}
        }
        if($event.Kind -cnotin @('ReadControl','ReceiptPersisted') -and $event.Data.Name -cne ''){throw 'ALE1_EVENT_NAME'}
    }
    if($pendingSet -or $preparedCount -ne 1 -or $identityCount -ne 1 -or $openCount -ne 1 -or $queryCount -ne 5 -or $sets.Count -ne 2 -or $setEnds -ne 2 -or $sets[0].Data.Value -ne 2 -or $sets[1].Data.Value -ne 0 -or $null -eq $mutation -or $null -eq $enabled -or $null -eq $cancel -or $null -eq $beforeClose -or $null -eq $close -or $null -eq $finishedEvent -or $null -eq $publication -or $mutation -ge $sets[0].Ordinal -or $sets[0].Ordinal -ge $enabled -or $enabled -ge $lastCoreOrdinal -or $lastCoreOrdinal -ge $cancel -or $cancel -ge $sets[1].Ordinal -or $sets[1].Ordinal -ge $lastQuery.Ordinal -or $lastQuery.Ordinal -ge $beforeClose -or $beforeClose -ge $close -or $close -ge $finishedEvent -or $finishedEvent -ge $publication -or $publication -ne $ordinal -or -not $expiryAlive -or -not $expiryCancelAbsent -or $parentEvents -lt 3 -or ($Request.Mode -ceq 'LeaseExpiryWhileAlive' -and ($lastCore-$Value.LeaseStartCoreNowMs) -lt 5000)){throw 'ALE1_EXPIRY_CAUSAL_SEQUENCE'}
    Assert-CFA1GuestRestoredSnapshot $lastQuery.Data.Value $Request.ExpectedBefore
    $preparedEvents=@($Value.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'prepared'})
    if($preparedEvents.Count -ne 1 -or $preparedEvents[0].Ordinal -ge $mutation){throw 'ALE_HOST_PREPARED_BEFORE_MUTATION'}
    if(@($Value.Events|Where-Object {$_.Kind -ceq 'CoreNowMs' -and $_.Ordinal -gt $mutation -and $_.Ordinal -lt $sets[0].Ordinal}).Count){throw 'ALE_HOST_LEASE_START_CAUSAL_WINDOW'}
    # Exact final core iteration and recovery order. These are source-locked
    # backend calls; a later observer liveness sample cannot replace the core's.
    foreach($parentEvent in @($Value.Events|Where-Object {$_.Kind -ceq 'ParentAlive' -and $_.Ordinal -lt $lastCoreOrdinal})){if(-not $parentEvent.Data.Value){throw 'ALE_HOST_PREFIX_PARENT_DEAD'}}
    Assert-CngAleObservationPrefix $Value.Events $mutation $enabled $lastCoreOrdinal $Value.LeaseStartCoreNowMs
    $suffix=@('CoreNowMs','ReadControl','ParentAlive','ReadControl','ReceiptPersisted','Query','SetBegin','SetEnd','Query','BeforeCloseParentAlive','CloseParent','ReceiptPersisted','ObservationPublicationAttempt')
    if(($Value.Events.Count-$lastCoreOrdinal+1) -ne $suffix.Count){throw 'ALE1_EXPIRY_SUFFIX'}
    for($i=0;$i -lt $suffix.Count;$i++){if($Value.Events[$lastCoreOrdinal-1+$i].Kind -cne $suffix[$i]){throw 'ALE1_EXPIRY_SUFFIX'}}
    foreach($offset in @(1,3)){$control=$Value.Events[$lastCoreOrdinal-1+$offset];if($control.Data.Name -cne 'cancel' -or $null -ne $control.Data.Value){throw 'ALE1_EXPIRY_CANCEL_BEFORE_RESTORE'}}
    if($Value.Events[$lastCoreOrdinal+1].Data.Value -isnot [bool] -or $Value.Events[$lastCoreOrdinal+1].Data.Value -ne ($Request.Mode -ceq 'LeaseExpiryWhileAlive')){throw 'ALE1_EXPIRY_CORE_PARENT_ALIVE'}
    Assert-CFA1LeaseReadback $Value.Events[$lastCoreOrdinal+4].Data.Value $Request.ExpectedBefore 2
    foreach($offset in @(10,12)){if($null -ne $Value.Events[$lastCoreOrdinal-1+$offset].Data.Value){throw 'ALE1_OBSERVATION_NULL_VALUE'}}
}
function Assert-CngAleAfterWatchdog {
    param($Value,$Held,$Before)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','CoordinatorIdentity','WatchdogIdentity','FinishedSha256','ObservationSha256','Snapshot','Utc','Ticks','Frequency','SelfAlive','NativeAttempted','StopSent','CancellationSent')
    foreach($field in @('Schema','Nonce','OperationSha256')){if($Value.$field -isnot [string]){throw 'ALE1_AFTER_STRING'}}
    if($Value.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG' -or $Value.Nonce -cne $Held.Nonce -or $Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_AFTER_BINDING'}
    Assert-CngAleIdentity $Value.CoordinatorIdentity $Held.ParentIdentity;Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    foreach($name in @('FinishedSha256','ObservationSha256')){if($Value.$name -isnot [string] -or $Value.$name -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_AFTER_PIN'}}
    if($Value.FinishedSha256 -cne $Held.FinishedSha256 -or $Value.ObservationSha256 -cne $Held.ObservationSha256){throw 'ALE1_AFTER_RAW_PIN_BINDING'}
    if($Value.Utc -isnot [string] -or $Value.Utc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$'){throw 'ALE1_AFTER_TIME'}
    $utc=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse($Value.Utc,[ref]$utc)){throw 'ALE1_AFTER_TIME'}
    if($Value.SelfAlive -isnot [bool] -or -not $Value.SelfAlive -or -not (Test-CngAleInteger $Value.Ticks) -or -not (Test-CngAleInteger $Value.Frequency 1)){throw 'ALE1_AFTER_SELF_ALIVE'}
    foreach($name in @('NativeAttempted','StopSent','CancellationSent')){if($Value.$name -isnot [bool] -or $Value.$name){throw 'ALE1_AFTER_UNEXPECTED_ACTION'}}
    Assert-CFA1GuestRestoredSnapshot $Value.Snapshot $Before
}
function Assert-CngAleProperties {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('ALE_HOST_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('ALE_HOST_SHAPE_'+$Label)}}
}
function Assert-CngAleJsonNoDuplicateKeys {
    param([string]$Text)
    # JSON lexical strings are one token, so braces/commas inside strings cannot
    # alter this object-key stack. The standard parser checks remaining syntax.
    $stack=New-Object 'Collections.Generic.List[object]'
    foreach($match in [regex]::Matches($Text,'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|[{}\[\],:]|true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')){
        $t=$match.Value
        if($t -ceq '{'){$stack.Add(@{Object=$true;Key=$true;Keys=(New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal))});continue}
        if($t -ceq '['){$stack.Add(@{Object=$false});continue}
        if($t -cin @('}',']')){if($stack.Count){$stack.RemoveAt($stack.Count-1)};continue}
        if(-not $stack.Count){continue};$frame=$stack[$stack.Count-1]
        if($frame.Object){
            if($t -ceq ','){$frame.Key=$true;continue}
            if($frame.Key -and $t.StartsWith('"')){
                $key=ConvertFrom-CFA1Json -InputObject $t
                if(-not $frame.Keys.Add($key)){throw 'ALE_HOST_DUPLICATE_JSON_KEY'};$frame.Key=$false
            }
        }
    }
}
function Assert-CngAleProcessImageIdentity {
    param($Reported,$Native,$Expected=$null)
    foreach($id in @($Reported,$Native,$Expected)){
        if($null -eq $id){if($null -eq $Expected -and $null -ne $Reported -and $null -ne $Native){continue};throw 'ALE_IMAGE_IDENTITY_SHAPE'}
        if(@($id.PSObject.Properties).Count -ne 3){throw 'ALE_IMAGE_IDENTITY_SHAPE'}
        foreach($name in @('Pid','CreatedFileTime','ImagePath')){if(@($id.PSObject.Properties.Name) -cnotcontains $name){throw 'ALE_IMAGE_IDENTITY_SHAPE'}}
        if(($id.Pid -isnot [int] -and $id.Pid -isnot [long]) -or $id.Pid -lt 1 -or $id.Pid -gt [int]::MaxValue -or $id.CreatedFileTime -isnot [string] -or $id.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $id.ImagePath -isnot [string]){throw 'ALE_IMAGE_IDENTITY_TYPE'}
    }
    $fixed='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    if($Native.ImagePath -cne $fixed -or $Reported.ImagePath -cnotmatch '^[\x20-\x7e]+$' -or -not [string]::Equals($Reported.ImagePath,$fixed,[StringComparison]::OrdinalIgnoreCase)){throw 'ALE_IMAGE_PATH'}
    if($Reported.Pid -cne $Native.Pid -or $Reported.CreatedFileTime -cne $Native.CreatedFileTime){throw 'ALE_IMAGE_PROCESS_BINDING'}
    if($null -ne $Expected){foreach($name in @('Pid','CreatedFileTime','ImagePath')){if($Native.$name -cne $Expected.$name){throw 'ALE_IMAGE_EXPECTED_IDENTITY'}}}
}

function Assert-CngAleLaunchImageObservation {
    param($Value,[string]$Nonce,[string]$NativeSha256,$Coordinator,$Watchdog)
    $fields=@('Schema','Nonce','NativeLibrarySha256','CoordinatorMainModuleIdentity','CoordinatorNativeIdentity','WatchdogMainModuleIdentity','WatchdogNativeIdentity');$transport=@('PSComputerName','RunspaceId','PSShowComputerName')
    foreach($name in @($Value.PSObject.Properties.Name)){if($name -cnotin ($fields+$transport)){throw 'ALE_IMAGE_OBSERVATION_FIELD'}}
    foreach($name in $fields){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw 'ALE_IMAGE_OBSERVATION_FIELD'}}
    if(@($Value.PSObject.Properties.Name|Where-Object {$_ -cin $transport}).Count){
        foreach($name in $transport){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw 'ALE_IMAGE_TRANSPORT'}}
        $runspace=[guid]::Empty
        if($Value.PSComputerName -isnot [string] -or $Value.PSComputerName -cne 'CNG-A7-Disposable-Offline-20261028' -or ($Value.RunspaceId -isnot [guid] -and $Value.RunspaceId -isnot [string]) -or -not [guid]::TryParse([string]$Value.RunspaceId,[ref]$runspace) -or $runspace -eq [guid]::Empty -or $Value.PSShowComputerName -isnot [bool] -or -not $Value.PSShowComputerName){throw 'ALE_IMAGE_TRANSPORT'}
    }
    if($Value.Schema -isnot [string] -or $Value.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_LAUNCH_IMAGE_OBSERVATION' -or $Value.Nonce -isnot [string] -or $Value.Nonce -cne $Nonce -or $Value.NativeLibrarySha256 -isnot [string] -or $Value.NativeLibrarySha256 -cnotmatch '^[A-F0-9]{64}$' -or $Value.NativeLibrarySha256 -cne $NativeSha256){throw 'ALE_IMAGE_OBSERVATION_BINDING'}
    Assert-CngAleProcessImageIdentity $Value.CoordinatorMainModuleIdentity $Value.CoordinatorNativeIdentity $Coordinator
    Assert-CngAleProcessImageIdentity $Value.WatchdogMainModuleIdentity $Value.WatchdogNativeIdentity $Watchdog
}

function Assert-CngAleRuntime {
    param($Runtime,$Coordinator,$Watchdog)
    Assert-CngAleProperties $Runtime @('WindowsVersion','PowerShellVersion','PSEdition','ImagePath','ImageBytes','ImageSha256','ImageFileVersion','CoordinatorIdentity','WatchdogIdentity') 'RUNTIME'
    foreach($field in @('WindowsVersion','PowerShellVersion','PSEdition','ImagePath','ImageSha256','ImageFileVersion')){if($Runtime.$field -isnot [string]){throw 'ALE_RUNTIME_STRING'}}
    if($Runtime.WindowsVersion -cnotmatch '^10\.0\.[0-9]+(?:\.[0-9]+)?$' -or $Runtime.PowerShellVersion -cnotmatch '^5\.1\.' -or $Runtime.PSEdition -cne 'Desktop' -or
       $Runtime.ImagePath -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -or -not (Test-CFA1HostInteger $Runtime.ImageBytes 1 16777216) -or
       $Runtime.ImageSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Runtime.ImageFileVersion.Length -lt 1 -or $Runtime.ImageFileVersion.Length -gt 128){throw 'ALE_RUNTIME_BINDING'}
    Assert-CngAleIdentity $Runtime.CoordinatorIdentity $Coordinator;Assert-CngAleIdentity $Runtime.WatchdogIdentity $Watchdog
}
function New-CngAleSourceBinding {
    param([hashtable]$Hashes,[string]$HostHash,$Payload)
    if($HostHash -cne $Hashes['A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1']){throw 'ALE_HOST_ACTUAL_MODULE_HASH'}
    # Fixed row order and LF byte serialization avoid object ordering/culture
    # ambiguity; no self hash literal occurs in any runtime script.
    $lines=New-Object 'Collections.Generic.List[string]'
    foreach($row in $Payload){$lines.Add($row.Name+'|'+[string]$row.Bytes+'|'+$row.Sha256)}
    return [pscustomobject][ordered]@{HostModuleSha256=$HostHash;
        NativeLibrarySha256=$Hashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'];RunnerSha256=$Hashes['A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1'];
        WatchdogSha256=$Hashes['A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1'];GuestScriptSha256=$Hashes['A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1'];
        SourceClosureSha256=(Get-CFA1HostSha256 ([Text.Encoding]::UTF8.GetBytes(([string]::Join("`n",$lines.ToArray()))+"`n")))}
}
function Assert-CngAleRehearsalTicket {
    param($Receipt,$SourceBinding,$Operation,[string]$ControlRoot)
    Assert-CngAleProperties $Receipt @('Schema','Nonce','Mode','PrimaryError','SourceBinding','CleanupErrors','Recovery','RehearsalAccepted','SampleAccepted','Payload','RequestSha256','ReturnedSha256','WatchdogFinishedSha256','EmergencyVmOff','AutomaticRetry','HostImagesExecuted','HostAuditChanged','ProductionAuthorized','HardDeadlineProved','Utc') 'REHEARSAL_FINISHED'
    Assert-CngAleProperties $Receipt.Recovery @('Schema','PrimaryError','CleanupErrors','NativeCompletionVerified','CoordinatorCompletionVerified','WatchdogCompletionVerified','PolicyObservedOriginal','RestoreAttempted','PolicyRestored','IndependentFinalSnapshot','GuestRestoreResult','RecoveryPersisted','VmOffAttempted','VmOffConfirmed','MemoryRestored','Success','ProductionAuthorized','HardDeadlineProved') 'REHEARSAL_RECOVERY'
    foreach($field in @('SampleAccepted','EmergencyVmOff','AutomaticRetry','HostImagesExecuted','HostAuditChanged','ProductionAuthorized','HardDeadlineProved')){if($Receipt.$field -isnot [bool] -or $Receipt.$field){throw 'ALE_REHEARSAL_FALSE_SCOPE_FLAGS'}}
    foreach($field in @('NativeCompletionVerified','ProductionAuthorized','HardDeadlineProved')){if($Receipt.Recovery.$field -isnot [bool] -or $Receipt.Recovery.$field){throw 'ALE_REHEARSAL_RECOVERY_SCOPE_FLAGS'}}
    if($Receipt.CleanupErrors -isnot [Array] -or $Receipt.Recovery.CleanupErrors -isnot [Array] -or $Receipt.Recovery.CleanupErrors.Count -or $null -ne $Receipt.Recovery.PrimaryError -or $Receipt.Recovery.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_HOST_RECOVERY'){throw 'ALE_REHEARSAL_ERROR_FIELDS'}
    foreach($field in @('RequestSha256','ReturnedSha256','WatchdogFinishedSha256')){if($Receipt.$field -isnot [string] -or $Receipt.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE_REHEARSAL_RAW_HASH_TYPE'}}
    Assert-CngAleProperties $Receipt.SourceBinding @($SourceBinding.PSObject.Properties.Name) 'REHEARSAL_SOURCE'
    foreach($field in @($SourceBinding.PSObject.Properties.Name)){if($Receipt.SourceBinding.$field -isnot [string] -or $Receipt.SourceBinding.$field -cne $SourceBinding.$field){throw 'ALE_REHEARSAL_SOURCE_MISMATCH'}}
    if($Receipt.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_HOST_FINISHED' -or $Receipt.Nonce -isnot [string] -or $Receipt.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Receipt.Nonce -ceq $Operation.Nonce -or
       $Receipt.Mode -cne 'RestoreRehearsal' -or $Receipt.RehearsalAccepted -isnot [bool] -or -not $Receipt.RehearsalAccepted -or $null -ne $Receipt.PrimaryError -or @($Receipt.CleanupErrors).Count -or
       $Receipt.EmergencyVmOff -isnot [bool] -or $Receipt.EmergencyVmOff -or $Receipt.Recovery.Success -isnot [bool] -or -not $Receipt.Recovery.Success -or
       $Receipt.Recovery.PolicyRestored -isnot [bool] -or -not $Receipt.Recovery.PolicyRestored -or $Receipt.Recovery.VmOffConfirmed -isnot [bool] -or -not $Receipt.Recovery.VmOffConfirmed -or
       $Receipt.Recovery.MemoryRestored -isnot [bool] -or -not $Receipt.Recovery.MemoryRestored -or $Receipt.Recovery.GuestRestoreResult.SetAttempted -isnot [bool] -or $Receipt.Recovery.GuestRestoreResult.SetAttempted -or
       $Receipt.Recovery.GuestRestoreResult.Decision -cne 'AlreadyOriginal' -or [IO.Path]::GetDirectoryName($Operation.RehearsalReceiptPath) -cne $ControlRoot -or
       [IO.Path]::GetFileName($Operation.RehearsalReceiptPath) -cne ('audit-lease-expiry-v1-'+$Receipt.Nonce+'-finished.json')){throw 'ALE_REHEARSAL_NOT_ACCEPTED'}
}
function Assert-CngAleRehearsalRawClosure {
    param($Receipt,[string]$Path)
    $root=[IO.Path]::GetDirectoryName($Path);$tag='audit-lease-expiry-v1-'+$Receipt.Nonce
    foreach($pair in @(@('returned','ReturnedSha256'),@('request','RequestSha256'))){
        $rawPath=Join-Path $root ($tag+'-'+$pair[0]+'.json')
        $rawItem=Get-Item -LiteralPath $rawPath -Force -ErrorAction Stop
        if($rawItem.Length -lt 1 -or $rawItem.Length -gt 16777216 -or ($rawItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'ALE_REHEARSAL_RAW_FILE_BOUND'}
        if($Receipt.($pair[1]) -isnot [string] -or $Receipt.($pair[1]) -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath $rawPath -Algorithm SHA256).Hash -cne $Receipt.($pair[1])){throw 'ALE_REHEARSAL_RAW_BINDING'}
    }
    $returnedPath=Join-Path $root ($tag+'-returned.json');$text=[IO.File]::ReadAllText($returnedPath);Assert-CngAleJsonNoDuplicateKeys $text;$envelope=ConvertTo-CngAleEnvelope ($text|ConvertFrom-CFA1Json)
    $decoded=Save-CFA1HostEvidenceEnvelope $envelope $Receipt.Nonce (Join-Path $root ($tag+'-evidence')) -AllowExisting -RequireExisting
    $finishedRaw=[IO.File]::ReadAllBytes((Join-Path (Join-Path $root ($tag+'-evidence')) 'watchdog-finished.json'))
    if((Get-CFA1HostSha256 $finishedRaw) -cne $Receipt.WatchdogFinishedSha256){throw 'ALE_REHEARSAL_FINISHED_RAW_BINDING'}
    Assert-CngAleRehearsalHostOriginals $Receipt $root $tag $decoded
    $request=$decoded['request.json'];$op=[pscustomobject]@{Nonce=$Receipt.Nonce;Mode='RestoreRehearsal';ExpectedGuestSid=$request.ExpectedGuestSid;GuestStageRoot=('C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+$Receipt.Nonce);Payload=$Receipt.Payload}
    Assert-CFA1HostExperimentEvidence $decoded $op $request.ExpectedBefore $envelope.CoordinatorIdentity (Get-CFA1HostSha256 ([IO.File]::ReadAllBytes((Join-Path (Join-Path $root ($tag+'-evidence')) 'watchdog-operation.json')))) $envelope.CoordinatorExitCode $envelope $Receipt.RequestSha256 $Receipt.SourceBinding
}
function Assert-CFA1HostExperimentEvidence {
    param([Collections.IDictionary]$Decoded,$Operation,$Before,$Launch,[string]$OperationHash,$CoordinatorExitCode,$Envelope,[string]$RequestHash,$SourceBinding)
    $required=@('request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json')
    if($Operation.Mode -ceq 'RestoreRehearsal'){$required+=@('rehearsal-exit.json')}else{$required+=@('coordinator-after-watchdog.json','result.json')}
    if($Decoded.Count -ne $required.Count){throw 'ALE_HOST_RAW_CLOSED_SET'}
    foreach($name in $required){if(-not $Decoded.Contains($name)){throw ('ALE_HOST_RAW_REQUIRED:'+ $name)}}
    $request=$Decoded['request.json'];Assert-CFA1GuestRequest $request $Operation.Mode $Operation.Nonce
    if(($request.ExpectedBefore|ConvertTo-Json -Compress) -cne ($Before|ConvertTo-Json -Compress)){throw 'ALE_HOST_BEFORE_REQUEST'}
    $hashes=@{};foreach($row in $Envelope.Files){$hashes[$row.Name]=$row.Sha256}
    if($hashes['request.json'] -cne $RequestHash -or $hashes['watchdog-operation.json'] -cne $OperationHash){throw 'ALE_HOST_RAW_REQUEST_OPERATION_HASH'}
    foreach($pair in @(@('HostScriptSha256','HostModuleSha256'),@('NativeLibrarySha256','NativeLibrarySha256'),@('RunnerSha256','RunnerSha256'),@('WatchdogSha256','WatchdogSha256'),@('GuestScriptSha256','GuestScriptSha256'))){if($request.($pair[0]) -cne $SourceBinding.($pair[1])){throw 'ALE_HOST_REQUEST_SOURCE'}}
    $op=$Decoded['watchdog-operation.json'];Assert-CngAleProperties $op @('Schema','Nonce','Mode','ParentPid','ParentCreatedFileTime','ParentImagePath','StageRoot','Before','LeaseSemantic','LeaseMs','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid') 'OPERATION'
    foreach($field in @('Schema','Nonce','Mode','ParentCreatedFileTime','ParentImagePath','StageRoot','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')){if($op.$field -isnot [string]){throw 'ALE_HOST_OPERATION_STRING'}}
    if($op.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $op.Nonce -cne $Operation.Nonce -or $op.Mode -cne 'Rehearsal' -or $op.StageRoot -cne $Operation.GuestStageRoot -or
       -not (Test-CFA1HostInteger $op.LeaseMs 5000 5000) -or -not (Test-CFA1HostInteger $op.LeaseSemantic 2 2) -or $op.ExpectedGuestSid -cne $Operation.ExpectedGuestSid){throw 'ALE_HOST_WATCHDOG_OPERATION'}
    $parent=[pscustomobject]@{Pid=$op.ParentPid;CreatedFileTime=$op.ParentCreatedFileTime;ImagePath=$op.ParentImagePath};Assert-CngAleIdentity $parent $Launch
    Assert-CFA1SameGuestBefore $op.Before $Before
    foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')){if($op.$field -cne $request.$field){throw 'ALE_HOST_OPERATION_SOURCE'}}
    $finished=$Decoded['watchdog-finished.json'];$wd=$finished.WatchdogIdentity
    Assert-CngAleIdentity $wd $Envelope.WatchdogIdentity;Assert-CngAleIdentity $Launch $Envelope.CoordinatorIdentity
    if($wd.Pid -eq $Launch.Pid -or $wd.ImagePath -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'){throw 'ALE_HOST_WATCHDOG_SEPARATE'}
    $held=[pscustomobject]@{Nonce=$Operation.Nonce;OperationSha256=$OperationHash;Identity=$wd;ParentIdentity=$Launch;FinishedSha256=$hashes['watchdog-finished.json'];ObservationSha256=$hashes['watchdog-observation.json']}
    foreach($pair in @(@('watchdog-prepared.json','PREPARED'),@('watchdog-mutation.json','MUTATION'),@('watchdog-enabled.json','ENABLED'))){Assert-CngAleReceiptShape $Decoded[$pair[0]] $pair[1] $held}
    Assert-CFA1SameGuestBefore $Decoded['watchdog-prepared.json'].Before $Before
    Assert-CFA1GuestMutationIntent $Decoded['watchdog-mutation.json'] $held $Before
    Assert-CFA1LeaseReadback $Decoded['watchdog-enabled.json'].Snapshot $Before 2
    foreach($kind in @('enable','cancel')){
        $control=$Decoded[$kind+'.request.json'];Assert-CngAleProperties $control @('Schema','Nonce','OperationSha256') 'CONTROL'
        foreach($field in @('Schema','Nonce','OperationSha256')){if($control.$field -isnot [string]){throw 'ALE_HOST_CONTROL_TYPE'}}
        if($control.Schema -cne ('CNG_CFA1_'+$kind.ToUpperInvariant()+'_REQUEST_V1') -or $control.Nonce -cne $Operation.Nonce -or $control.OperationSha256 -cne $OperationHash){throw 'ALE_HOST_CONTROL_BINDING'}
    }
    $ce=$Decoded['coordinator-enabled.json'];Assert-CngAleProperties $ce @('Schema','Nonce','OperationSha256','Snapshot') 'COORDINATOR_ENABLED'
    foreach($field in @('Schema','Nonce','OperationSha256')){if($ce.$field -isnot [string]){throw 'ALE_HOST_COORDINATOR_ENABLED_TYPE'}}
    if($ce.Schema -cne 'CNG_CFA1_COORDINATOR_ENABLED_V1' -or $ce.Nonce -cne $Operation.Nonce -or $ce.OperationSha256 -cne $OperationHash){throw 'ALE_HOST_COORDINATOR_ENABLED'}
    Assert-CFA1LeaseReadback $ce.Snapshot $Before 2
    Assert-CngAleFinished $finished $held $Before $Operation.Mode
    Assert-CngAleObservation $Decoded['watchdog-observation.json'] $held $request $finished
    foreach($event in $Decoded['watchdog-observation.json'].Events){
        if($event.Kind -ceq 'ReceiptPersisted'){
            $file='watchdog-'+$event.Data.Name+'.json';if($event.Data.Name -ceq 'cancel'){$file='cancel.request.json'}
            if(($event.Data.Value|ConvertTo-Json -Depth 48 -Compress) -cne ($Decoded[$file]|ConvertTo-Json -Depth 48 -Compress)){throw 'ALE_HOST_RECEIPT_RAW_EVENT_MISMATCH'}
        }
    }
    $queries=@($Decoded['watchdog-observation.json'].Events|Where-Object {$_.Kind -ceq 'Query'})
    foreach($pair in @(@($queries[0].Data.Value,$Decoded['watchdog-prepared.json'].Before),@($queries[2].Data.Value,$Decoded['watchdog-enabled.json'].Snapshot),@($queries[4].Data.Value,$finished.FinalSnapshot))){
        if(($pair[0]|ConvertTo-Json -Depth 16 -Compress) -cne ($pair[1]|ConvertTo-Json -Depth 16 -Compress)){throw 'ALE_HOST_QUERY_RAW_MIRROR'}
    }
    if($Envelope.CoordinatorExited -isnot [bool] -or -not $Envelope.CoordinatorExited -or $Envelope.WatchdogExited -isnot [bool] -or -not $Envelope.WatchdogExited -or
       -not (Test-CFA1HostInteger $Envelope.WatchdogExitCode 0 0) -or -not (Test-CFA1HostInteger $CoordinatorExitCode 0 ([int]::MaxValue))){throw 'ALE_HOST_HELD_COMPLETION'}
    Assert-CngAleRuntime $Envelope.Runtime $Launch $wd
    $resultName='result.json';if($Operation.Mode -ceq 'RestoreRehearsal'){$resultName='rehearsal-exit.json'};$result=$Decoded[$resultName]
    Assert-CngAleProperties $result @('Schema','Nonce','Mode','Success','SampleAccepted','LeaseExpiryWhileAliveSampleAccepted','Classification','RequestSha256','OperationSha256','Before','EnabledSnapshot','FinalSnapshot','WatchdogPrepared','WatchdogEnabled','WatchdogFinished','WatchdogObservation','CoordinatorAfterWatchdog','WatchdogExitCode','WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened','NativeAttempted','NativeCompletion','CancellationRequested','FallbackRestore','PrimaryError','CleanupErrors','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady') 'COORDINATOR_RESULT'
    foreach($field in @('Schema','Nonce','Mode','Classification','RequestSha256','OperationSha256','NativeCompletion')){if($result.$field -isnot [string]){throw 'ALE_HOST_RESULT_STRING'}}
    if($result.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT' -or $result.Nonce -cne $Operation.Nonce -or $result.Mode -cne $Operation.Mode -or $result.RequestSha256 -cne $RequestHash -or
       $result.OperationSha256 -cne $OperationHash -or $result.NativeCompletion -cne 'Unverified'){throw 'ALE_HOST_RESULT_BINDING'}
    foreach($field in @('NativeAttempted','CancellationRequested','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')){if($result.$field -isnot [bool] -or $result.$field){throw 'ALE_HOST_RESULT_FALSE_FLAGS'}}
    Assert-CFA1SameGuestBefore $result.Before $Before
    Assert-CFA1LeaseReadback $result.EnabledSnapshot $Before 2
    foreach($pair in @(@($result.Before,$op.Before),@($result.EnabledSnapshot,$ce.Snapshot))){if(($pair[0]|ConvertTo-Json -Depth 16 -Compress) -cne ($pair[1]|ConvertTo-Json -Depth 16 -Compress)){throw 'ALE_HOST_COORDINATOR_QUERY_MIRROR'}}
    if($Operation.Mode -ceq 'RestoreRehearsal'){
        foreach($field in @('WatchdogPrepared','WatchdogEnabled','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened')){if($result.$field -isnot [bool] -or -not $result.$field){throw 'ALE_HOST_REHEARSAL_TRUE_FLAGS'}}
        foreach($field in @('WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged')){if($result.$field -isnot [bool] -or $result.$field){throw 'ALE_HOST_REHEARSAL_FALSE_FLAGS'}}
        foreach($field in @('WatchdogFinished','WatchdogObservation','CoordinatorAfterWatchdog','WatchdogExitCode','FallbackRestore','FinalSnapshot')){if($null -ne $result.$field){throw 'ALE_HOST_REHEARSAL_NULL_FIELDS'}}
        if($CoordinatorExitCode -ne 73 -or $result.Classification -cne 'REHEARSAL_INTENTIONAL_COORDINATOR_EXIT' -or $result.Success -isnot [bool] -or $result.Success -or $result.SampleAccepted -isnot [bool] -or $result.SampleAccepted -or
           $result.LeaseExpiryWhileAliveSampleAccepted -isnot [bool] -or $result.LeaseExpiryWhileAliveSampleAccepted -or $null -ne $result.PrimaryError -or @($result.CleanupErrors).Count){throw 'ALE_HOST_REHEARSAL_DISPOSITION'}
    }else{
        if($result.Classification -cne 'FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE_ACCEPTED' -or $CoordinatorExitCode -ne 0 -or $null -ne $result.PrimaryError -or @($result.CleanupErrors).Count -or $null -ne $result.FallbackRestore -or -not (Test-CFA1HostInteger $result.WatchdogExitCode 0 0)){throw 'ALE_HOST_TARGET_DISPOSITION'}
        foreach($field in @('Success','SampleAccepted','LeaseExpiryWhileAliveSampleAccepted','WatchdogPrepared','WatchdogEnabled','WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened')){if($result.$field -isnot [bool] -or -not $result.$field){throw 'ALE_HOST_TARGET_TRUE_FLAGS'}}
        foreach($pair in @(@('WatchdogFinished','watchdog-finished.json'),@('WatchdogObservation','watchdog-observation.json'),@('CoordinatorAfterWatchdog','coordinator-after-watchdog.json'))){if(($result.($pair[0])|ConvertTo-Json -Depth 48 -Compress) -cne ($Decoded[$pair[1]]|ConvertTo-Json -Depth 48 -Compress)){throw 'ALE_HOST_RESULT_RAW_EQ'}}
        $ack=$Decoded['coordinator-after-watchdog.json'];Assert-CngAleAfterWatchdog $ack $held $Before
        $obs=$Decoded['watchdog-observation.json'];if($ack.Frequency -ne $obs.Frequency -or $ack.Ticks -lt $obs.Events[-1].Ticks){throw 'ALE_HOST_ACK_CLOCK'}
        Assert-CFA1GuestRestoredSnapshot $result.FinalSnapshot $Before
        if(($result.FinalSnapshot|ConvertTo-Json -Depth 16 -Compress) -cne ($ack.Snapshot|ConvertTo-Json -Depth 16 -Compress)){throw 'ALE_HOST_FINAL_ACK_MIRROR'}
    }
}

function ConvertTo-CngAleEnvelope {
    param($Remote)
    $fields=@('Nonce','Files','CoordinatorExited','CoordinatorExitCode','WatchdogExited','WatchdogExitCode','CoordinatorIdentity','WatchdogIdentity','Runtime')
    foreach($name in @($Remote.PSObject.Properties.Name)){if($name -cnotin ($fields+@('PSComputerName','RunspaceId','PSShowComputerName'))){throw 'ALE_HOST_REMOTE_ENVELOPE_FIELD'}}
    $o=[ordered]@{};foreach($name in $fields){$o[$name]=$Remote.$name};return [pscustomobject]$o
}

function Assert-CngAleObservationPrefix {
    param([object[]]$Events,[long]$MutationOrdinal,[long]$EnabledOrdinal,[long]$ExpiryOrdinal,[long]$LeaseStart)
    # The observation wraps a source-locked core. Only its actual prepare,
    # enable and nonterminal polling grammar may precede the expiry suffix.
    $prefix=@('Identity:','OpenParent:','ParentAlive:','Query:','ReadControl:enable','ReadControl:stop','ReadControl:cancel','CoreNowMs:','ReceiptPersisted:prepared')
    $enable=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable','ParentAlive:','Query:','CoreNowMs:','ReceiptPersisted:mutation','SetBegin:','SetEnd:','Query:','ParentAlive:','ReceiptPersisted:enabled')
    $waiting=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable')
    $enabledPoll=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop')
    $enableIndex=$MutationOrdinal-9
    $pollIndex=$EnabledOrdinal
    $expiryIndex=$ExpiryOrdinal-1
    if($enableIndex -lt $prefix.Count -or (($enableIndex-$prefix.Count)%$waiting.Count) -ne 0 -or
        $EnabledOrdinal -ne ($enableIndex+$enable.Count) -or $expiryIndex -lt $pollIndex -or
        (($expiryIndex-$pollIndex)%$enabledPoll.Count) -ne 0){throw 'ALE1_EXPIRY_PREFIX'}
    for($i=0;$i -lt $prefix.Count;$i++){
        if(($Events[$i].Kind+':'+$Events[$i].Data.Name) -cne $prefix[$i]){throw 'ALE1_EXPIRY_PREFIX'}
    }
    foreach($i in @(4,5,6)){if($null -ne $Events[$i].Data.Value){throw 'ALE1_EXPIRY_PRECREATED_CONTROL'}}
    $preparedNow=[long]$Events[7].Data.Value
    for($cursor=$prefix.Count;$cursor -lt $enableIndex;$cursor+=$waiting.Count){
        for($i=0;$i -lt $waiting.Count;$i++){
            if(($Events[$cursor+$i].Kind+':'+$Events[$cursor+$i].Data.Name) -cne $waiting[$i]){throw 'ALE1_EXPIRY_PRE_ENABLE_LOOP'}
        }
        if(($Events[$cursor].Data.Value-$preparedNow) -ge 15000 -or $null -ne $Events[$cursor+4].Data.Value){throw 'ALE1_EXPIRY_PRE_ENABLE_LOOP'}
    }
    for($i=0;$i -lt $enable.Count;$i++){
        if(($Events[$enableIndex+$i].Kind+':'+$Events[$enableIndex+$i].Data.Name) -cne $enable[$i]){throw 'ALE1_EXPIRY_ENABLE_SEQUENCE'}
    }
    if(($Events[$enableIndex].Data.Value-$preparedNow) -ge 15000 -or $null -eq $Events[$enableIndex+4].Data.Value -or
        $Events[$enableIndex+7].Data.Value -cne $LeaseStart){throw 'ALE1_EXPIRY_ENABLE_SEQUENCE'}
    for($cursor=$pollIndex;$cursor -lt $expiryIndex;$cursor+=$enabledPoll.Count){
        for($i=0;$i -lt $enabledPoll.Count;$i++){
            if(($Events[$cursor+$i].Kind+':'+$Events[$cursor+$i].Data.Name) -cne $enabledPoll[$i]){throw 'ALE1_EXPIRY_ENABLED_LOOP'}
        }
        if(($Events[$cursor].Data.Value-$LeaseStart) -ge 5000){throw 'ALE1_EXPIRY_ENABLED_LOOP'}
    }
}
function Read-CngAleHostOriginalJson {
    param([string]$Path,[long]$Maximum=16777216)
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or $item.Length -lt 1 -or $item.Length -gt $Maximum -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'ALE_REHEARSAL_ORIGINAL_BOUND'}
    $raw=[IO.File]::ReadAllText($Path);Assert-CngAleJsonNoDuplicateKeys $raw;return $raw|ConvertFrom-CFA1Json
}
function Assert-CngAleHistoricalVm {
    param($Value)
    Assert-CngAleProperties $Value @('VmId','Name','State','Adapters','Disk','CheckpointId','OriginalState','OriginalCheckpointId','Utc') 'HISTORICAL_VM'
    foreach($field in @('VmId','Name','State','Disk','CheckpointId','OriginalState','OriginalCheckpointId','Utc')){if($Value.$field -isnot [string]){throw 'ALE_REHEARSAL_VM_TYPE'}}
    if($Value.VmId -cne '4fd64c9b-5e10-401a-a834-d3996200e315' -or $Value.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or $Value.State -cne 'Off' -or -not (Test-CFA1HostInteger $Value.Adapters 0 0) -or
       -not [string]::Equals($Value.Disk,'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx',[StringComparison]::OrdinalIgnoreCase) -or
       $Value.CheckpointId -cne 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f' -or $Value.OriginalState -cne 'Off' -or $Value.OriginalCheckpointId -cne 'ab477f2d-9128-49e1-925b-4986a78e5d5b'){throw 'ALE_REHEARSAL_VM_BINDING'}
}
function Assert-CngAleHistoricalMemory {
    param($Before,$Restored)
    $fields=@('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')
    foreach($record in @($Before,$Restored)){
        Assert-CngAleProperties $record $fields 'HISTORICAL_MEMORY'
        foreach($field in @('Startup','Minimum','Maximum')){if(-not (Test-CFA1HostInteger $record.$field 1 ([long]::MaxValue))){throw 'ALE_REHEARSAL_MEMORY_TYPE'}}
        if($record.DynamicMemoryEnabled -isnot [bool] -or -not (Test-CFA1HostInteger $record.Buffer 0 100) -or -not (Test-CFA1HostInteger $record.Priority 0 100)){throw 'ALE_REHEARSAL_MEMORY_TYPE'}
    }
    if($Before.Startup -ne 4294967296L -or $Before.DynamicMemoryEnabled){throw 'ALE_REHEARSAL_MEMORY_BASELINE'}
    foreach($field in $fields){if($Before.$field -cne $Restored.$field){throw ('ALE_REHEARSAL_MEMORY_RESTORED:'+ $field)}}
}
function Assert-CngAleRehearsalHostOriginals {
    param($Receipt,[string]$Root,[string]$Tag,[Collections.IDictionary]$Decoded)
    $prior=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-operation.json')) 65536
    Assert-CngAleProperties $prior @('Schema','Nonce','Mode','VmId','ExpectedGuestSid','GuestStageRoot','AutomaticRetry','ProductionAuthorized','Payload','RehearsalReceiptPath','RehearsalReceiptSha256') 'HISTORICAL_OPERATION'
    if($prior.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_HOST_OPERATION' -or $prior.Nonce -cne $Receipt.Nonce -or $prior.Mode -cne 'RestoreRehearsal' -or $prior.VmId -cne '4fd64c9b-5e10-401a-a834-d3996200e315' -or
       $prior.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or $prior.GuestStageRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+$Receipt.Nonce) -or
       $prior.AutomaticRetry -isnot [bool] -or $prior.AutomaticRetry -or $prior.ProductionAuthorized -isnot [bool] -or $prior.ProductionAuthorized -or $prior.RehearsalReceiptPath -cne '' -or $prior.RehearsalReceiptSha256 -cne ''){throw 'ALE_REHEARSAL_HOST_OPERATION'}
    if(($prior.Payload|ConvertTo-Json -Depth 16 -Compress) -cne ($Receipt.Payload|ConvertTo-Json -Depth 16 -Compress) -or $prior.Payload -isnot [Array] -or $prior.Payload.Count -ne 5){throw 'ALE_REHEARSAL_PAYLOAD_BINDING'}
    $names=@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1');$hashes=@{}
    for($i=0;$i -lt $names.Count;$i++){
        $row=$prior.Payload[$i];Assert-CngAleProperties $row @('Name','Bytes','Sha256') 'HISTORICAL_PAYLOAD'
        if($row.Name -isnot [string] -or $row.Name -cne $names[$i] -or -not (Test-CFA1HostInteger $row.Bytes 1 131072) -or $row.Sha256 -isnot [string] -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE_REHEARSAL_PAYLOAD_ROW'}
        $hashes[$row.Name]=$row.Sha256
    }
    $binding=New-CngAleSourceBinding $hashes $Receipt.SourceBinding.HostModuleSha256 $prior.Payload
    if(($binding|ConvertTo-Json -Compress) -cne ($Receipt.SourceBinding|ConvertTo-Json -Compress)){throw 'ALE_REHEARSAL_CLOSURE_DIGEST'}
    $imageObservation=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-launch-image-observation.json')) 8192
    $parent=$Decoded['watchdog-operation.json'];$parent=[pscustomobject]@{Pid=$parent.ParentPid;CreatedFileTime=$parent.ParentCreatedFileTime;ImagePath=$parent.ParentImagePath}
    Assert-CngAleLaunchImageObservation $imageObservation $Receipt.Nonce $Receipt.SourceBinding.NativeLibrarySha256 $parent $Decoded['watchdog-finished.json'].WatchdogIdentity
    $before=$Decoded['request.json'].ExpectedBefore
    $exportedBefore=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-policy-before.json')) 8192
    Assert-CFA1SameGuestBefore $exportedBefore $before
    if($exportedBefore.CapturedUtc -cne $before.CapturedUtc){throw 'ALE_REHEARSAL_EXPORTED_BEFORE_TIME'}
    $requestRaw=[IO.File]::ReadAllBytes((Join-Path $Root ($Tag+'-request.json')))
    $requestRow=@((Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-returned.json'))).Files|Where-Object {$_.Name -ceq 'request.json'})
    if($requestRow.Count -ne 1 -or [Convert]::ToBase64String($requestRaw) -cne $requestRow[0].ContentBase64){throw 'ALE_REHEARSAL_REQUEST_RAW_EQ'}
    $record=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-recovery-before-off.json')) 131072
    Assert-CngAleProperties $record @($Receipt.Recovery.PSObject.Properties.Name) 'HISTORICAL_RECOVERY'
    foreach($field in @('CoordinatorCompletionVerified','WatchdogCompletionVerified','PolicyObservedOriginal','RestoreAttempted','PolicyRestored')){if($record.$field -isnot [bool] -or -not $record.$field -or $Receipt.Recovery.$field -isnot [bool] -or -not $Receipt.Recovery.$field){throw 'ALE_REHEARSAL_RECOVERY_FLAGS'}}
    if($null -ne $record.PrimaryError -or $record.CleanupErrors -isnot [Array] -or $record.CleanupErrors.Count -or $Receipt.Recovery.RecoveryPersisted -isnot [bool] -or -not $Receipt.Recovery.RecoveryPersisted){throw 'ALE_REHEARSAL_RECOVERY_ERROR'}
    foreach($field in @('IndependentFinalSnapshot','GuestRestoreResult')){if(($record.$field|ConvertTo-Json -Depth 32 -Compress) -cne ($Receipt.Recovery.$field|ConvertTo-Json -Depth 32 -Compress)){throw 'ALE_REHEARSAL_RECOVERY_RAW_EQ'}}
    Assert-CFA1GuestRestoredSnapshot $record.IndependentFinalSnapshot $before
    $restore=$record.GuestRestoreResult
    if($restore.Success -isnot [bool] -or -not $restore.Success -or $restore.PolicyRestored -isnot [bool] -or -not $restore.PolicyRestored -or $restore.Decision -isnot [string] -or $restore.Decision -cne 'AlreadyOriginal' -or
       $restore.SetAttempted -isnot [bool] -or $restore.SetAttempted -or $null -ne $restore.PrimaryError -or $restore.CleanupErrors -isnot [Array] -or $restore.CleanupErrors.Count){throw 'ALE_REHEARSAL_RESTORE_RESULT'}
    Assert-CFA1GuestRestoredSnapshot $restore.FinalSnapshot $before
    $memoryBefore=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-memory-before.json')) 8192
    $memoryAfter=Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-memory-restored.json')) 8192
    Assert-CngAleProperties $memoryAfter @('Restored','Memory') 'HISTORICAL_MEMORY_RESULT'
    if($memoryAfter.Restored -isnot [bool] -or -not $memoryAfter.Restored){throw 'ALE_REHEARSAL_MEMORY_RESULT'}
    Assert-CngAleHistoricalMemory $memoryBefore $memoryAfter.Memory
    Assert-CngAleHistoricalVm (Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-before.json')) 8192)
    Assert-CngAleHistoricalVm (Read-CngAleHostOriginalJson (Join-Path $Root ($Tag+'-after.json')) 8192)
}
