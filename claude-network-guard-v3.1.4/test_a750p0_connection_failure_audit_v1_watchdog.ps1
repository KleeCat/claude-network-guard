# Default: pure fault-injection tests. No native APIs, audit changes, VM, child
# processes, Security event queries, network or filesystem-control operations.
# CompileOnlyNative adds declaration compilation without invoking any P/Invoke.
# ReadOnlyProcessIdentity runs a separate own-process identity regression only:
# process query handles, creation time/image reads, liveness checks and disposal.
[CmdletBinding()]
param([switch]$CompileOnlyNative,[switch]$ReadOnlyProcessIdentity)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1')
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1')

$script:Tests=0
function Assert-Test { param([bool]$Condition,[string]$Name);$script:Tests++;if (-not $Condition) { throw ('TEST_FAILED: '+$Name) } }
function Assert-TestThrows {
    param([scriptblock]$Action,[string]$Expected,[string]$Name)
    $caught=$null;try { & $Action | Out-Null } catch { $caught=$_.Exception.Message }
    Assert-Test ($null -ne $caught -and $caught -like ('*'+$Expected+'*')) ($Name+' ['+$caught+']')
}
if ($ReadOnlyProcessIdentity) {
    if ($CompileOnlyNative) { throw 'CFA1_TEST_NATIVE_SWITCH_CONFLICT' }
    # This branch returns before the mock suite or any Guest/policy helper runs.
    # CaptureCurrent creates real CLR nulls; method binding of PS $null to string
    # is intentionally not used to request a capture from the strict OpenHeld API.
    Initialize-CFA1Native
    Assert-Test ($null -ne ('CngCfa1.Native' -as [type])) 'identity declarations compile'
    $identity=Get-CFA1CurrentProcessIdentity
    Assert-Test ($identity.Pid -eq $PID) 'production capture returns this process'
    Assert-Test ($identity.CreatedFileTime -is [string] -and $identity.CreatedFileTime -cmatch '^[1-9][0-9]{0,19}$') 'creation identity is a nonempty file-time string'
    Assert-Test ($identity.ImagePath -is [string] -and [IO.Path]::IsPathRooted($identity.ImagePath)) 'image identity is an absolute path'
    $held=Open-CFA1ProcessIdentity $identity
    try {
        Assert-Test ($held.Pid -eq $identity.Pid -and $held.CreatedFileTime -ceq $identity.CreatedFileTime -and $held.ImagePath -ceq $identity.ImagePath) 'strict reopen preserves the captured identity'
        Assert-Test (Test-CFA1ProcessIdentity $held) 'held own-process identity is alive'
    } finally { Close-CFA1ProcessIdentity $held }
    Assert-TestThrows {Test-CFA1ProcessIdentity $held} 'CFA1_CLOSED_PROCESS_HANDLE' 'disposed query handle is unusable'
    $wrongCreation=([UInt64]::Parse($identity.CreatedFileTime)+[UInt64]1).ToString([Globalization.CultureInfo]::InvariantCulture)
    Assert-TestThrows {[CngCfa1.Native]::OpenHeld($identity.Pid,$wrongCreation,$identity.ImagePath)} 'CFA1_PROCESS_CREATION_MISMATCH' 'wrong creation identity remains rejected'
    Assert-TestThrows {[CngCfa1.Native]::OpenHeld($identity.Pid,'',$identity.ImagePath)} 'CFA1_PROCESS_CREATION_MISMATCH' 'empty creation expectation remains rejected'
    Assert-TestThrows {[CngCfa1.Native]::OpenHeld($identity.Pid,$null,$null)} 'CFA1_PROCESS_CREATION_MISMATCH' 'PowerShell null-to-string binding cannot bypass strict checks'
    Assert-TestThrows {[CngCfa1.Native]::OpenHeld($identity.Pid,$identity.CreatedFileTime,($identity.ImagePath+'.wrong'))} 'CFA1_PROCESS_IMAGE_MISMATCH' 'wrong image identity remains rejected'
    Assert-TestThrows {[CngCfa1.Native]::OpenHeld($identity.Pid,$identity.CreatedFileTime,'')} 'CFA1_PROCESS_IMAGE_MISMATCH' 'empty image expectation remains rejected'
    Write-Output ('CFA1 read-only process identity tests passed: '+$script:Tests+' assertions; PowerShellVersion='+$PSVersionTable.PSVersion.ToString()+'; ReadOnlyProcessIdentity=true; OwnProcessOnly=true; PureMockTestsRun=false; AuditPolicyCalls=0; GuestCalls=0; WfpCalls=0; VmCalls=0; RemotingCalls=0; CredentialCalls=0; TrafficCalls=0')
    return
}
function New-TestSnapshot {
    param([int]$Raw=0,[int]$Packet=0,[int]$Effective=-1)
    if ($Effective -eq -1) { $Effective=$Raw }
    return [pscustomobject][ordered]@{
        ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030';ConnectionRaw=$Raw;ConnectionSemantic=(ConvertTo-CFA1Semantic $Raw)
        PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030';PacketDropRaw=$Packet;PacketDropSemantic=(ConvertTo-CFA1Semantic $Packet)
        EffectiveRaw=$Effective;EffectiveSemantic=(ConvertTo-CFA1Semantic $Effective)
        UserSid='S-1-5-21-3004590264-1843702673-2202981626-1001';CapturedUtc='2026-11-05T00:00:00.0000000Z'
    }
}
function New-TestOperation {
    param([int]$Raw=0,[string]$Mode='Traffic')
    $nonce='a'*32;$leaseMs=240000;if ($Mode -ceq 'Rehearsal') { $leaseMs=5000 }
    return [pscustomobject][ordered]@{
        Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$nonce;Mode=$Mode;ParentPid=100;ParentCreatedFileTime='134000000000000000';ParentImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        StageRoot=('C:\Users\Kleecat\AppData\Local\CNG-Connection-Failure-Audit-V1-'+$nonce);Before=(New-TestSnapshot $Raw)
        LeaseSemantic=((ConvertTo-CFA1Semantic $Raw) -bor 2);LeaseMs=$leaseMs
        NativeLibrarySha256=('A'*64);WatchdogSha256=('B'*64);GuestScriptSha256=('C'*64);RunnerSha256=('D'*64)
        ExpectedGuestSid='S-1-5-21-3004590264-1843702673-2202981626-1001'
    }
}
# Exercise the serialized operation path: hand-built object mocks cannot expose
# PowerShell 7's automatic timestamp conversion before the strict native guard.
$roundtrip=New-TestOperation|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
Assert-Test ($roundtrip.Before.CapturedUtc -is [string] -and $roundtrip.Before.CapturedUtc -ceq '2026-11-05T00:00:00.0000000Z') 'serialized operation keeps exact UTC string'
Assert-CFA1Operation $roundtrip ('F'*64) ('a'*32)
Assert-Test ($roundtrip.ParentCreatedFileTime -is [string] -and $roundtrip.Before.ConnectionRaw -is [ValueType] -and
    $roundtrip.Before.ConnectionRaw -isnot [bool]) 'JSON parser retains non-date field types'
foreach($case in @([pscustomobject]@{Value=$null},[pscustomobject]@{Value=$true},[pscustomobject]@{Value=42},
    [pscustomobject]@{Value=@('2026-11-05T00:00:00.0000000Z')},[pscustomobject]@{Value=[pscustomobject]@{Utc='2026-11-05T00:00:00.0000000Z'}})){
    $copy=New-TestSnapshot;$copy.CapturedUtc=$case.Value
    $copy=$copy|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
    Assert-TestThrows {Assert-CFA1Snapshot $copy} 'CFA1_SNAPSHOT_STRING_TYPE' 'serialized non-string time remains rejected'
}
$copy=New-TestSnapshot;$copy.CapturedUtc='2026-02-30T00:00:00.0000000Z'
$copy=$copy|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
Assert-Test ($copy.CapturedUtc -ceq '2026-02-30T00:00:00.0000000Z') 'invalid timestamp is never repaired during JSON parse'
Assert-TestThrows {Assert-CFA1Snapshot $copy} 'CFA1_SNAPSHOT_TIME' 'serialized impossible date remains rejected'

function New-TestHarness {
    param($Operation,[string]$Ending='NormalStop',[hashtable]$Faults=@{})
    $hash='F'*64
    $state=@{Raw=[int]$Operation.Before.ConnectionRaw;Packet=[int]$Operation.Before.PacketDropRaw;Effective=[int]$Operation.Before.EffectiveRaw;Now=0L;Prepared=$false;Enabled=$false;Mutating=$false;QueryCount=0;SetCount=0;Closed=$false;Cancelled=$false
        Records=(New-Object 'Collections.Generic.List[object]');Trace=(New-Object 'Collections.Generic.List[string]');Faults=$Faults;Ending=$Ending}
    $control={param($kind)
        if ($kind -ceq 'cancel' -and $state.Cancelled) { return [pscustomobject]@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$Operation.Nonce;OperationSha256=$hash} }
        if ($kind -ceq 'enable' -and ($state.Prepared -or $state.Faults.ContainsKey('PreReadyEnable'))) {
            $nonce=$Operation.Nonce;$opHash=$hash
            if ($state.Faults.ContainsKey('WrongNonce')) { $nonce='b'*32 }
            if ($state.Faults.ContainsKey('WrongOperationHash')) { $opHash='E'*64 }
            return [pscustomobject]@{Schema='CNG_CFA1_ENABLE_REQUEST_V1';Nonce=$nonce;OperationSha256=$opHash}
        }
        if ($state.Enabled -and $kind -ceq 'cancel' -and $state.Ending -ceq 'Cancel') { return [pscustomobject]@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$Operation.Nonce;OperationSha256=$hash} }
        if ($state.Enabled -and $kind -ceq 'stop' -and $state.Ending -ceq 'NormalStop') {
            return [pscustomobject]@{Schema='CNG_CFA1_STOP_REQUEST_V1';Nonce=$Operation.Nonce;OperationSha256=$hash;NativeCompletion='Verified';NativeCompletionEvidenceHash=('E'*64)}
        }
        return $null
    }.GetNewClosure()
    $backend=@{
        Query={
            $state.QueryCount++;$state.Trace.Add('Query')
            if ($state.Faults.ContainsKey('QueryFailures') -and $state.Faults.QueryFailures -contains $state.QueryCount) { throw ('FAKE_QUERY_'+$state.QueryCount) }
            $snap=New-TestSnapshot $state.Raw $state.Packet $state.Effective
            if ($state.Faults.ContainsKey('BaselineChanged') -and -not $state.Mutating) { $snap.ConnectionRaw=1;$snap.ConnectionSemantic=1 }
            if ($state.Faults.ContainsKey('EffectiveFalse') -and $state.Mutating -and -not $state.Enabled) { $snap.EffectiveRaw=0;$snap.EffectiveSemantic=0 }
            if ($state.Faults.ContainsKey('ReadbackWrong') -and $state.QueryCount -eq 3) { $snap.ConnectionRaw=1;$snap.ConnectionSemantic=1 }
            if ($state.Faults.ContainsKey('ExternalDrift') -and $state.Enabled) { $snap.ConnectionRaw=1;$snap.ConnectionSemantic=1;$state.Raw=1;$state.Effective=1 }
            if ($state.Faults.ContainsKey('PacketDrift') -and $state.Enabled) { $snap.PacketDropRaw=2;$snap.PacketDropSemantic=2 }
            return $snap
        }.GetNewClosure()
        Set={param($semantic)
            $state.Trace.Add('Set:'+ $semantic);$state.SetCount++
            if (-not $state.Prepared) { throw 'FAKE_SET_BEFORE_PREPARED' }
            if ($state.SetCount -eq 1 -and $state.Faults.ContainsKey('EnablePermission')) { throw 'FAKE_ENABLE_ACCESS_DENIED' }
            if ($state.SetCount -gt 1 -and $state.Faults.ContainsKey('RestorePermission')) { throw 'FAKE_RESTORE_ACCESS_DENIED' }
            $state.Raw=$semantic;if ($semantic -eq 0) { $state.Raw=4 };$state.Effective=$state.Raw
            if ($state.SetCount -eq 1 -and $state.Faults.ContainsKey('EnableFalseChanged')) { return $false }
            if ($state.SetCount -eq 1 -and $state.Faults.ContainsKey('EnableThrowChanged')) { throw 'FAKE_ENABLE_THROW_BUT_CHANGED' }
            if ($state.SetCount -gt 1 -and $state.Faults.ContainsKey('RestoreFalseChanged')) { return $false }
            if ($state.SetCount -gt 1 -and $state.Faults.ContainsKey('RestoreThrowChanged')) { throw 'FAKE_RESTORE_THROW_BUT_CHANGED' }
        }.GetNewClosure()
        OpenParent={param($identity) $state.Trace.Add('OpenParent');if ($state.Faults.ContainsKey('ParentIdentity')) { throw 'FAKE_PARENT_IDENTITY_MISMATCH' };return $identity}.GetNewClosure()
        IsParentAlive={param($held) if ($state.Enabled -and $state.Ending -ceq 'ParentExited') { return $false };return $true}.GetNewClosure()
        CloseParent={param($held) $state.Closed=$true;$state.Trace.Add('CloseParent')}.GetNewClosure()
        NowMs={return $state.Now}.GetNewClosure()
        Sleep={param($ms) $state.Now+=$ms;if ($state.Enabled -and $state.Ending -ceq 'LeaseExpired') { $state.Now+=[long]$Operation.LeaseMs }}.GetNewClosure()
        ReadControl=$control
        ReadCompletion={param($hashValue)
            if ($state.Faults.ContainsKey('CompletionHash')) { throw 'FAKE_COMPLETION_HASH' }
            return [pscustomobject]@{Schema='CNG_CFA1_NATIVE_COMPLETION_V1';Nonce=$Operation.Nonce;OperationSha256=$hash;NativeAttempted=$true;NativeCompletion='Verified';ContainmentVerified=$true;WatchdogOutsideJobBeforeResume=$true;WatchdogOutsideJobAfterEmpty=$true;RunnerResult=[pscustomobject]@{JobEmpty=$true};PrimaryError=$null;CleanupErrors=@()}
        }.GetNewClosure()
        WriteReceipt={param($kind,$record)
            $state.Trace.Add('Write:'+ $kind);$state.Records.Add([pscustomobject]@{Kind=$kind;Value=$record})
            switch -CaseSensitive ($kind) {
                'prepared' {$state.Prepared=$true}
                'mutation' {$state.Mutating=$true;if ($state.Faults.ContainsKey('MutationReceiptFailure')) { $state.Raw=2;$state.Effective=2;throw 'FAKE_MUTATION_RECEIPT_WRITE' }}
                'enabled' {$state.Enabled=$true;if ($state.Faults.ContainsKey('EnabledReceiptFailure')) { throw 'FAKE_ENABLED_RECEIPT_WRITE' }}
                'cancel' {$state.Cancelled=$true}
            }
        }.GetNewClosure()
        GuestGuard={param($sid) $state.Trace.Add('GuestGuard');if ($state.Faults.ContainsKey('GuestGuard')) { throw 'FAKE_NOT_GUEST' }}.GetNewClosure()
        PinCheck={$state.Trace.Add('PinCheck');if ($state.Faults.ContainsKey('SourcePin')) { throw 'FAKE_SOURCE_PIN' }}.GetNewClosure()
        Identity={return [pscustomobject]@{Pid=101;CreatedFileTime='134000000000000001';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}}
        RestoreCapability={if ($state.Faults.ContainsKey('RestoreCapability')) { return $false };return $true}.GetNewClosure()
    }
    return [pscustomobject]@{Operation=$Operation;Hash=$hash;State=$state;Backend=$backend}
}
function Invoke-TestHarness {
    param($Harness)
    return Invoke-CFA1WatchdogCore -Operation $Harness.Operation -OperationSha256 $Harness.Hash -Nonce $Harness.Operation.Nonce -Backend $Harness.Backend
}

# Every observed mask is interpreted explicitly. Set semantics zero is checked
# at source/compile scope too; fake Set faithfully records the requested NONE.
foreach ($raw in 0..4) { $want=$raw;if ($raw -eq 4) {$want=0};Assert-Test ((ConvertTo-CFA1Semantic $raw) -eq $want) ('raw mask '+$raw) }
foreach ($bad in @(-1,5,6,0.5,'2',$true)) { Assert-TestThrows {ConvertTo-CFA1Semantic $bad} 'CFA1_AUDIT_MASK' ('reject raw '+$bad) }
foreach ($original in 0..3) {
    $lease=$original -bor 2
    Assert-Test ((Get-CFA1RestoreDecision $original $original $lease) -ceq 'AlreadyOriginal') ('already original '+$original)
    if ($lease -ne $original) { Assert-Test ((Get-CFA1RestoreDecision $lease $original $lease) -ceq 'RestoreLease') ('restore lease '+$original) }
}
Assert-Test ((Get-CFA1RestoreDecision 1 0 2) -ceq 'ExternalDrift') 'external success change is drift'
Assert-TestThrows {Get-CFA1RestoreDecision 2 0 3} 'CFA1_INVALID_LEASE_MASK' 'reject broad lease'
Assert-TestThrows {Assert-CFA1GuestGuard -ExpectedGuestSid 'S-1-5-21-1'} 'CFA1_FIXED_GUEST_SID' 'wrong guest SID rejected before any OS or native call'

foreach ($raw in 0..4) {
    $h=New-TestHarness (New-TestOperation $raw);$result=Invoke-TestHarness $h
    Assert-Test $result.Success ('normal verified restore raw '+$raw)
    Assert-Test $result.PolicyRestored ('policy semantic restore raw '+$raw)
    Assert-Test ($result.NativeCompletion -ceq 'Verified') 'native completion checked'
    Assert-Test ($h.State.Closed) 'held parent closed'
    Assert-Test ($h.State.Packet -eq 0) 'PacketDrop never written'
    if (($raw -band 2) -eq 2 -and $raw -ne 4) { Assert-Test ($h.State.SetCount -eq 0 -and -not $result.Changed) 'already Failure no write' }
    else { Assert-Test ($h.State.SetCount -eq 2 -and $result.Changed) 'one enable and one restore';Assert-Test ($h.State.Trace.IndexOf('Write:mutation') -lt $h.State.Trace.IndexOf('Set:'+ ($raw -bor 2 -band 3))) 'persist mutation intent before Set' }
    if ($raw -eq 0 -or $raw -eq 4) { Assert-Test ($h.State.Raw -eq 4) 'disabled restoration explicit NONE4' }
    if ($raw -eq 1) { Assert-Test ($h.State.Trace -contains 'Set:3' -and $h.State.Trace -contains 'Set:1') 'Success bit preserved' }
}
foreach ($name in @('PreReadyEnable','WrongNonce','WrongOperationHash','BaselineChanged','GuestGuard','SourcePin','RestoreCapability','ParentIdentity')) {
    $h=New-TestHarness (New-TestOperation) 'NormalStop' @{$name=$true};$r=Invoke-TestHarness $h
    Assert-Test (-not $r.Success -and -not $r.Enabled) ($name+' fails closed')
    Assert-Test ($h.State.SetCount -eq 0) ($name+' never Sets')
}
$op=New-TestOperation;$op.Before.UserSid='S-1-5-21-1';Assert-TestThrows {Invoke-TestHarness (New-TestHarness $op)} 'CFA1_OPERATION_SID' 'mismatched Before SID'
$op=New-TestOperation;$op.LeaseMs=240001;Assert-TestThrows {Invoke-TestHarness (New-TestHarness $op)} 'CFA1_OPERATION_LEASE' 'finite fixed lease'
$op=New-TestOperation;$op.StageRoot+='\..';Assert-TestThrows {Invoke-TestHarness (New-TestHarness $op)} 'CFA1_OPERATION_STAGE' 'stage traversal rejected'
$op=New-TestOperation;$op.Nonce=@($op.Nonce);Assert-TestThrows {Assert-CFA1Operation $op ('F'*64) ('a'*32)} 'CFA1_OPERATION_STRING_TYPE' 'operation cannot use an array as a nonce'
$snapshot=New-TestSnapshot;$snapshot.ConnectionGuid=@($snapshot.ConnectionGuid);Assert-TestThrows {Assert-CFA1Snapshot $snapshot} 'CFA1_SNAPSHOT_STRING_TYPE' 'snapshot cannot use an array as a GUID'
$op=New-TestOperation;$control=[pscustomobject]@{Schema='CNG_CFA1_ENABLE_REQUEST_V1';Nonce=@($op.Nonce);OperationSha256=('F'*64)}
Assert-TestThrows {Assert-CFA1Control $control 'enable' $op ('F'*64)} 'CFA1_CONTROL_STRING_TYPE' 'control cannot use an array as a nonce'
$h=New-TestHarness (New-TestOperation);$h.State.Raw=2;$h.State.Effective=2;$r=Invoke-TestHarness $h
Assert-Test ($h.State.SetCount -eq 0 -and -not $r.Prepared -and -not $r.PolicyRestored) 'pre-ready current equals lease does not imply ownership'
Assert-Test ($r.CleanupErrors -contains 'CFA1_RESTORE_LEASE_NOT_OWNED') 'pre-ready lease collision retained'
$h=New-TestHarness (New-TestOperation) 'NormalStop' @{MutationReceiptFailure=$true};$r=Invoke-TestHarness $h
Assert-Test ($h.State.SetCount -eq 0 -and -not $r.MutationMayHaveHappened -and -not $r.PolicyRestored) 'failed mutation receipt cannot authorize a setter or cleanup write'

foreach ($failure in @('EnableFalseChanged','EnableThrowChanged','EffectiveFalse','ReadbackWrong','EnabledReceiptFailure')) {
    $h=New-TestHarness (New-TestOperation) 'NormalStop' @{$failure=$true};$r=Invoke-TestHarness $h
    Assert-Test (-not $r.Success -and $r.PolicyRestored -and $r.MutationMayHaveHappened) ($failure+' restored after failed enable')
    Assert-Test ($h.State.SetCount -eq 2) ($failure+' independent restoration')
    Assert-Test ($h.State.Trace.IndexOf('Write:cancel') -lt $h.State.Trace.IndexOf('Set:0')) ($failure+' cancel before restoration')
    Assert-Test ($null -ne $r.PrimaryError) ($failure+' retains primary')
}
$h=New-TestHarness (New-TestOperation) 'NormalStop' @{EnablePermission=$true};$r=Invoke-TestHarness $h
Assert-Test (-not $r.Success -and $r.PolicyRestored -and $h.State.SetCount -eq 1) 'enable permission error remains original and fails'
Assert-Test ($null -eq $r.Changed -and $r.MutationMayHaveHappened) 'failed setter never falsely claims known Changed state'

foreach ($ending in @('ParentExited','LeaseExpired','Cancel')) {
    $h=New-TestHarness (New-TestOperation 0 'Rehearsal') $ending;$r=Invoke-TestHarness $h
    Assert-Test ($r.PolicyRestored -and -not $r.Success -and $r.NativeCompletion -ceq 'Unverified') ($ending+' independent restore with no traffic acceptance')
    Assert-Test ($h.State.Trace.IndexOf('Write:cancel') -lt $h.State.Trace.IndexOf('Set:0') -or $ending -ceq 'Cancel') ($ending+' cancellation before restore')
    if ($ending -ceq 'ParentExited') { Assert-Test $r.RehearsalRestorationVerified 'rehearsal restoration separate from traffic success' }
}
# Native never finishes: no stop receipt, finite policy lease still restores.
$h=New-TestHarness (New-TestOperation) 'LeaseExpired';$r=Invoke-TestHarness $h
Assert-Test ($r.Reason -ceq 'LeaseExpired' -and $r.PolicyRestored -and -not $r.Success) 'native hang has bounded lease and unverified completion'
$h=New-TestHarness (New-TestOperation) 'NormalStop' @{CompletionHash=$true};$r=Invoke-TestHarness $h
Assert-Test (-not $r.Success -and $r.PolicyRestored -and $r.NativeCompletion -ceq 'Unverified') 'native completion hash cannot be bypassed'

foreach ($faults in @(@{QueryFailures=@(3)},@{QueryFailures=@(4)},@{QueryFailures=@(5)},@{RestorePermission=$true},@{RestoreFalseChanged=$true},@{RestoreThrowChanged=$true},@{ExternalDrift=$true},@{PacketDrift=$true})) {
    $h=New-TestHarness (New-TestOperation) 'NormalStop' $faults;$r=Invoke-TestHarness $h
    Assert-Test (-not $r.Success) ('restore/readback fault fails '+($faults.Keys -join ','))
    Assert-Test ($r.CleanupErrors.Count -gt 0 -or $null -ne $r.PrimaryError) 'fault retained'
    if ($faults.ContainsKey('ExternalDrift')) { Assert-Test ($h.State.SetCount -eq 1 -and -not $r.PolicyRestored) 'external drift never overwritten' }
    if ($faults.ContainsKey('RestoreFalseChanged')) { Assert-Test ($r.PolicyRestored -and $r.CleanupErrors -contains 'CFA1_RESTORE_SET_RETURNED_FALSE') 'restore FALSE-but-changed has readback proof plus failure' }
    if ($faults.ContainsKey('QueryFailures') -and $faults.QueryFailures -contains 5) { Assert-Test (-not $r.PolicyRestored -and $null -eq $r.FinalSnapshot) 'unknown final policy never success' }
}
$h=New-TestHarness (New-TestOperation) 'NormalStop' @{EnableFalseChanged=$true;RestorePermission=$true};$r=Invoke-TestHarness $h
Assert-Test ($r.PrimaryError -ceq 'CFA1_ENABLE_SET_RETURNED_FALSE' -and $r.CleanupErrors -contains 'FAKE_RESTORE_ACCESS_DENIED') 'primary and cleanup both preserved'

# Watchdog loss: coordinator/host invokes the exact same conditional fallback.
$before=New-TestSnapshot 0;$state=@{Raw=2;Calls=0}
$q={New-TestSnapshot $state.Raw}.GetNewClosure();$s={param($semantic) $state.Calls++;$state.Raw=4}.GetNewClosure()
$fallback=Restore-CFA1ConnectionPolicy -Before $before -LeaseSemantic 2 -PrimaryError 'FAKE_WATCHDOG_LOST' -Query $q -Set $s
Assert-Test ($fallback.PolicyRestored -and -not $fallback.Success -and $state.Calls -eq 1 -and $fallback.PrimaryError -ceq 'FAKE_WATCHDOG_LOST') 'watchdog loss conditional fallback retains cause'
$q={throw 'FAKE_UNKNOWN_QUERY'};$s={param($semantic) throw 'UNREACHABLE_SET'}
$unknown=Restore-CFA1ConnectionPolicy -Before $before -LeaseSemantic 2 -Query $q -Set $s
Assert-Test (-not $unknown.PolicyRestored -and -not $unknown.Success -and -not $unknown.SetAttempted -and $unknown.CleanupErrors.Count -eq 2) 'all query errors retained no unknown success or blind Set'

# Production's pinned import must put definitions in script scope so callbacks
# keep working after their import helper returns. Parse/import does not Add-Type.
Remove-Item Function:ConvertTo-CFA1Semantic
$nativePath=Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'
$nativeHash=Get-CFA1Sha256 ([IO.File]::ReadAllBytes($nativePath))
Import-CFA1WatchdogNativeLibrary $nativePath $nativeHash
$callback={ConvertTo-CFA1Semantic 4}.GetNewClosure()
Assert-Test ((& $callback) -eq 0) 'script-scoped pinned definitions survive closure import'
Assert-TestThrows {Import-CFA1WatchdogNativeLibrary $nativePath ('0'*64)} 'CFA1_NATIVE_IMPORT_PIN' 'native import rejects changed source'

if($CompileOnlyNative){Initialize-CFA1Native;Assert-Test ($null -ne ('CngCfa1.Native' -as [type])) 'native declarations compile without API invocation'}

Write-Output ('CFA1 watchdog pure mock tests passed: '+$script:Tests+' assertions; no native API or policy calls')
