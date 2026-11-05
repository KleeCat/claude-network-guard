# Pure fake backends only. No policy, VM, remoting, network or audit API calls.
[CmdletBinding()]
param([switch]$FixturesOnly,[switch]$CompileOnlyNative)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Import-AleTestDefinitions {
 param([string]$Path)
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 if(@($errors).Count){throw ('PARSE:'+ ($errors|Out-String))}
 foreach($node in @($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})){
  $definition=$node.Extent.Text -creplace ('^function '+[regex]::Escape($node.Name)),('function global:'+$node.Name)
  . ([scriptblock]::Create($definition))
 }
}
Import-AleTestDefinitions (Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1')
Import-AleTestDefinitions (Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1')
$script:Tests=0
function Assert-Test {param([bool]$Value,[string]$Message) $script:Tests++;if(-not $Value){throw ('ASSERT:'+ $Message)}}
function Assert-TestThrows {param([scriptblock]$Action,[string]$Expected,[string]$Message) $script:Tests++;try{& $Action}catch{if($_.Exception.Message -like ('*'+$Expected+'*')){return};throw};throw ('EXPECTED_THROW:'+ $Message)}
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
    param([int]$Raw=0,[string]$Mode='Rehearsal')
    $nonce='a'*32;$leaseMs=240000;if ($Mode -ceq 'Rehearsal') { $leaseMs=5000 }
    return [pscustomobject][ordered]@{
        Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$nonce;Mode=$Mode;ParentPid=100;ParentCreatedFileTime='134000000000000000';ParentImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        StageRoot=('C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+$nonce);Before=(New-TestSnapshot $Raw)
        LeaseSemantic=((ConvertTo-CFA1Semantic $Raw) -bor 2);LeaseMs=$leaseMs
        NativeLibrarySha256=('A'*64);WatchdogSha256=('B'*64);GuestScriptSha256=('C'*64);RunnerSha256=('D'*64)
        ExpectedGuestSid='S-1-5-21-3004590264-1843702673-2202981626-1001'
    }
}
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
        if ($state.Enabled -and $kind -ceq 'cancel' -and ($state.Ending -ceq 'Cancel' -or $state.Faults.ContainsKey('SimultaneousCancel'))) { return [pscustomobject]@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$Operation.Nonce;OperationSha256=$hash} }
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
        IsParentAlive={param($held) if ($state.Enabled -and ($state.Ending -ceq 'ParentExited' -or $state.Faults.ContainsKey('SimultaneousParentDeath'))) { return $false };return $true}.GetNewClosure()
        CloseParent={param($held) $state.Closed=$true;$state.Trace.Add('CloseParent')}.GetNewClosure()
        NowMs={if($state.Faults.ContainsKey('ClockBack') -and $state.Enabled){return -1L};return [long]$state.Now}.GetNewClosure()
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


if($FixturesOnly){return}
function Invoke-AleObservedHarness {
 param($Harness)
 $observation=New-CngAleObservation $Harness.Operation $Harness.Hash
 $backend=New-CngAleObservationBackend $Harness.Backend $observation
 $finished=Invoke-CFA1WatchdogCore $Harness.Operation $Harness.Hash $Harness.Operation.Nonce $backend
 Add-CngAleObservationEvent $observation 'ObservationPublicationAttempt' '' $null $null
 return [pscustomobject]@{Finished=$finished;Observation=(Complete-CngAleObservation $observation);State=$observation}
}
$h=New-TestHarness (New-TestOperation) 'LeaseExpired';$observed=Invoke-AleObservedHarness $h;$r=$observed.Finished;$o=$observed.Observation
Assert-Test ($r.Reason -ceq 'LeaseExpired' -and $r.PrimaryError -ceq 'CFA1_LEASEEXPIRED' -and -not $r.Success -and -not $r.RehearsalRestorationVerified -and $r.NativeCompletion -ceq 'Unverified') 'expected original expiry failure semantics preserved'
Assert-Test ($r.PolicyRestored -and $r.PacketDropUnchanged -and $h.State.SetCount -eq 2 -and -not $r.CleanupErrors.Count) 'autonomous two-set restore'
Assert-Test ($o.ObservationComplete -and $o.Dropped -eq 0 -and -not $o.Truncated -and -not $o.Malformed) 'observer complete'
$events=@($o.Events);$core=@($events|Where-Object {$_.Kind -ceq 'CoreNowMs'});$mutation=@($events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})
Assert-Test ($o.LeaseStartCoreNowMs -eq $core[2].Data.Value -and $mutation.Count -eq 1 -and ($core[-1].Data.Value-$o.LeaseStartCoreNowMs) -ge 5000) 'exact original latest NowMs causal lease start'
Assert-Test (@($events|Where-Object {$_.Kind -ceq 'BeforeCloseParentAlive' -and $_.Data.Value -eq $true}).Count -eq 1) 'extra held parent liveness before close'
Assert-Test ($h.State.Trace.IndexOf('Write:cancel') -lt $h.State.Trace.IndexOf('Set:0')) 'watchdog own cancel precedes restore'
# At 4999 expiry is not selected; at exactly 5000 it is selected before STOP.
foreach($delta in @(4999,5000)){
 $h=New-TestHarness (New-TestOperation) 'LeaseExpired';$s=$h.State;$s.Faults.Edge=$delta
 $h.Backend.Sleep={param($ms) if($s.Enabled){$s.Now=[long]$s.Faults.Edge;$s.Ending='NormalStop'}else{$s.Now+=$ms}}.GetNewClosure()
 $r=Invoke-TestHarness $h
 if($delta -eq 4999){Assert-Test ($r.Reason -ceq 'Error' -and $r.PrimaryError -ceq 'CFA1_STOP_BEFORE_TRAFFIC_ENABLED') '4999 does not expire'}else{Assert-Test ($r.Reason -ceq 'LeaseExpired') '5000 expires before stop'}
}
foreach($case in @(@{Faults=@{SimultaneousCancel=$true;SimultaneousParentDeath=$true};Reason='Cancelled'},@{Faults=@{SimultaneousParentDeath=$true};Reason='ParentExited'},@{Faults=@{};Reason='LeaseExpired'})){
 $h=New-TestHarness (New-TestOperation) 'LeaseExpired' $case.Faults;$r=Invoke-TestHarness $h
 Assert-Test ($r.Reason -ceq $case.Reason) ('precedence '+$case.Reason)
}
foreach($fault in @('EnableFalseChanged','EnableThrowChanged','MutationReceiptFailure','RestorePermission','ExternalDrift','ClockBack')){
 $h=New-TestHarness (New-TestOperation) 'LeaseExpired' @{$fault=$true};$z=Invoke-AleObservedHarness $h;$r=$z.Finished
 Assert-Test (-not $r.Success -and -not $r.RehearsalRestorationVerified -and $r.NativeCompletion -ceq 'Unverified') ($fault+' original failure preserved')
 if($fault -ceq 'MutationReceiptFailure'){Assert-Test ($h.State.SetCount -eq 0 -and -not $r.MutationMayHaveHappened) 'intent failure authorizes no Set'}
 if($fault -cin @('EnableFalseChanged','EnableThrowChanged')){Assert-Test ($r.PolicyRestored -and $h.State.SetCount -eq 2) ($fault+' restored independently')}
 if($fault -ceq 'ExternalDrift'){Assert-Test ($h.State.SetCount -eq 1 -and -not $r.PolicyRestored) 'drift never overwritten'}
 if($fault -ceq 'ClockBack'){Assert-Test ($r.PrimaryError -ceq 'CFA1_MONOTONIC_CLOCK' -and $r.PolicyRestored) 'backward core clock preserves restore'}
}
# Observer overflow and capture exception are isolated from all core effects.
foreach($failure in @('Overflow','ByteLimit','CaptureThrow')){
 $h=New-TestHarness (New-TestOperation) 'LeaseExpired';$ob=New-CngAleObservation $h.Operation $h.Hash
 if($failure -ceq 'Overflow'){for($i=0;$i -lt 2048;$i++){$ob.Events.Add([pscustomobject]@{})}}
 if($failure -ceq 'ByteLimit'){$ob.Bytes=900001L}
 if($failure -ceq 'CaptureThrow'){$ob.Events=$null;Add-CngAleObservationEvent $ob 'Query' '' $null $null}
 $b=New-CngAleObservationBackend $h.Backend $ob;$r=Invoke-CFA1WatchdogCore $h.Operation $h.Hash $h.Operation.Nonce $b
 Assert-Test ($r.PolicyRestored -and $h.State.SetCount -eq 2 -and -not $r.CleanupErrors.Count) ($failure+' observer cannot prevent original restore')
 Assert-Test (-not $ob.Complete) ($failure+' independent observation failure rejects sample')
}

foreach($fault in @('RestoreFalseChanged','RestoreThrowChanged')){
 $h=New-TestHarness (New-TestOperation) 'LeaseExpired' @{$fault=$true};$z=Invoke-AleObservedHarness $h
 Assert-Test ($z.Finished.PolicyRestored -and $h.State.SetCount -eq 2 -and $z.Finished.CleanupErrors.Count -gt 0 -and $z.Finished.PrimaryError -ceq 'CFA1_LEASEEXPIRED') ($fault+' readback restores but retains cleanup failure')
 $end=@($z.Observation.Events|Where-Object {$_.Kind -ceq 'SetEnd'})[-1]
 if($fault -ceq 'RestoreFalseChanged'){Assert-Test ($end.Data.Value -is [bool] -and -not $end.Data.Value -and $null -eq $end.Data.Error) 'false setter return preserved exactly'}else{Assert-Test ($end.Data.Error -ceq 'FAKE_RESTORE_THROW_BUT_CHANGED') 'throw setter error preserved exactly'}
}
$h=New-TestHarness (New-TestOperation) 'LeaseExpired';$h.Backend.NowMs={return -1L};$r=Invoke-TestHarness $h
Assert-Test ($r.PrimaryError -ceq 'CFA1_MONOTONIC_CLOCK' -and $h.State.SetCount -eq 0 -and -not $r.Prepared -and $r.PolicyRestored) 'negative initial clock refuses enable without ownership'
# Equivalent bound CANCEL is accepted; differing operation never authorizes it.
$op=New-TestOperation;$c=[pscustomobject]@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$op.Nonce;OperationSha256=('F'*64)}
Assert-CFA1Control $c 'cancel' $op ('F'*64);Assert-Test $true 'equivalent cancel binding accepts'
$c.OperationSha256='0'*64;Assert-TestThrows {Assert-CFA1Control $c 'cancel' $op ('F'*64)} 'CFA1_CONTROL_BINDING' 'different operation cancel rejects'
# Original implementation text is an exact guard, not a semantic keyword check.
$tok=$null;$err=$null
$a=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1'),[ref]$tok,[ref]$err)
$b=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1'),[ref]$tok,[ref]$err)
$old=@($a.EndBlock.Statements|Where-Object {$_.PSObject.Properties.Name -contains 'Name' -and $_.Name -ceq 'Invoke-CFA1WatchdogCore'})[0].Extent.Text
$new=@($b.EndBlock.Statements|Where-Object {$_.PSObject.Properties.Name -contains 'Name' -and $_.Name -ceq 'Invoke-CFA1WatchdogCore'})[0].Extent.Text
Assert-Test ($old -ceq $new) 'original core complete text identical'
Assert-Test ((Get-CFA1Sha256 ([Text.Encoding]::UTF8.GetBytes($old))) -ceq '9DAB8719B51E907686B95AE507156528CFC3A26707345ACE2AB2F2E69A13FF00') 'core hash exact'
if($CompileOnlyNative){Initialize-CFA1Native;Assert-Test ($null -ne ('CngCfa1.Native' -as [type])) 'original native declarations compile only'}
Write-Output ('ALE1 watchdog pure mock tests passed: '+$script:Tests+' assertions; PolicyCalls=0; NativeApiCalls=0; VmCalls=0; NetworkCalls=0')
