# Pure production-function and injected coordinator tests. Never query/write audit,
# start a process, run the candidate, access a VM, or call a native process API.
[CmdletBinding()]
param([switch]$CompileOnlyRunner)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'test_a750p0_tcp_tuple_audit_v1_fixtures.ps1')
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1')
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1')
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1')
$script:Checks=0
function Check-CFA1Guest {param([bool]$Value,[string]$Label);$script:Checks++;if(-not $Value){throw ('CHECK_FAILED:'+ $Label)}}
function Throws-CFA1Guest {param([scriptblock]$Action,[string]$Label);$threw=$false;try{& $Action|Out-Null}catch{$threw=$true};Check-CFA1Guest $threw $Label}
function New-TestCFA1Snapshot {
    param([int]$Semantic=0,[int]$Raw=-1,[int]$Packet=1)
    if($Raw -eq -1){$Raw=$Semantic}
    return [pscustomobject][ordered]@{ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030';ConnectionRaw=$Raw;ConnectionSemantic=$Semantic
        PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030';PacketDropRaw=$Packet;PacketDropSemantic=$Packet
        EffectiveRaw=$Raw;EffectiveSemantic=$Semantic;UserSid='S-1-5-21-123-456-789-1001';CapturedUtc='2026-11-05T00:00:00.0000000Z'}
}
$roundtrip=New-TestCFA1Snapshot|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
Check-CFA1Guest ($roundtrip.CapturedUtc -is [string] -and $roundtrip.CapturedUtc -ceq '2026-11-05T00:00:00.0000000Z') 'serialized Guest baseline preserves exact UTC string'
Assert-CFA1GuestSnapshot $roundtrip
Assert-CFA1Snapshot $roundtrip
Check-CFA1Guest ($roundtrip.ConnectionRaw -is [ValueType] -and $roundtrip.ConnectionRaw -isnot [bool] -and
    $roundtrip.UserSid -is [string]) 'JSON parsing retains baseline field types'
$invalidTime=New-TestCFA1Snapshot;$invalidTime.CapturedUtc='2026-02-30T00:00:00.0000000Z'
$invalidTime=$invalidTime|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
Check-CFA1Guest ($invalidTime.CapturedUtc -ceq '2026-02-30T00:00:00.0000000Z') 'Guest JSON ingress never repairs invalid dates'
Throws-CFA1Guest {Assert-CFA1GuestSnapshot $invalidTime} 'serialized impossible Guest date rejected'

function New-TestCFA1Native {
    # Literal lines retained from constructed TCP stdout, not a parser-generated
    # fixture. PrintEventEvidence emits the unprefixed canonical summary.
    param([string]$Text=("> A750P0_DIAGNOSTIC_V4_EVENT_WINDOW mode=partial count=10 valid=1 started_filetime=134383148538565202 finished_filetime=134383148604968455`r`n"+
        "A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count=4 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=0 options_typed=1 options_unchanged=1 window_start=134383148538565202 window_end=134383148604968455`r`n"))
    $bytes=[Text.Encoding]::UTF8.GetBytes($Text)
    $raw=[pscustomobject]@{Complete=$true;Files=@([pscustomobject]@{Name='candidate.stdout.txt';State='Captured';Partial=$false;Truncated=$false
        CapturedBytes=$bytes.Length;CapturedSha256=(Get-CFA1GuestSha256 $bytes);ContentBase64=[Convert]::ToBase64String($bytes)})}
    return [pscustomobject]@{
        V4=[pscustomobject]@{Command=[pscustomobject]@{ContainmentVerified=$true};PrimaryError=$null;CleanupErrors=@();RawTextEvidence=$raw;AuditPolicyChanged=$false}
        Runner=[pscustomobject]@{Started=$true;ContainmentVerified=$true;WatchdogIdentityHeld=$true;WatchdogOutsideJobBeforeResume=$true
            WatchdogOutsideJobAfterEmpty=$true;PrimaryError=$null;CleanupErrors=@();TimedOut=$false}
    }
}
function New-TestCFA1Backend {
    param([string]$Fault='', [int]$Original=0,[int]$Raw=-1)
    $before=New-TestCFA1Snapshot $Original $Raw
    $identity=[pscustomobject]@{Pid=120;CreatedFileTime='134382708666470393';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
    $held=[pscustomobject]@{Nonce=('1'*32);OperationSha256=('A'*64);Identity=$identity}
    $state=[pscustomobject]@{Fault=$Fault;Before=$before;Current=$before;Lease=($Original-bor 2);Events=(New-Object 'Collections.Generic.List[string]')
        Queries=0;NativeCalls=0;NormalStop=$false;Cancel=$false;Held=$held;EnabledPersisted=$false;Restores=0
        MutationIntent=$null;RestoreAllowSet=$null;SetCalls=0}
    $backend=@{
        Preflight={param($r);$state.Events.Add('preflight-compile');if($state.Fault -ceq 'Permission'){throw 'PRIVILEGE_DENIED'}}.GetNewClosure()
        Query={
            $state.Queries++;$state.Events.Add('query'+$state.Queries)
            if($state.Fault -ceq 'BeforeChanged' -and $state.Queries -eq 1){return New-TestCFA1Snapshot 1}
            if($state.Fault -ceq 'IndependentReadback' -and $state.Queries -eq 2){return New-TestCFA1Snapshot $state.Before.ConnectionSemantic}
            if($state.Fault -ceq 'FinalQueryFailure' -and $state.Queries -ge 3){throw 'FINAL_QUERY_DENIED'}
            return $state.Current
        }.GetNewClosure()
        StartWatchdog={param($r,$b,$lease);$state.Events.Add('watchdog-start');return $state.Held}.GetNewClosure()
        WaitReceipt={param($kind,$h)
            $state.Events.Add('receipt-'+$kind)
            $receipt=[ordered]@{Schema=('CNG_CFA1_WATCHDOG_'+$kind+'_V1');Nonce=$h.Nonce;OperationSha256=$h.OperationSha256;WatchdogIdentity=$h.Identity}
            if($kind -ceq 'PREPARED'){
                if($state.Fault -ceq 'PreparedFailure'){throw 'WATCHDOG_PREPARE_FAILED'}
                $receipt.Prepared=$true;$receipt.Before=$state.Before;$receipt.LeaseSemantic=$state.Lease
                if($state.Fault -ceq 'PreparedBefore'){$receipt.Before=New-TestCFA1Snapshot 1}
                if($state.Fault -ceq 'NonceMismatch'){$receipt.Nonce='2'*32}
                if($state.Fault -ceq 'OperationMismatch'){$receipt.OperationSha256='B'*64}
                if($state.Fault -ceq 'WatchdogIdentityMismatch'){$receipt.WatchdogIdentity=[pscustomobject]@{Pid=121;CreatedFileTime=$h.Identity.CreatedFileTime;ImagePath=$h.Identity.ImagePath}}
            }elseif($kind -ceq 'ENABLED'){
                if($state.Fault -ceq 'SetFalseChanged'){throw 'AUDIT_SET_FALSE_AFTER_CHANGE'}
                if($state.Fault -ceq 'EnableReadbackFailure'){throw 'ENABLED_READBACK_FAILED'}
                $receipt.Enabled=$true;$receipt.Changed=($state.Before.ConnectionSemantic -ne $state.Lease);$receipt.Snapshot=$state.Current
                if($state.Fault -ceq 'EffectiveFailure'){$receipt.Snapshot=New-TestCFA1Snapshot $state.Lease;$receipt.Snapshot.EffectiveRaw=0;$receipt.Snapshot.EffectiveSemantic=0}
                if($state.Fault -ceq 'EffectiveSuccessLost'){$receipt.Snapshot=New-TestCFA1Snapshot $state.Lease;$receipt.Snapshot.EffectiveRaw=2;$receipt.Snapshot.EffectiveSemantic=2}
                if($state.Fault -ceq 'PacketDrift'){$receipt.Snapshot=New-TestCFA1Snapshot $state.Lease -Packet 3}
            }else{
                if($state.Fault -ceq 'WatchdogLoss'){throw 'WATCHDOG_DIED'}
                if($state.Fault -ceq 'LeaseExpiry'){throw 'LEASE_EXPIRED_NATIVE_COMPLETION_UNVERIFIED'}
                if($state.NormalStop -and $state.Fault -cnotin @('RestoreSetFailure','RestoreReadbackFailure','ExternalDrift')){$state.Current=$state.Before}
                $receipt.Success=$state.NormalStop;$receipt.PolicyRestored=$state.NormalStop;$receipt.PacketDropUnchanged=$true
                $receipt.NativeCompletion=$(if($state.NormalStop){'Verified'}else{'Unverified'});$receipt.PrimaryError=$null;$receipt.CleanupErrors=@();$receipt.FinalSnapshot=$state.Current
                if($state.Fault -ceq 'RestoreQueryFailure'){$receipt.Success=$false;$receipt.PolicyRestored=$false;$receipt.PrimaryError='WATCHDOG_RESTORE_QUERY_DENIED'}
                if($state.Fault -ceq 'FinishedIdentityMismatch'){$receipt.OperationSha256='B'*64}
            }
            return [pscustomobject]$receipt
        }.GetNewClosure()
        ReadMutationIntent={param($h);$state.Events.Add('read-mutation-intent');return $state.MutationIntent}.GetNewClosure()
        WriteControl={param($kind,$h,$e)
            $state.Events.Add('control-'+$kind)
            if($kind -ceq 'ENABLE'){
                if($state.Fault -ceq 'EnablePublicationFailureExternalLease'){
                    $state.Current=New-TestCFA1Snapshot $state.Lease
                    throw 'ENABLE_PUBLICATION_FAILED_BEFORE_WATCHDOG_INTENT'
                }
                if($state.Before.ConnectionSemantic -ne $state.Lease){
                    $state.MutationIntent=[pscustomobject][ordered]@{Schema='CNG_CFA1_WATCHDOG_MUTATION_V1';Nonce=$h.Nonce
                        OperationSha256=$h.OperationSha256;WatchdogIdentity=$h.Identity;MutationMayHaveHappened=$true;LeaseSemantic=$state.Lease}
                }
                $state.Current=New-TestCFA1Snapshot $state.Lease
            }
            if($kind -ceq 'STOP'){$state.NormalStop=$true}
            if($kind -ceq 'CANCEL'){$state.Cancel=$true}
        }.GetNewClosure()
        WatchdogAlive={param($h);$state.Events.Add('watchdog-alive');return ($state.Fault -cne 'WatchdogLossBeforeNative')}.GetNewClosure()
        PersistEnabled={param($s,$h);$state.Events.Add('persist-enabled');$state.EnabledPersisted=$true}.GetNewClosure()
        AbruptExit={param($r,$h);$state.Events.Add('abrupt-exit');if(-not $state.EnabledPersisted){throw 'EXIT_BEFORE_DURABLE_SNAPSHOT'};throw 'SIMULATED_COORDINATOR_EXIT'}.GetNewClosure()
        RunNative={param($h)
            $state.Events.Add('native-run');$state.NativeCalls++
            if($state.Fault -ceq 'NativeStartFailure'){throw 'NATIVE_CREATE_FAILED'}
            $native=New-TestCFA1Native
            if($state.Fault -ceq 'NativeHang'){$native.Runner.TimedOut=$true;$native.Runner.PrimaryError='CFA1_NATIVE_180000MS_TIMEOUT'}
            if($state.Fault -ceq 'WatchdogLoss'){$native.Runner.PrimaryError='CFA1_WATCHDOG_LOST';$native.Runner.WatchdogOutsideJobAfterEmpty=$false}
            if($state.Fault -ceq 'LeaseExpiry'){$native.Runner.PrimaryError='CFA1_CANCELLATION_OBSERVED';$native.Runner.TimedOut=$true}
            if($state.Fault -ceq 'NativeOutsideFailure'){$native.Runner.WatchdogOutsideJobBeforeResume=$false}
            if($state.Fault -ceq 'NativePrimaryAndCleanup'){$native.Runner.PrimaryError='NATIVE_PRIMARY';$native.Runner.CleanupErrors=@('NATIVE_CLEANUP')}
            if($state.Fault -ceq 'NativeNotContained'){$native.Runner.ContainmentVerified=$false}
            if($state.Fault -ceq 'RawMissing'){$native.V4.RawTextEvidence.Complete=$false}
            return $native
        }.GetNewClosure()
        StopNative={param($h);$state.Events.Add('native-stop-reap');return ($state.Fault -cne 'NativeNotContained')}.GetNewClosure()
        PersistNativeCompletion={param($h,$n);$state.Events.Add('persist-completion');return ('C'*64)}.GetNewClosure()
        Restore={param($b,$lease,[bool]$allowSet)
            $state.Events.Add('fallback-restore');$state.Restores++;$state.RestoreAllowSet=$allowSet
            if(-not $state.Cancel){throw 'RESTORE_BEFORE_CANCEL'}
            if($state.Events.IndexOf('native-stop-reap') -lt 0){throw 'RESTORE_BEFORE_NATIVE_STOP'}
            if($lease -ne ($b.ConnectionSemantic-bor 2)){throw 'RESTORE_LEASE_WRONG'}
            if($state.Fault -ceq 'RestoreQueryFailure'){throw 'FALLBACK_QUERY_DENIED'}
            if($state.Fault -ceq 'RestoreSetFailure'){return [pscustomobject]@{PolicyRestored=$false;PacketDropUnchanged=$true;PrimaryError='RESTORE_SET_DENIED';CleanupErrors=@('RESTORE_CONFIRM_DENIED')}}
            if($state.Fault -ceq 'RestorePrimaryAndCleanup'){return [pscustomobject]@{PolicyRestored=$false;PacketDropUnchanged=$true;PrimaryError='RESTORE_PRIMARY';CleanupErrors=@('RESTORE_CLEANUP')}}
            if($state.Fault -ceq 'RestoreReadbackFailure'){return [pscustomobject]@{PolicyRestored=$false;PacketDropUnchanged=$true;PrimaryError='RESTORE_READBACK_FAILED';CleanupErrors=@()}}
            if($state.Fault -ceq 'ExternalDrift'){$state.Current=New-TestCFA1Snapshot 3;return [pscustomobject]@{PolicyRestored=$false;PacketDropUnchanged=$true;PrimaryError='EXTERNAL_DRIFT';CleanupErrors=@()}}
            $restoreState=$state
            $query={return $restoreState.Current}.GetNewClosure()
            $set={param($value);$restoreState.SetCalls++;$restoreState.Current=$restoreState.Before;return $true}.GetNewClosure()
            return Restore-CFA1ConnectionPolicy -Before $b -LeaseSemantic $lease -AllowSet:$allowSet -Query $query -Set $set
        }.GetNewClosure()
        CloseWatchdog={param($h);$state.Events.Add('watchdog-close')}.GetNewClosure()
        DeliveryWait={$state.Events.Add('delivery-wait')}.GetNewClosure()
        ReadSecurity={param($w);$state.Events.Add('readonly-security');return [pscustomobject]@{Complete=($state.Fault -cne 'ReaderFailure');Records=@();NoBlockProved=$false;AuditPolicyChanged=$false}}.GetNewClosure()
    }
    $request=[pscustomobject]@{Nonce=('1'*32);Mode='Execute';ExpectedBefore=$before}
    return [pscustomobject]@{State=$state;Backend=$backend;Request=$request}
}
function Invoke-TestCFA1Case {param([string]$Fault='',[int]$Original=0,[int]$Raw=-1);$case=New-TestCFA1Backend $Fault $Original $Raw;$r=Invoke-CFA1CoordinatorCore $case.Request $case.Backend;return [pscustomobject]@{Case=$case;Result=$r}}

$ok=Invoke-TestCFA1Case
Check-CFA1Guest $ok.Result.Success 'normal completion accepted as diagnostic only'
Check-CFA1Guest $ok.Result.PolicyRestored 'normal policy independently restored'
Check-CFA1Guest $ok.Result.PacketDropUnchanged 'PacketDrop preserved'
Check-CFA1Guest ($ok.Case.State.NativeCalls -eq 1) 'frozen V4 invoked exactly once'
Check-CFA1Guest ($ok.Result.Native.AuditPolicyChanged -eq $false) 'child audit claim retained false'
Check-CFA1Guest ($ok.Result.AuditPolicyChangedByLease -eq $true) 'outer lease claim separate'
Check-CFA1Guest (-not $ok.Result.ProcessIdentityProved -and -not $ok.Result.HardDeadlineProved -and -not $ok.Result.ProductionAuthorized) 'unsupported claims false'
$events=$ok.Case.State.Events
foreach($pair in @(@('preflight-compile','watchdog-start'),@('receipt-PREPARED','control-ENABLE'),@('receipt-ENABLED','query2'),@('query2','persist-enabled'),@('persist-enabled','native-run'),@('native-stop-reap','control-STOP'),@('receipt-FINISHED','delivery-wait'),@('delivery-wait','readonly-security'))){Check-CFA1Guest ($events.IndexOf($pair[0]) -lt $events.IndexOf($pair[1])) ('order '+($pair-join ' -> '))}
Check-CFA1Guest ($ok.Result.Security5157.Records.Count -eq 0 -and -not $ok.Result.Security5157.NoBlockProved) 'zero records remain missing/inconclusive'
foreach($semantic in 0..3){
    $r=Invoke-TestCFA1Case '' $semantic
    Check-CFA1Guest $r.Result.Success ('original semantic '+$semantic+' success')
    Check-CFA1Guest ($r.Result.FinalSnapshot.ConnectionSemantic -eq $semantic) ('original semantic '+$semantic+' restored')
    Check-CFA1Guest ($r.Result.EnabledSnapshot.ConnectionSemantic -eq ($semantic-bor 2)) ('preserve Success '+$semantic)
    Check-CFA1Guest ($r.Result.AuditPolicyChangedByLease -eq (($semantic-band 2)-eq 0)) ('already Failure explicit '+$semantic)
}
$none=Invoke-TestCFA1Case '' 0 4
Check-CFA1Guest $none.Result.Success 'raw NONE4 before accepted'
Check-CFA1Guest ($none.Result.FinalSnapshot.ConnectionRaw -eq 4 -and $none.Result.FinalSnapshot.ConnectionSemantic -eq 0) 'raw and semantic distinct'
$changed=New-TestCFA1Snapshot 0 0
Assert-CFA1GuestRestoredSnapshot $changed (New-TestCFA1Snapshot 0 4)
Check-CFA1Guest $true 'restored disabled raw representation can differ'
foreach($fault in @('Permission','BeforeChanged','PreparedFailure','PreparedBefore','NonceMismatch','OperationMismatch','WatchdogIdentityMismatch')){
    $r=Invoke-TestCFA1Case $fault
    Check-CFA1Guest (-not $r.Result.Success) ($fault+' fails closed')
    Check-CFA1Guest ($r.Case.State.NativeCalls -eq 0) ($fault+' no native')
    Check-CFA1Guest (-not $r.Case.State.Events.Contains('control-ENABLE')) ($fault+' no enable before ready')
}
foreach($fault in @('SetFalseChanged','EnableReadbackFailure','IndependentReadback','EffectiveFailure','EffectiveSuccessLost','PacketDrift','WatchdogLossBeforeNative')){
    $original=0;if($fault -ceq 'EffectiveSuccessLost'){$original=1}
    $r=Invoke-TestCFA1Case $fault $original
    Check-CFA1Guest (-not $r.Result.Success) ($fault+' fails closed')
    Check-CFA1Guest ($r.Case.State.NativeCalls -eq 0) ($fault+' no V4 before independent readback')
    Check-CFA1Guest $r.Result.PolicyRestored ($fault+' narrow fallback restoration')
    Check-CFA1Guest ($r.Case.State.Events.IndexOf('control-CANCEL') -lt $r.Case.State.Events.IndexOf('fallback-restore')) ($fault+' cancel before restore')
}
foreach($fault in @('NativeStartFailure','NativeHang','WatchdogLoss','LeaseExpiry','NativeOutsideFailure','NativeNotContained','NativePrimaryAndCleanup','RawMissing','ReaderFailure','FinalQueryFailure','FinishedIdentityMismatch')){
    $r=Invoke-TestCFA1Case $fault
    Check-CFA1Guest (-not $r.Result.Success) ($fault+' diagnostic rejected')
    Check-CFA1Guest ($r.Case.State.NativeCalls -eq 1) ($fault+' no native retry')
    Check-CFA1Guest ($null -ne $r.Result.PrimaryError) ($fault+' primary retained')
}
$uncertain=Invoke-TestCFA1Case 'SetFalseChanged'
Check-CFA1Guest ($uncertain.Result.AuditPolicyMutationMayHaveHappened -and $null -eq $uncertain.Result.AuditPolicyChangedByLease) 'failed Set cannot claim audit was unchanged'
Check-CFA1Guest ($uncertain.Case.State.RestoreAllowSet -eq $true -and $uncertain.Case.State.SetCalls -eq 1 -and $uncertain.Result.PolicyRestored) 'durable own intent permits restoration after FALSE-but-changed enable'
Check-CFA1Guest ($uncertain.Case.State.Events.IndexOf('read-mutation-intent') -lt $uncertain.Case.State.Events.IndexOf('fallback-restore')) 'fallback ownership checked before restoration'
$unpublished=Invoke-TestCFA1Case 'EnablePublicationFailureExternalLease'
Check-CFA1Guest ($unpublished.Result.PrimaryError -ceq 'ENABLE_PUBLICATION_FAILED_BEFORE_WATCHDOG_INTENT') 'ENABLE publication failure retained'
Check-CFA1Guest (-not $unpublished.Result.Success -and -not $unpublished.Result.PolicyRestored) 'external matching lease cannot claim restoration after failed ENABLE publication'
Check-CFA1Guest ($unpublished.Case.State.RestoreAllowSet -eq $false -and $unpublished.Case.State.SetCalls -eq 0) 'absent durable own intent forbids fallback Set'
Check-CFA1Guest ($unpublished.Case.State.Current.ConnectionSemantic -eq 2 -and $unpublished.Case.State.NativeCalls -eq 0) 'external Failure policy preserved and no native launch'
Check-CFA1Guest (($unpublished.Result.CleanupErrors -join '|').Contains('CFA1_RESTORE_LEASE_NOT_OWNED')) 'unowned matching lease retains restoration failure evidence'
$already=Invoke-TestCFA1Case 'SetFalseChanged' 2
Check-CFA1Guest ($already.Result.PolicyRestored -and $already.Case.State.RestoreAllowSet -eq $false -and $already.Case.State.SetCalls -eq 0) 'already original Failure policy verifies without intent or Set'
foreach($fault in @('Schema','Nonce','OperationSha256','WatchdogPid','WatchdogCreated','WatchdogImage','IntentFalse','IntentString','LeaseWrong','LeaseString','LeaseBoolean','LeaseFraction','ExtraField','ReadFailure')){
    $case=New-TestCFA1Backend 'SetFalseChanged';$mutationState=$case.State;$mutationFault=$fault
    $case.Backend.ReadMutationIntent={param($h)
        $mutationState.Events.Add('read-mutation-intent')
        if($mutationFault -ceq 'ReadFailure'){throw 'MUTATION_READ_DENIED'}
        $value=$mutationState.MutationIntent|ConvertTo-Json -Depth 8|ConvertFrom-CFA1Json
        switch -CaseSensitive ($mutationFault){
            'Schema' {$value.Schema='CNG_CFA1_COORDINATOR_ENABLED_V1'}
            'Nonce' {$value.Nonce='2'*32}
            'OperationSha256' {$value.OperationSha256='B'*64}
            'WatchdogPid' {$value.WatchdogIdentity.Pid++}
            'WatchdogCreated' {$value.WatchdogIdentity.CreatedFileTime='134382708666470394'}
            'WatchdogImage' {$value.WatchdogIdentity.ImagePath='C:\Other.exe'}
            'IntentFalse' {$value.MutationMayHaveHappened=$false}
            'IntentString' {$value.MutationMayHaveHappened='true'}
            'LeaseWrong' {$value.LeaseSemantic=3}
            'LeaseString' {$value.LeaseSemantic='2'}
            'LeaseBoolean' {$value.LeaseSemantic=$true}
            'LeaseFraction' {$value.LeaseSemantic=2.5}
            'ExtraField' {$value|Add-Member NoteProperty Unexpected 'drift'}
        }
        return $value
    }.GetNewClosure()
    $r=Invoke-CFA1CoordinatorCore $case.Request $case.Backend
    Check-CFA1Guest (-not $r.Success -and -not $r.PolicyRestored) ('invalid mutation '+$fault+' remains failure')
    Check-CFA1Guest ($case.State.RestoreAllowSet -eq $false -and $case.State.SetCalls -eq 0 -and $case.State.Current.ConnectionSemantic -eq 2) ('invalid mutation '+$fault+' cannot authorize Set')
    Check-CFA1Guest (($r.CleanupErrors -join '|').Contains('MUTATION_INTENT:')) ('invalid mutation '+$fault+' diagnostic retained')
}
$dual=Invoke-TestCFA1Case 'NativePrimaryAndCleanup'
Check-CFA1Guest ($dual.Result.PrimaryError -ceq 'NATIVE_PRIMARY') 'native primary preserved'
Check-CFA1Guest (($dual.Result.CleanupErrors-join '|').Contains('NATIVE_CLEANUP')) 'native cleanup preserved with primary'
foreach($fault in @('RestoreQueryFailure','RestoreSetFailure','RestoreReadbackFailure','ExternalDrift')){
    $r=Invoke-TestCFA1Case $fault
    Check-CFA1Guest (-not $r.Result.Success -and -not $r.Result.PolicyRestored) ($fault+' restoration unknown is failure')
    Check-CFA1Guest ($r.Result.CleanupErrors.Count -gt 0) ($fault+' cleanup diagnostics retained')
    Check-CFA1Guest ($r.Case.State.Events.IndexOf('native-stop-reap') -lt $r.Case.State.Events.IndexOf('fallback-restore')) ($fault+' stop/reap before fallback')
}
$dual=New-TestCFA1Backend 'RestorePrimaryAndCleanup'
$dual.Backend.RunNative={param($h);throw 'NATIVE_PRIMARY'}
$r=Invoke-CFA1CoordinatorCore $dual.Request $dual.Backend
Check-CFA1Guest ($r.PrimaryError -ceq 'NATIVE_PRIMARY') 'primary survives restore primary and cleanup'
Check-CFA1Guest (($r.CleanupErrors-join '|').Contains('RESTORE_PRIMARY') -and ($r.CleanupErrors-join '|').Contains('RESTORE_CLEANUP')) 'restore primary and cleanup separately retained'
$rehearsal=New-TestCFA1Backend;$rehearsal.Request.Mode='RestoreRehearsal'
$r=Invoke-CFA1CoordinatorCore $rehearsal.Request $rehearsal.Backend
Check-CFA1Guest ($rehearsal.State.NativeCalls -eq 0) 'rehearsal no traffic or WFP'
Check-CFA1Guest ($rehearsal.State.Events.IndexOf('persist-enabled') -lt $rehearsal.State.Events.IndexOf('abrupt-exit')) 'abrupt rehearsal exit after snapshot persisted'
Check-CFA1Guest (-not $r.Success -and $r.PrimaryError -ceq 'SIMULATED_COORDINATOR_EXIT') 'mock exit return cannot claim rehearsal proof'

# Actual parser and identity gates, independent of the injected protocol backend.
$snapshot=New-TestCFA1Snapshot
foreach($bad in @(-1,5,6,7,8)){$value=New-TestCFA1Snapshot;$value.ConnectionRaw=$bad;Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} ('reject unknown raw '+$bad)}
$value=New-TestCFA1Snapshot;$value.ConnectionRaw=4;$value.ConnectionSemantic=2
Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} 'NONE4 is semantic disabled'
$value=New-TestCFA1Snapshot;$value.UserSid='other';Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} 'require SID'
$value=New-TestCFA1Snapshot;$value.ConnectionGuid='0CCE9225-69AE-11D9-BED3-505054503030';Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} 'GUID binding'
$value=New-TestCFA1Native;$window=Get-CFA1NativeActiveWindow $value.V4
Check-CFA1Guest ($window.StartFileTime -ceq '134383148538565202' -and $window.EndFileTime -ceq '134383148604968455') 'reader window uses constructed TCP observation Active FILETIME despite prefixed trace'
Check-CFA1Guest ($window.Source -ceq 'TcpTupleV1NativeEventObservationFILETIME' -and $window.Mode -ceq 'EventObservationComplete') 'window provenance describes complete event observation rather than phase verdict'
$value.V4.RawTextEvidence.Files[0].CapturedSha256='D'*64
Throws-CFA1Guest {Get-CFA1NativeActiveWindow $value.V4} 'raw window evidence hash required'
$value=New-TestCFA1Native;$bytes=[Convert]::FromBase64String($value.V4.RawTextEvidence.Files[0].ContentBase64);$double=$bytes+$bytes
$value.V4.RawTextEvidence.Files[0].ContentBase64=[Convert]::ToBase64String($double);$value.V4.RawTextEvidence.Files[0].CapturedBytes=$double.Length;$value.V4.RawTextEvidence.Files[0].CapturedSha256=Get-CFA1GuestSha256 $double
Throws-CFA1Guest {Get-CFA1NativeActiveWindow $value.V4} 'duplicate actual window rejected'
$actualObservation='A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count=4 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=0 options_typed=1 options_unchanged=1 window_start=134383148538565202 window_end=134383148604968455'
foreach($text in @($actualObservation,($actualObservation+"`n"),($actualObservation+"`r`n"))){
    $fixture=New-TestCFA1Native $text;$parsed=Get-CFA1NativeActiveWindow $fixture.V4
    Check-CFA1Guest ($parsed.StartFileTime -ceq '134383148538565202' -and $parsed.EndFileTime -ceq '134383148604968455') 'canonical observation accepts native EOF LF or CRLF'
}
$emptyObservation=New-TestCFA1Native ($actualObservation.Replace('count=4','count=0'))
Check-CFA1Guest ((Get-CFA1NativeActiveWindow $emptyObservation.V4).StartFileTime -ceq '134383148538565202') 'complete empty event observation still has an actual query window'
foreach($mutation in @(
    @('complete=1','complete=0'),@('truncated=0','truncated=1'),@('timed_out=0','timed_out=1'),@('malformed=0','malformed=1'),
    @('collection_enabled=1','collection_enabled=0'),@('options_typed=1','options_typed=0'),@('options_unchanged=1','options_unchanged=0'),
    @('count=4','count=65'),@('count=4','count=-1'),@('keyword_mask=0','keyword_mask=4294967296'),
    @('window_start=134383148538565202','window_start=0'),@('window_start=134383148538565202','window_start=-1'),
    @('window_start=134383148538565202','window_start=not-a-time'),@('window_end=134383148604968455','window_end=0'),
    @('window_end=134383148604968455','window_end=134383148538565201'),
    @('window_end=134383148604968455','window_end=134383149138565203'),
    @('window_end=134383148604968455','window_end=9223372036854775808'))){
    $fixture=New-TestCFA1Native ($actualObservation.Replace($mutation[0],$mutation[1]))
    Throws-CFA1Guest {Get-CFA1NativeActiveWindow $fixture.V4} ('reject unsafe observation '+$mutation[1])
}
foreach($text in @('',('> '+$actualObservation),($actualObservation+' extra=1'),
    ($actualObservation+"`r`n"+$actualObservation.Replace('complete=1','complete=0')),
    'A750P0_DIAGNOSTIC_V4_EVENT_WINDOW mode=partial count=10 valid=1 started_filetime=134383148538565202 finished_filetime=134383148604968455')){
    $fixture=New-TestCFA1Native $text
    Throws-CFA1Guest {Get-CFA1NativeActiveWindow $fixture.V4} 'reject missing malformed duplicate or trace-only observation'
}
$tcpNativeText=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'a750p0_tcp_tuple_experiment_v1.hpp'))
Check-CFA1Guest ($tcpNativeText.Contains('A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count=')) 'new canonical marker bound to native printer'
foreach($tuple in @(@('Execute','','',''),@('Execute','C:\bad',('a'*64),('1'*32)),@('RestoreRehearsal','C:\bad',('A'*64),'../bad'))){Throws-CFA1Guest {Invoke-CFA1Guest $tuple[0] $tuple[1] $tuple[2] $tuple[3]} 'typed entry rejects malformed inputs before IO'}

# Closed descriptor and receipt bind fresh actual builds while refusing any
# caller-selected alternate driver, endpoint/tool name or added command field.
$frozen=New-TcpTupleTestDescriptor
$request=[pscustomobject][ordered]@{Schema='CNG_TCP_TUPLE_AUDIT_GUEST_REQUEST_V1';Nonce=('1'*32);Mode='Execute'
    ExpectedGuestSid=$snapshot.UserSid;ExpectedBefore=$snapshot
    NativeLibrarySha256='F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97';WatchdogSha256=('B'*64)
    GuestScriptSha256=('C'*64);RunnerSha256='7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5';TcpTupleV1=$frozen}
Assert-CFA1GuestRequest $request 'Execute' ('1'*32)
Check-CFA1Guest $true 'exact closed TCP request accepted without IO'
foreach($field in @('DriverSha256','ReaderSha256')){
    $saved=$frozen.$field;$frozen.$field='E'*64
    Throws-CFA1Guest {Assert-CFA1GuestRequest $request 'Execute' ('1'*32)} ('reject changed fixed '+$field)
    $frozen.$field=$saved
}
$receipt=New-TcpTupleTestReceipt $frozen
Assert-CFA1TcpTupleStaticReceipt $receipt $frozen
Check-CFA1Guest $true 'review receipt binds descriptor without invoking compiler'
foreach($field in @('RequestSha256','BuildResultSha256','ExeSha256','SourceManifestSha256')){
    $saved=$frozen.$field;$frozen.$field='E'*64
    Throws-CFA1Guest {Assert-CFA1TcpTupleStaticReceipt $receipt $frozen} ('reject changed reviewed '+$field)
    $frozen.$field=$saved
}
foreach($field in @('RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256','SourceManifestSha256')){
    $saved=$frozen.$field;$frozen.$field='not-a-hash'
    Throws-CFA1Guest {Assert-CFA1TcpTupleDescriptor $frozen} ('reject malformed '+$field)
    $frozen.$field=$saved
}
foreach($change in @('Role','Path','Bytes','AppIdBytes','Sha256','AppIdSha256')){
    $copy=New-TcpTupleTestDescriptor
    switch($change){
        'Role' {$copy.ToolBindings[0].Role='NonTarget'}
        'Path' {$copy.ToolBindings[0].Path=$copy.ToolBindings[0].Path.Replace('Target.exe','Other.exe')}
        'Bytes' {$copy.ToolBindings[0].Bytes=$true}
        'AppIdBytes' {$copy.ToolBindings[0].AppIdBytes=3}
        'Sha256' {$copy.ToolBindings[0].Sha256=$copy.ToolBindings[1].Sha256}
        'AppIdSha256' {$copy.ToolBindings[0].AppIdSha256=$copy.ToolBindings[1].AppIdSha256}
    }
    Throws-CFA1Guest {Assert-CFA1TcpTupleDescriptor $copy} ('reject tool mutation '+$change)
}
$frozen|Add-Member NoteProperty Command 'arbitrary.exe'
Throws-CFA1Guest {Assert-CFA1TcpTupleDescriptor $frozen} 'descriptor rejects arbitrary selector'
$frozen.PSObject.Properties.Remove('Command')
Throws-CFA1Guest {Assert-CFA1GuestRequest $request 'Execute' ('2'*32)} 'request nonce exactly bound'
Throws-CFA1Guest {Assert-CFA1GuestRequest $request 'RestoreRehearsal' ('1'*32)} 'request mode exactly bound'
$request.ExpectedGuestSid='S-1-5-21-999-1001';Throws-CFA1Guest {Assert-CFA1GuestRequest $request 'Execute' ('1'*32)} 'request before SID exactly bound';$request.ExpectedGuestSid=$snapshot.UserSid
$request|Add-Member NoteProperty Unexpected 'command';Throws-CFA1Guest {Assert-CFA1GuestRequest $request 'Execute' ('1'*32)} 'request rejects arbitrary added command';$request.PSObject.Properties.Remove('Unexpected')
$value=New-TestCFA1Snapshot;$value.CapturedUtc='not-a-time';Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} 'snapshot timestamp validated'
$value=New-TestCFA1Snapshot;$value|Add-Member NoteProperty Unexpected 'drift';Throws-CFA1Guest {Assert-CFA1GuestSnapshot $value} 'snapshot rejects unknown fields'
# Import from a nested function and then use the actual exported pure function
# after that importer returns. This catches accidental function-local imports.
function Test-CFA1NestedDefinitionImport {
    $native=Join-Path $PSScriptRoot 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'
    Import-CFA1PinnedFunctions $native (Get-CFA1GuestSha256 ([IO.File]::ReadAllBytes($native)))
}
Test-CFA1NestedDefinitionImport
Check-CFA1Guest ((Get-CFA1RestoreDecision -CurrentSemantic 2 -OriginalSemantic 0 -LeaseSemantic 2) -ceq 'RestoreLease') 'pinned nested import exports definitions to script scope'
$driver=Join-Path $PSScriptRoot 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1'
Import-CFA1PinnedFunctions $driver $frozen.DriverSha256 -RenameTcpTupleImport
Check-CFA1Guest ($null -ne (Get-Command Import-CFA1TcpTupleBuildLibrary -CommandType Function)) 'frozen import renamed without evaluating entry body'
Check-CFA1Guest ((Get-Command Import-TcpTupleBuildLibrary -CommandType Function).Definition.Contains('Invoke-CFA1TcpTupleNativeRunner')) 'new runner dispatch preserved across frozen import'

# Atomic publication and strict receipt parsing use a disposable local directory.
$temp=Join-Path ([IO.Path]::GetTempPath()) ('cng-cfa1-pure-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temp)|Out-Null
try{
    $path=Join-Path $temp 'test.json';$hash=Write-CFA1GuestNewJson $path ([ordered]@{Value='complete'})
    Check-CFA1Guest ((Get-CFA1GuestSha256 ([IO.File]::ReadAllBytes($path))) -ceq $hash) 'atomic JSON hash of published bytes'
    Check-CFA1Guest (-not (Test-Path -LiteralPath ($path+'.pending'))) 'atomic pending removed after publish'
    Throws-CFA1Guest {Write-CFA1GuestNewJson $path ([ordered]@{Value='overwrite'})} 'publication cannot overwrite existing identity'
    $held=[pscustomobject]@{StageRoot=$temp;Nonce=('1'*32);OperationSha256=('A'*64);Identity=[pscustomobject]@{Pid=44;CreatedFileTime='123';ImagePath='C:\PowerShell.exe'}}
    $receipt=[ordered]@{Schema='CNG_CFA1_WATCHDOG_PREPARED_V1';Nonce=$held.Nonce;OperationSha256=$held.OperationSha256;WatchdogIdentity=$held.Identity;Prepared=$true}
    $null=Write-CFA1GuestNewJson (Join-Path $temp 'watchdog-prepared.json') $receipt
    $read=Read-CFA1GuestReceipt 'PREPARED' $held;Check-CFA1Guest $read.Prepared 'actual bound receipt parser'
    $held.OperationSha256='B'*64;Throws-CFA1Guest {Read-CFA1GuestReceipt 'PREPARED' $held} 'actual op hash mismatch rejected'
    $held.OperationSha256='A'*64
    Check-CFA1Guest ($null -eq (Read-CFA1GuestReceipt 'MUTATION' $held)) 'missing durable mutation returns no ownership evidence'
    $mutation=[ordered]@{Schema='CNG_CFA1_WATCHDOG_MUTATION_V1';Nonce=$held.Nonce;OperationSha256=$held.OperationSha256
        WatchdogIdentity=$held.Identity;MutationMayHaveHappened=$true;LeaseSemantic=2}
    $null=Write-CFA1GuestNewJson (Join-Path $temp 'watchdog-mutation.json') $mutation
    $read=Read-CFA1GuestReceipt 'MUTATION' $held
    Assert-CFA1GuestMutationIntent $read $held (New-TestCFA1Snapshot)
    Check-CFA1Guest $read.MutationMayHaveHappened 'actual durable mutation receipt binds held process and planned lease'
    $held.Nonce='2'*32;Throws-CFA1Guest {Read-CFA1GuestReceipt 'MUTATION' $held} 'actual mutation receipt nonce mismatch rejected'
}finally{[IO.Directory]::Delete($temp,$true)}

# A delayed watchdog can still Set after its last parent/cancel observation.
# Seeing original policy alone cannot establish recovery while that exact writer
# is alive/unknown. This runs the real coordinator and shared restoration core.
foreach($liveness in @('Alive','Dead','Unknown')){
    $case=New-TestCFA1Backend
    $caseState=$case.State;$savedWait=$case.Backend.WaitReceipt
    $case.Backend.WaitReceipt={param($Kind,$Held)
        if($Kind -ceq 'PREPARED'){return & $savedWait $Kind $Held}
        throw ('SIMULATED_DELAYED_WATCHDOG:'+ $Kind)
    }.GetNewClosure()
    $case.Backend.WriteControl={param($Kind,$Held,$Evidence)
        $caseState.Events.Add('control-'+$Kind)
        if($Kind -ceq 'CANCEL'){$caseState.Cancel=$true}
    }.GetNewClosure()
    $case.Backend.ReadMutationIntent={param($Held);return $null}
    $case.Backend.WatchdogAlive={param($Held)
        if($liveness -ceq 'Unknown'){throw 'SIMULATED_HELD_QUERY_ERROR'}
        return ($liveness -ceq 'Alive')
    }.GetNewClosure()
    $result=Invoke-CFA1CoordinatorCore $case.Request $case.Backend
    Check-CFA1Guest (-not $result.Success -and $caseState.NativeCalls -eq 0 -and $caseState.SetCalls -eq 0) 'delayed watchdog never admits traffic or unowned writes'
    Check-CFA1Guest $result.PolicyObservedOriginal 'query-only recovery retains exact original observation'
    Check-CFA1Guest ($result.WatchdogCompletionVerified -eq ($liveness -ceq 'Dead')) ('held watchdog completion '+$liveness)
    Check-CFA1Guest ($result.PolicyRestored -eq ($liveness -ceq 'Dead')) ('future writer excludes restored claim '+$liveness)
}

# Validate the actual driver Hashtable and actual command bytes as files only.
# This test never calls NativeJob.Run or starts any program.
$planRoot=Join-Path ([IO.Path]::GetTempPath()) ('cng-tcp-tuple-plan-'+[guid]::NewGuid().ToString('N'))
$previousLocal=$env:LOCALAPPDATA
try{
    [IO.Directory]::CreateDirectory($planRoot)|Out-Null
    $env:LOCALAPPDATA=$planRoot
    $desc=New-TcpTupleTestDescriptor;$nonce='7'*32
    $expectedRoot=Join-Path $planRoot ('CNG-A750P0-TcpTuple-Diagnostic-V1-Execution-'+$nonce)
    [IO.Directory]::CreateDirectory($expectedRoot)|Out-Null
    $context=[pscustomobject]@{Nonce=$nonce;StageRoot=(Join-Path $planRoot ('CNG-TcpTuple-Audit-V1-'+$nonce))}
    $plan=@{CmdPath=(Join-Path $expectedRoot 'execute.cmd');StdoutPath=(Join-Path $expectedRoot 'candidate.stdout.txt');StderrPath=(Join-Path $expectedRoot 'candidate.stderr.txt')}
    $cmd=Join-Path $env:SystemRoot 'System32\cmd.exe'
    $exe=Join-Path $planRoot ('CNG-A750P0-TcpTuple-Diagnostic-V1-Build-'+$desc.BuildNonce+'\build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe')
    $confirmation=Join-Path $expectedRoot 'confirmation.txt'
    $lines=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply --run-nonce {1} <"{2}"' -f $exe,$nonce,$confirmation),'exit /b %ERRORLEVEL%')
    $goodText=($lines -join "`r`n")+"`r`n"
    [IO.File]::WriteAllBytes($plan.CmdPath,[Text.Encoding]::ASCII.GetBytes($goodText))
    [IO.File]::WriteAllBytes($confirmation,[Text.Encoding]::ASCII.GetBytes("A750 P0 TCP TUPLE DIAGNOSTIC V1 - ISOLATED VM ONLY`r`n"))
    Check-CFA1Guest ((Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc) -ceq $expectedRoot) 'actual driver Hashtable and exact new command accepted as inert bytes'
    foreach($text in @($goodText.Replace('--run-nonce '+$nonce,'--run-nonce '+('8'*32)),
        $goodText.Replace('CNG-A750P0-TcpTuple-Diagnostic-V1.exe','CNG-A750P0-Diagnostic-V4.exe'),
        $goodText.Replace('--lab-apply','--lab-apply --unexpected'),$goodText.Replace("`r`n","`n"),($goodText+'extra'))){
        [IO.File]::WriteAllBytes($plan.CmdPath,[Text.Encoding]::ASCII.GetBytes($text))
        Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'changed nonce binary argument framing and extra command rejected'
    }
    [IO.File]::WriteAllBytes($plan.CmdPath,[Text.Encoding]::ASCII.GetBytes($goodText))
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 60000 $context $desc} 'fixed native budget cannot be expanded or shortened'
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan ($cmd+'.wrong') 180000 $context $desc} 'only exact system cmd accepted'
    $plan.Extra='arbitrary'
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'actual Hashtable rejects added selector'
    $plan.Remove('Extra')
    $savedPath=$plan.StderrPath;$plan.StderrPath=$plan.StderrPath+'.other'
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'all three native output paths bound'
    $plan.StderrPath=$savedPath
    $context.StageRoot=Join-Path $planRoot ('CNG-Connection-Failure-Audit-V1-'+$nonce)
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'old experiment stage rejected'
    $context.StageRoot=Join-Path $planRoot ('CNG-TcpTuple-Audit-V1-'+$nonce)
    [IO.File]::WriteAllBytes($plan.CmdPath,(New-Object byte[] 8193))
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'native command read is bounded'
    [IO.File]::WriteAllBytes($plan.CmdPath,[byte[]]@(255))
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'nonASCII command rejected'
    [IO.File]::WriteAllBytes($plan.CmdPath,[Text.Encoding]::ASCII.GetBytes($goodText))
    [IO.File]::WriteAllBytes($confirmation,[Text.Encoding]::ASCII.GetBytes("A750 P0 DIAGNOSTIC V4 - ISOLATED VM ONLY`r`n"))
    Throws-CFA1Guest {Assert-CFA1TcpTupleNativePlan $plan $cmd 180000 $context $desc} 'old V4 confirmation rejected'
}finally{
    $env:LOCALAPPDATA=$previousLocal
    if([IO.Directory]::Exists($planRoot)){[IO.Directory]::Delete($planRoot,$true)}
}

# Exercise the actual production callback factory and frozen-library dispatch
# with safe mocks; this catches GetNewClosure/script-scope binding regressions.
$script:FactoryTrace=New-Object 'Collections.Generic.List[string]'
$script:FactoryNative=New-TestCFA1Native
$script:CFA1ActiveRequest=[pscustomobject]@{TcpTupleV1=$frozen}
$script:CFA1TcpTupleInvocationAttempted=$false;$script:CFA1NativeInvocationAttempted=$false;$script:CFA1LastRunner=$null
function Assert-CFA1GuestGuard {param([string]$ExpectedGuestSid);$script:FactoryTrace.Add('guard')}
function Test-CFA1RestoreCapability {$script:FactoryTrace.Add('restore-capability')}
function Test-CFA1TcpTuplePreflight {param($r,[string]$root,$pins);$script:FactoryTrace.Add('preflight:'+ $root)}
function Start-CFA1GuestWatchdog {param($r,$b,[int]$lease,[string]$root,$pins);$script:CFA1RunnerContext=[pscustomobject]@{Nonce=$r.Nonce;StageRoot=$root};$script:FactoryTrace.Add('start:'+ $root);return [pscustomobject]@{Nonce=$r.Nonce}}
function Import-CFA1TcpTupleBuildLibrary {param([string]$Path);$script:FactoryTrace.Add('import-original')}
function Invoke-CFA1TcpTupleNativeRunner {param($plan,[string]$cmd,[string]$environment,[int]$budget,$context);if($context.StageRoot -cne 'C:\PureFactory'){throw 'FACTORY_CONTEXT_SCOPE'};$script:FactoryTrace.Add('new-native-runner');return $script:FactoryNative.Runner}
function Invoke-TcpTupleDiagnosticGuest {param($operation,$root,$hash,$nonce,$exe,$build);Import-TcpTupleBuildLibrary 'C:\PureFrozenLibrary.ps1';$null=Invoke-DiagnosticChildJob $null 'C:\PureCmd.exe' '' 180000;return $script:FactoryNative.V4}
function Read-CFA1GuestReceipt {param([string]$Kind,$Held);$script:FactoryTrace.Add('read-receipt:'+ $Kind);return [pscustomobject]@{Kind=$Kind;Nonce=$Held.Nonce}}
function Restore-CFA1ConnectionPolicy {param($Before,[int]$LeaseSemantic,[Parameter(Mandatory=$true)][bool]$AllowSet);return [pscustomobject]@{AllowSet=$AllowSet;LeaseSemantic=$LeaseSemantic}}
$factory=New-CFA1GuestBackend 'C:\PureFactory' (New-Object 'Collections.Generic.List[object]')
& $factory.Preflight $request
$factoryHeld=& $factory.StartWatchdog $request $snapshot 2
$factoryResult=& $factory.RunNative $factoryHeld
Check-CFA1Guest ($script:FactoryTrace[0] -ceq 'guard' -and $script:FactoryTrace[1] -ceq 'restore-capability') 'production preflight callback resolves guarded functions'
Check-CFA1Guest ($script:FactoryTrace.Contains('preflight:C:\PureFactory') -and $script:FactoryTrace.Contains('start:C:\PureFactory')) 'factory captures canonical root without local-scope loss'
Check-CFA1Guest ($script:FactoryTrace.Contains('import-original') -and $script:FactoryTrace.Contains('new-native-runner')) 'frozen import dispatch calls new runner'
Check-CFA1Guest ($factoryResult.Runner.ContainmentVerified -and $script:CFA1NativeInvocationAttempted) 'new runner result survives actual script-scope wrapper'
Check-CFA1Guest ((& $factory.StopNative $factoryHeld) -eq $true) 'actual stop callback confirms synchronous reap result'
Check-CFA1Guest ((& $factory.ReadMutationIntent $factoryHeld).Kind -ceq 'MUTATION' -and $script:FactoryTrace.Contains('read-receipt:MUTATION')) 'production mutation callback reads durable held receipt'
Check-CFA1Guest ((& $factory.Restore $snapshot 2 $false).AllowSet -eq $false) 'production restore explicitly forwards denied ownership'
Check-CFA1Guest ((& $factory.Restore $snapshot 2 $true).AllowSet -eq $true) 'production restore explicitly forwards validated ownership'
Throws-CFA1Guest {& $factory.RunNative $factoryHeld} 'production V4 dispatch once-only latch'
Throws-CFA1Guest {Invoke-DiagnosticChildJob $null 'C:\PureCmd.exe' '' 180000} 'production native dispatch once-only latch'

if($CompileOnlyRunner){
    # Compiles P/Invoke declarations only. None of the declared APIs are invoked.
    Initialize-CFA1NativeRunner
    Check-CFA1Guest ($null -ne ('Cng.ConnectionFailureAuditV1.NativeJob' -as [type])) 'new C# runner compiles without native execution'
    $methods=@([Cng.ConnectionFailureAuditV1.NativeJob].GetMethods()|Where-Object {$_.Name -ceq 'Run'})
    Check-CFA1Guest ($methods.Count -eq 1 -and $methods[0].GetParameters().Count -eq 14) 'typed runner binds held identity and operation'
}
Write-Output ('Connection Failure Audit V1 Guest pure checks: '+$script:Checks)
