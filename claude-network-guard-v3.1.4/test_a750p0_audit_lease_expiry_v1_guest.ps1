# Pure coordinator and strict observation fixtures; no deployment or API effects.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'test_a750p0_audit_lease_expiry_v1_watchdog.ps1') -FixturesOnly
Import-AleTestDefinitions (Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1')
$script:Tests=0
function Copy-AleFixture {param($Value) return ($Value|ConvertTo-Json -Depth 48 -Compress|ConvertFrom-CFA1Json)}
function New-AleGuestFixture {
    param([int]$PreEnablePolls=0,[int]$EnabledPolls=0)
    $op=New-TestOperation
    $op.NativeLibrarySha256='F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97';$op.RunnerSha256='7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'
    $h=New-TestHarness $op 'LeaseExpired'
    $s=$h.State;$s.PreEnablePolls=0;$s.EnabledPolls=0;$originalControl=$h.Backend.ReadControl
    $h.Backend.ReadControl={param($kind)
        if($kind -ceq 'enable' -and $s.Prepared -and $s.PreEnablePolls -lt $PreEnablePolls){$s.PreEnablePolls++;return $null}
        return (& $originalControl $kind)
    }.GetNewClosure()
    $h.Backend.Sleep={param($ms)
        $s.Now+=$ms
        if($s.Enabled){$s.EnabledPolls++;if($s.EnabledPolls -gt $EnabledPolls){$s.Now+=[long]$op.LeaseMs}}
    }.GetNewClosure()
    $ob=New-CngAleObservation $op $h.Hash;$b=New-CngAleObservationBackend $h.Backend $ob
    $f=Invoke-CFA1WatchdogCore $op $h.Hash $op.Nonce $b
    Add-CngAleObservationEvent $ob 'ObservationPublicationAttempt' '' $null $null
    $o=Complete-CngAleObservation $ob
    $r=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST';Nonce=$op.Nonce;Mode='LeaseExpiryWhileAlive';ExpectedGuestSid=$op.ExpectedGuestSid;ExpectedBefore=$op.Before;NativeLibrarySha256=$op.NativeLibrarySha256;WatchdogSha256=$op.WatchdogSha256;GuestScriptSha256=$op.GuestScriptSha256;RunnerSha256=$op.RunnerSha256;HostScriptSha256=('E'*64)}
    $held=[pscustomobject]@{Nonce=$op.Nonce;OperationSha256=$h.Hash;Identity=$f.WatchdogIdentity;ParentIdentity=$o.ParentIdentity;FinishedSha256=('A'*64);ObservationSha256=('B'*64);StageRoot=$op.StageRoot}
    $a=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG';Nonce=$op.Nonce;OperationSha256=$h.Hash;CoordinatorIdentity=$o.ParentIdentity;WatchdogIdentity=$f.WatchdogIdentity;FinishedSha256=('A'*64);ObservationSha256=('B'*64);Snapshot=(New-TestSnapshot 4);Utc=[DateTime]::UtcNow.ToString('o');Ticks=[long][Diagnostics.Stopwatch]::GetTimestamp();Frequency=[long][Diagnostics.Stopwatch]::Frequency;SelfAlive=$true;NativeAttempted=$false;StopSent=$false;CancellationSent=$false}
    return [pscustomobject]@{Request=$r;Held=$held;Finished=$f;Observation=$o;Ack=$a;Harness=$h}
}
function New-AleCoordinatorHarness {
    param($Fixture,[hashtable]$Faults=@{})
    $s=@{QueryCount=0;Trace=(New-Object 'Collections.Generic.List[string]');Faults=$Faults;RestoreCount=0;AllowSet=$null}
    $backend=@{
        Preflight={param($Request) $s.Trace.Add('Preflight');if($s.Faults.ContainsKey('Preflight')){throw 'FAKE_PREFLIGHT'}}.GetNewClosure()
        Query={$s.QueryCount++;$s.Trace.Add('Query');if($s.QueryCount -eq 2){return New-TestSnapshot 2};return New-TestSnapshot 0}.GetNewClosure()
        StartWatchdog={param($Request,$Before,$Lease) $s.Trace.Add('Start');return $Fixture.Held}.GetNewClosure()
        WaitReceipt={param($Kind,$Held)
            $s.Trace.Add('Wait:'+ $Kind)
            if($s.Faults.ContainsKey('EnabledFailure') -and $Kind -ceq 'ENABLED'){throw 'FAKE_ENABLED_FAILURE'}
            if($Kind -ceq 'FINISHED'){return $Fixture.Finished}
            return @($Fixture.Harness.State.Records|Where-Object {$_.Kind -ceq $Kind.ToLowerInvariant()})[0].Value
        }.GetNewClosure()
        WriteControl={param($Kind,$Held) $s.Trace.Add('Control:'+ $Kind)}.GetNewClosure()
        PersistEnabled={param($Snapshot,$Held) $s.Trace.Add('PersistEnabled');if($s.Faults.ContainsKey('PersistEnabled')){throw 'FAKE_ENABLED_PERSIST'}}.GetNewClosure()
        AbruptExit={param($Result,$Held) $s.Trace.Add('AbruptExit');throw 'FAKE_EXIT73'}.GetNewClosure()
        WaitObservation={param($Held) $s.Trace.Add('Observation');return $Fixture.Observation}.GetNewClosure()
        SettleWatchdog={param($Held) $s.Trace.Add('Settle');return [pscustomobject]@{Settled=(-not $s.Faults.ContainsKey('Unsettled'));ExitCode=0}}.GetNewClosure()
        CaptureAfter={param($Held) $s.Trace.Add('CaptureAfter');return $Fixture.Ack}.GetNewClosure()
        ReadMutationIntent={param($Held)
            $s.Trace.Add('ReadIntent');if($s.Faults.ContainsKey('MissingIntent')){return $null}
            $m=Copy-AleFixture @($Fixture.Harness.State.Records|Where-Object {$_.Kind -ceq 'mutation'})[0].Value
            if($s.Faults.ContainsKey('WrongIntent')){$m.OperationSha256='0'*64};return $m
        }.GetNewClosure()
        Restore={param($Before,$Lease,$AllowSet)
            $s.Trace.Add('Restore');$s.RestoreCount++;$s.AllowSet=$AllowSet
            return [pscustomobject]@{PolicyRestored=$true;PacketDropUnchanged=$true;CleanupErrors=@();PrimaryError=$null;SetAttempted=$false;Decision='AlreadyOriginal'}
        }.GetNewClosure()
        CloseWatchdog={param($Held) $s.Trace.Add('Close')}.GetNewClosure()
    }
    return [pscustomobject]@{Backend=$backend;State=$s;Fixture=$Fixture}
}
$x=New-AleGuestFixture
Assert-CFA1GuestRequest $x.Request 'LeaseExpiryWhileAlive' $x.Request.Nonce
Assert-CngAleFinished $x.Finished $x.Held $x.Request.ExpectedBefore
Assert-CngAleObservation $x.Observation $x.Held $x.Request $x.Finished
Assert-CngAleAfterWatchdog $x.Ack $x.Held $x.Request.ExpectedBefore
Assert-Test $true 'complete real-core fake observation accepts'
$h=New-AleCoordinatorHarness $x;$r=Invoke-CFA1CoordinatorCore $x.Request $h.Backend
Assert-Test ($r.Success -and $r.SampleAccepted -and $r.LeaseExpiryWhileAliveSampleAccepted -and $r.PolicyRestored) 'finite target separately accepted'
Assert-Test (-not $r.WatchdogFinished.Success -and -not $r.WatchdogFinished.RehearsalRestorationVerified -and $r.WatchdogFinished.NativeCompletion -ceq 'Unverified' -and $r.WatchdogFinished.PrimaryError -ceq 'CFA1_LEASEEXPIRED') 'original expected watchdog failure remains data'
Assert-Test ($h.State.RestoreCount -eq 0 -and $h.State.Trace -notcontains 'Control:CANCEL' -and $h.State.Trace -notcontains 'Control:STOP') 'happy target sends enable only and never coordinator restores'
Assert-Test (-not $r.NativeAttempted -and $r.NativeCompletion -ceq 'Unverified' -and -not $r.OsHardDeadlineProven -and -not $r.ProductionReady) 'no native acceptance or broad deadline claim'
foreach($fault in @('EnabledFailure','PersistEnabled')){
 $h=New-AleCoordinatorHarness (New-AleGuestFixture) @{$fault=$true};$r=Invoke-CFA1CoordinatorCore $h.Fixture.Request $h.Backend
 Assert-Test (-not $r.Success -and -not $r.SampleAccepted -and $r.CancellationRequested -and $h.State.RestoreCount -eq 1) ($fault+' actual failure rescues')
 Assert-Test ($h.State.Trace.IndexOf('Control:CANCEL') -lt $h.State.Trace.IndexOf('Settle') -and $h.State.Trace.IndexOf('Settle') -lt $h.State.Trace.IndexOf('ReadIntent') -and $h.State.Trace.IndexOf('ReadIntent') -lt $h.State.Trace.IndexOf('Restore')) 'CANCEL settles writer before intent and fallback'
}
foreach($fault in @('MissingIntent','WrongIntent')){
 $h=New-AleCoordinatorHarness (New-AleGuestFixture) @{EnabledFailure=$true;$fault=$true};$r=Invoke-CFA1CoordinatorCore $h.Fixture.Request $h.Backend
 Assert-Test (-not $h.State.AllowSet -and -not $r.SampleAccepted) ($fault+' cannot authorize fallback Set')
}
$h=New-AleCoordinatorHarness (New-AleGuestFixture) @{EnabledFailure=$true;Unsettled=$true};$r=Invoke-CFA1CoordinatorCore $h.Fixture.Request $h.Backend
Assert-Test ($h.State.RestoreCount -eq 0 -and -not $r.PolicyRestored -and $r.CleanupErrors -contains 'ALE1_WATCHDOG_MAY_STILL_WRITE') 'live possible writer prevents fallback'
$x=New-AleGuestFixture;$x.Request.Mode='RestoreRehearsal';$h=New-AleCoordinatorHarness $x;$r=Invoke-CFA1CoordinatorCore $x.Request $h.Backend
Assert-Test ($h.State.Trace -contains 'AbruptExit' -and $h.State.Trace.IndexOf('PersistEnabled') -lt $h.State.Trace.IndexOf('AbruptExit') -and -not $r.SampleAccepted) 'rehearsal requests abrupt exit only after durable readback'
foreach($kind in @('Unknown','Missing','WrongNonce','WrongHash','WrongIdentity','Incomplete','Truncated','Dropped','ClockBack','4999','ParentDead','ExtraSet','MissingCancel','MissingIntent','UnknownEvent','BadOrdinal','WrongSource','BadCorePin')){
 $x=New-AleGuestFixture;$o=Copy-AleFixture $x.Observation
 switch($kind){
  'Unknown' {$o|Add-Member NoteProperty Unexpected $true}
  'Missing' {$o.PSObject.Properties.Remove('Events')}
  'WrongNonce' {$o.Nonce='b'*32}
  'WrongHash' {$o.OperationSha256='0'*64}
  'WrongIdentity' {$o.ParentIdentity.CreatedFileTime='134000000000000009'}
  'Incomplete' {$o.ObservationComplete=$false}
  'Truncated' {$o.Truncated=$true}
  'Dropped' {$o.Dropped=1}
  'ClockBack' {@($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs'})[-1].Data.Value=-1}
  '4999' {$last=@($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs'})[-1];$last.Data.Value=$o.LeaseStartCoreNowMs+4999;foreach($e in @($o.Events|Where-Object {$_.Ordinal -ge $last.Ordinal})){$e.CoreNowMs=$last.Data.Value}}
  'ParentDead' {@($o.Events|Where-Object {$_.Kind -ceq 'BeforeCloseParentAlive'})[0].Data.Value=$false}
  'ExtraSet' {@($o.Events|Where-Object {$_.Kind -ceq 'CloseParent'})[0].Kind='SetBegin';@($o.Events|Where-Object {$_.Kind -ceq 'SetBegin'})[-1].Data.Value=0}
  'MissingCancel' {@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'cancel'})[0].Data.Name='enabled'}
  'MissingIntent' {@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0].Data.Name='prepared'}
  'UnknownEvent' {$o.Events[0].Kind='Invented'}
  'BadOrdinal' {$o.Events[2].Ordinal=100}
  'WrongSource' {$o.NativeLibrarySha256='0'*64}
  'BadCorePin' {$o.CoreSha256='0'*64}
 }
 Assert-TestThrows {Assert-CngAleObservation $o $x.Held $x.Request $x.Finished} '' ($kind+' observation rejects')
}
foreach($field in @('Success','RehearsalRestorationVerified','NativeCompletion','Reason','PrimaryError')){
 $x=New-AleGuestFixture
 if($field -cin @('Success','RehearsalRestorationVerified')){$x.Finished.$field=$true}else{$x.Finished.$field='Verified'}
 Assert-TestThrows {Assert-CngAleFinished $x.Finished $x.Held $x.Request.ExpectedBefore} '' ('finished '+$field+' cannot be rewritten')
}
$x=New-AleGuestFixture;$x.Request|Add-Member NoteProperty LeaseMs 5000
Assert-TestThrows {Assert-CFA1GuestRequest $x.Request $x.Request.Mode $x.Request.Nonce} 'CFA1_OBJECT_SHAPE' 'request rejects arbitrary lease field'
$x=New-AleGuestFixture;$x.Ack.SelfAlive=$false
Assert-TestThrows {Assert-CngAleAfterWatchdog $x.Ack $x.Held $x.Request.ExpectedBefore} '' 'after-watchdog self alive false rejects'
$x=New-AleGuestFixture;$x.Observation.ObservationComplete=$false;$h=New-AleCoordinatorHarness $x;$r=Invoke-CFA1CoordinatorCore $x.Request $h.Backend
Assert-Test (-not $r.SampleAccepted -and $r.PolicyRestored -and $h.State.RestoreCount -eq 1) 'incomplete observer rejects sample while rescue remains available'

foreach($kind in @('StringArray','EventUnknownField','EventMissingField','DataUnknownField','FalseSetEnd','UnknownPreparedField','CoreParentFalse','SuffixReorder','CloseExtraValue')){
 $x=New-AleGuestFixture;$o=Copy-AleFixture $x.Observation
 switch($kind){
  'StringArray' {$o.Nonce=@($o.Nonce)}
  'EventUnknownField' {$o.Events[0]|Add-Member NoteProperty Unknown 1}
  'EventMissingField' {$o.Events[0].PSObject.Properties.Remove('Ticks')}
  'DataUnknownField' {$o.Events[0].Data|Add-Member NoteProperty Unknown 1}
  'FalseSetEnd' {@($o.Events|Where-Object {$_.Kind -ceq 'SetEnd'})[0].Data.Value=$false}
  'UnknownPreparedField' {@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'prepared'})[0].Data.Value|Add-Member NoteProperty Unknown 1}
  'CoreParentFalse' {@($o.Events|Where-Object {$_.Kind -ceq 'ParentAlive'})[-1].Data.Value=$false}
  'SuffixReorder' {$a=@($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs'})[-1].Ordinal;$o.Events[$a].Kind='ParentAlive';$o.Events[$a].Data.Value=$true;$o.Events[$a+1].Kind='ReadControl';$o.Events[$a+1].Data.Name='cancel';$o.Events[$a+1].Data.Value=$null}
  'CloseExtraValue' {@($o.Events|Where-Object {$_.Kind -ceq 'CloseParent'})[0].Data.Value=$true}
 }
 Assert-TestThrows {Assert-CngAleObservation $o $x.Held $x.Request $x.Finished} '' ($kind+' rejects strict typed sidecar')
}
$x=New-AleGuestFixture;$x.Ack.FinishedSha256='0'*64
Assert-TestThrows {Assert-CngAleAfterWatchdog $x.Ack $x.Held $x.Request.ExpectedBefore} 'ALE1_AFTER_RAW_PIN_BINDING' 'ack binds first-read actual raw hash'
$x=New-AleGuestFixture;$x.Ack.Utc='2026-02-30T00:00:00.0000000Z'
Assert-TestThrows {Assert-CngAleAfterWatchdog $x.Ack $x.Held $x.Request.ExpectedBefore} 'ALE1_AFTER_TIME' 'ack impossible date rejects'
$x=New-AleGuestFixture;$x.Request.ExpectedBefore.CapturedUtc=@('2026-11-05T00:00:00.0000000Z')
Assert-TestThrows {Assert-CFA1GuestRequest $x.Request $x.Request.Mode $x.Request.Nonce} 'ALE1_SNAPSHOT_STRING_TYPE' 'snapshot timestamp cannot use string array'

$x=New-AleGuestFixture;$json=$x.Observation|ConvertTo-Json -Depth 48 -Compress
Assert-TestThrows {$json.Substring(0,$json.Length-1)|ConvertFrom-CFA1Json} '' 'actual truncated sidecar JSON rejects'
Assert-TestThrows {($json+"`n"+$json)|ConvertFrom-CFA1Json} '' 'two top-level sidecar JSON records reject'
foreach($polls in @(@(0,1),@(1,0),@(2,3))){
 $x=New-AleGuestFixture $polls[0] $polls[1]
 Assert-CngAleObservation $x.Observation $x.Held $x.Request $x.Finished
 Assert-Test $true 'source grammar accepts real-core pre-enable and enabled nonterminal polls'
}
foreach($kind in @('CoreBetweenMutationAndSet','PreparedAfterMutation','PrecreatedEnable','ExtraEarlyParent','MissingInitialStop','ExpiredNonterminalPoll','TimedOutPreEnablePoll')){
 $x=New-AleGuestFixture 1 1;$o=Copy-AleFixture $x.Observation
 $events=New-Object 'Collections.Generic.List[object]'
 switch($kind){
  'CoreBetweenMutationAndSet' {
   $m=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0]
   $extra=Copy-AleFixture @($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs' -and $_.Ordinal -lt $m.Ordinal})[-1]
   $extra.Ticks=$m.Ticks;$extra.Utc=$m.Utc
   foreach($e in $o.Events){$events.Add($e);if($e.Ordinal -eq $m.Ordinal){$events.Add($extra)}}
  }
  'PreparedAfterMutation' {
   $p=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'prepared'})[0]
   $m=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0]
   foreach($e in $o.Events){if($e.Ordinal -ne $p.Ordinal){$events.Add($e)};if($e.Ordinal -eq $m.Ordinal){$p.Ticks=$m.Ticks;$p.Utc=$m.Utc;$p.CoreNowMs=$m.CoreNowMs;$events.Add($p)}}
  }
  'PrecreatedEnable' {$o.Events[4].Data.Value=Copy-AleFixture @($o.Events|Where-Object {$_.Kind -ceq 'ReadControl' -and $_.Data.Name -ceq 'enable' -and $null -ne $_.Data.Value})[0].Data.Value}
  'ExtraEarlyParent' {
   $extra=Copy-AleFixture $o.Events[2]
   for($i=0;$i -lt $o.Events.Count;$i++){$events.Add($o.Events[$i]);if($i -eq 2){$events.Add($extra)}}
  }
  'MissingInitialStop' {for($i=0;$i -lt $o.Events.Count;$i++){if($i -ne 5){$events.Add($o.Events[$i])}}}
  'ExpiredNonterminalPoll' {
   $enabled=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'enabled'})[0]
   $now=@($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs' -and $_.Ordinal -gt $enabled.Ordinal})[0]
   $now.Data.Value=$o.LeaseStartCoreNowMs+5000
   foreach($e in $o.Events){if($e.Ordinal -ge $now.Ordinal){if($e.Kind -ceq 'CoreNowMs' -and $e.Ordinal -gt $now.Ordinal){break};$e.CoreNowMs=$now.Data.Value}}
  }
  'TimedOutPreEnablePoll' {
   $first=$o.Events[9].Ordinal
   foreach($e in $o.Events){if($e.Ordinal -ge $first){$e.CoreNowMs+=15000;if($e.Kind -ceq 'CoreNowMs'){$e.Data.Value+=15000}}}
   $o.LeaseStartCoreNowMs+=15000
  }
 }
 if($events.Count){$o.Events=@($events.ToArray())}
 for($i=0;$i -lt $o.Events.Count;$i++){$o.Events[$i].Ordinal=$i+1}
 Assert-TestThrows {Assert-CngAleObservation $o $x.Held $x.Request $x.Finished} 'ALE1_EXPIRY_' ($kind+' impossible original-core grammar rejects')
}
Write-Output ('ALE1 guest pure mock tests passed: '+$script:Tests+' assertions; PolicyCalls=0; NativeApiCalls=0; VmCalls=0; NetworkCalls=0')
