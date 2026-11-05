# No Hyper-V, credentials, audit APIs, process starts or native library import.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'wfp_lab\A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1')
$script:cases=0
function Check {param([bool]$Condition,[string]$Label);if(-not $Condition){throw $Label};$script:cases++}
function Reject {param([scriptblock]$Body,[string]$Label);$bad=$false;try{& $Body|Out-Null}catch{$bad=$true};Check $bad $Label}
function New-FixtureSnapshot {
    param([int]$Raw=0,[int]$Semantic=0,[int]$Effective=0)
    return [pscustomobject]@{ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030';ConnectionRaw=$Raw;
        ConnectionSemantic=$Semantic;PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030';PacketDropRaw=0;
        PacketDropSemantic=0;EffectiveRaw=$Effective;EffectiveSemantic=$Effective;
        UserSid='S-1-5-21-1-2-3-1001';CapturedUtc='2026-11-05T00:00:00.0000000Z'}
}
$before=New-FixtureSnapshot
Assert-CFA1HostSnapshot $before
$roundtrip=$before|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
Check ($roundtrip.CapturedUtc -is [string] -and $roundtrip.CapturedUtc -ceq $before.CapturedUtc) 'JSON_UTC_TEXT_PRESERVED'
Assert-CFA1HostSnapshot $roundtrip
Check (Test-CFA1HostPolicyRestored $before $roundtrip) 'JSON_ROUNDTRIP_ACCEPTED_BY_STRICT_SNAPSHOT'
# Parse each negative outside the assertion catch. Invalid JSON or a parser
# exception cannot masquerade as the strict snapshot time rejection we require.
foreach($case in @(
    [pscustomobject]@{Name='NULL';Value=$null},
    [pscustomobject]@{Name='BOOL';Value=$true},
    [pscustomobject]@{Name='NUMBER';Value=42},
    [pscustomobject]@{Name='ARRAY';Value=@($before.CapturedUtc)},
    [pscustomobject]@{Name='OBJECT';Value=[pscustomobject]@{Utc=$before.CapturedUtc}},
    [pscustomobject]@{Name='OFFSET';Value='2026-11-05T00:00:00.0000000+00:00'},
    [pscustomobject]@{Name='LOCAL';Value='2026-11-05T00:00:00.0000000'},
    [pscustomobject]@{Name='PRECISION';Value='2026-11-05T00:00:00Z'},
    [pscustomobject]@{Name='INVALID_DAY';Value='2026-02-30T00:00:00.0000000Z'}
)){
    $copy=New-FixtureSnapshot;$copy.CapturedUtc=$case.Value
    $copy=$copy|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-CFA1Json
    if($case.Value -is [string]){Check ($copy.CapturedUtc -is [string] -and $copy.CapturedUtc -ceq $case.Value) ('JSON_INVALID_TIME_TEXT_NOT_NORMALIZED_'+$case.Name)}
    $caught=$null;try{Assert-CFA1HostSnapshot $copy}catch{$caught=$_.Exception.Message}
    Check ($caught -ceq 'CFA1_HOST_SNAPSHOT_TIME') ('JSON_TIME_REJECTED_'+$case.Name)
}
foreach($typedTime in @([DateTime]::UtcNow,[DateTimeOffset]::UtcNow)){
    $copy=New-FixtureSnapshot;$copy.CapturedUtc=$typedTime
    $caught=$null;try{Assert-CFA1HostSnapshot $copy}catch{$caught=$_.Exception.Message}
    Check ($caught -ceq 'CFA1_HOST_SNAPSHOT_TIME') 'TYPED_DATETIME_REMAINS_REJECTED'
}
Check (Test-CFA1HostPolicyRestored $before (New-FixtureSnapshot 4 0)) 'RAW_NONE_EQUIVALENCE'
foreach($field in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw',
    'PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')){
    $copy=$before|ConvertTo-Json|ConvertFrom-CFA1Json
    $copy.PSObject.Properties.Remove($field)
    Reject {Assert-CFA1HostSnapshot $copy} ('MISSING_'+$field)
}
foreach($bad in @($true,'0',0.5,-1,5)){
    $copy=New-FixtureSnapshot;$copy.ConnectionRaw=$bad
    Reject {Assert-CFA1HostSnapshot $copy} 'RAW_TYPE_OR_RANGE'
}
foreach($field in @('ConnectionGuid','PacketDropGuid','UserSid','CapturedUtc')){
    $copy=New-FixtureSnapshot;$copy.$field='invalid'
    Reject {Assert-CFA1HostSnapshot $copy} ('BAD_'+$field)
}
$copy=New-FixtureSnapshot;$copy.ConnectionRaw=2
Reject {Assert-CFA1HostSnapshot $copy} 'INCONSISTENT_SEMANTICS'
foreach($field in @('Connection','PacketDrop','Effective')){
    $copy=New-FixtureSnapshot;$copy.($field+'Raw')=2;$copy.($field+'Semantic')=2
    Check (-not (Test-CFA1HostPolicyRestored $before $copy)) ('CHANGED_'+$field)
}
$copy=New-FixtureSnapshot;$copy.UserSid='S-1-5-21-1-2-3-1002'
Check (-not (Test-CFA1HostPolicyRestored $before $copy)) 'CHANGED_SID'

# Every injected error exercises the actual production recovery sequencer.
# The observation at PersistRecovery proves policy recovery was attempted and
# recorded before StopVm; a failed restore never disappears behind VM shutdown.
foreach($scenario in @('normal','native-unknown','native-throws','restore-throws','restore-false',
    'restore-primary','restore-cleanup','query-throws','query-drift','query-bool','persist-throws',
    'off-throws','off-unknown','memory-throws','memory-unknown','combined-errors','primary',
    'before-not-exported','no-mutation','already-contained','no-start')){
    $script:scenario=$scenario
    $script:order=New-Object 'Collections.Generic.List[string]'
    $script:saved=$null
    $state=@{MutationPossible=$true;BeforeExported=$true;Before=(New-FixtureSnapshot);NativeRequested=$true;
        NativeCompletionVerified=$false;CoordinatorLaunchAttempted=$false;CoordinatorCompletionVerified=$false;WatchdogCompletionVerified=$false;VmStartAttempted=$true;PrimaryError=$null}
    if($scenario -ceq 'primary' -or $scenario -ceq 'combined-errors'){$state.PrimaryError='FIXTURE_PRIMARY'}
    if($scenario -ceq 'before-not-exported'){$state.BeforeExported=$false}
    if($scenario -ceq 'no-mutation'){$state.MutationPossible=$false;$state.NativeRequested=$false}
    if($scenario -ceq 'already-contained'){$state.NativeCompletionVerified=$true}
    if($scenario -ceq 'no-start'){$state.VmStartAttempted=$false;$state.MutationPossible=$false;$state.NativeRequested=$false}
    $actions=@{
        CancelNativeAndWait={
            $script:order.Add('cancel')
            if($script:scenario -cin @('native-throws','combined-errors')){throw 'FIXTURE_CANCEL'}
            return [pscustomobject]@{NativeCompletionVerified=($script:scenario -cne 'native-unknown')}
        }
        RestoreGuestPolicy={
            $script:order.Add('restore')
            if($script:scenario -cin @('restore-throws','combined-errors')){throw 'FIXTURE_RESTORE'}
            return [pscustomobject]@{PolicyRestored=($script:scenario -cne 'restore-false');
                Success=($script:scenario -cnotin @('restore-primary','restore-cleanup'));
                PrimaryError=$(if($script:scenario -ceq 'restore-primary'){'FIXTURE_RESTORE_PRIMARY'}else{$null});
                CleanupErrors=$(if($script:scenario -ceq 'restore-cleanup'){@('FIXTURE_RESTORE_CLEANUP')}else{@()})}
        }
        QueryGuestPolicy={
            $script:order.Add('query')
            if($script:scenario -cin @('query-throws','combined-errors')){throw 'FIXTURE_QUERY'}
            $snapshot=New-FixtureSnapshot 4 0
            if($script:scenario -ceq 'query-drift'){$snapshot.ConnectionRaw=2;$snapshot.ConnectionSemantic=2}
            if($script:scenario -ceq 'query-bool'){$snapshot.EffectiveSemantic=$false}
            return $snapshot
        }
        PersistRecovery={
            param($Record)
            $script:order.Add('persist')
            $script:saved=$Record|ConvertTo-Json -Depth 16|ConvertFrom-CFA1Json
            if($script:scenario -ceq 'persist-throws'){throw 'FIXTURE_PERSIST'}
        }
        StopVm={
            $script:order.Add('off')
            if($script:scenario -cin @('off-throws','combined-errors')){throw 'FIXTURE_OFF'}
            return [pscustomobject]@{VmOffConfirmed=($script:scenario -cne 'off-unknown')}
        }
        RestoreMemory={
            $script:order.Add('memory')
            if($script:scenario -ceq 'memory-throws'){throw 'FIXTURE_MEMORY'}
            return [pscustomobject]@{MemoryRestored=($script:scenario -cne 'memory-unknown')}
        }
    }
    $initialNativeVerified=$state.NativeCompletionVerified
    $result=Invoke-CFA1HostRecoveryBeforeOff $state $actions
    if($scenario -cin @('normal','no-mutation','already-contained','no-start')){
        Check $result.Success ('SUCCESS_'+$scenario)
    }else{Check (-not $result.Success) ('FAILED_OPEN_'+$scenario)}
    if($state.MutationPossible -and $state.BeforeExported){
        Check ($script:order.IndexOf('restore') -ge 0 -and $script:order.IndexOf('query') -gt $script:order.IndexOf('restore') -and
            $script:order.IndexOf('persist') -gt $script:order.IndexOf('query') -and
            $script:order.IndexOf('off') -gt $script:order.IndexOf('persist')) ('RESTORE_QUERY_PERSIST_BEFORE_OFF_'+$scenario)
    }
    if($state.NativeRequested -and -not $initialNativeVerified -and $state.BeforeExported){
        Check ($script:order[0] -ceq 'cancel') ('CANCEL_FIRST_'+$scenario)
    }
    Check (-not $result.ProductionAuthorized -and -not $result.HardDeadlineProved) 'BROAD_PROOF_FALSE'
    if($scenario -cin @('query-throws','query-drift','query-bool','before-not-exported')){
        Check (-not $result.PolicyRestored -and -not $script:saved.PolicyRestored) ('UNKNOWN_POLICY_FALSE_'+$scenario)
    }
    if($scenario -cin @('restore-throws','restore-false','restore-primary','restore-cleanup')){
        Check ($result.PolicyRestored -and $result.CleanupErrors.Count -gt 0) ('RESTORED_WITH_ERROR_RETAINED_'+$scenario)
    }
    if($scenario -cin @('off-throws','off-unknown','combined-errors')){
        Check (-not $result.MemoryRestored -and -not $script:order.Contains('memory')) 'NO_MEMORY_CHANGE_WITH_UNCONFIRMED_OFF'
    }
    if($scenario -ceq 'combined-errors'){
        Check ($result.PrimaryError -ceq 'FIXTURE_PRIMARY' -and $result.CleanupErrors.Count -eq 5) 'PRIMARY_AND_ALL_CLEANUP_RETAINED'
    }
    if($scenario -ceq 'no-mutation'){
        Check (-not $result.PolicyRestored -and -not $result.RestoreAttempted -and -not $script:order.Contains('restore')) 'NO_FABRICATED_RESTORE'
    }
}
foreach($field in @('MutationPossible','BeforeExported','NativeRequested','NativeCompletionVerified','VmStartAttempted')){
    $bad=@{MutationPossible=$false;BeforeExported=$false;NativeRequested=$false;NativeCompletionVerified=$false;CoordinatorLaunchAttempted=$false;CoordinatorCompletionVerified=$false;WatchdogCompletionVerified=$false;VmStartAttempted=$false;PrimaryError=$null}
    $bad[$field]='false'
    Reject {Invoke-CFA1HostRecoveryBeforeOff $bad $actions} ('STATE_BOOL_COERCION_'+$field)
}

# Execute the actual Guest recovery ScriptBlock against pinned inert functions.
# This tests its persisted-intent authority, not a duplicate restoration model.
$previousLocalAppData=$env:LOCALAPPDATA
$fixtureBase=Join-Path ([IO.Path]::GetTempPath()) ('cng-cfa1-host-policy-pure-'+[guid]::NewGuid().ToString('N'))
$fixtureNonce='c'*32
$fixtureStage=Join-Path $fixtureBase ('CNG-Connection-Failure-Audit-V1-'+$fixtureNonce)
[IO.Directory]::CreateDirectory($fixtureStage)|Out-Null
try{
    $env:LOCALAPPDATA=$fixtureBase
    $inert=@'
function Assert-CFA1GuestGuard {param([string]$ExpectedGuestSid);if($ExpectedGuestSid -cne 'S-1-5-21-1-2-3-1001'){throw 'FIXTURE_SID'}}
function Get-CFA1PolicySnapshot {return $script:CFA1FixtureCurrent}
function Get-CFA1LeaseSemantic {param($Snapshot);return ([int]$Snapshot.ConnectionSemantic -bor 2)}
function Restore-CFA1ConnectionPolicy {
    param($Before,[int]$LeaseSemantic,[bool]$AllowSet)
    $script:CFA1FixtureAllowSet=$AllowSet
    if($AllowSet){$script:CFA1FixtureCurrent=$Before;$script:CFA1FixtureSetCount++}
    return [pscustomobject]@{PolicyRestored=($script:CFA1FixtureCurrent.ConnectionSemantic -eq $Before.ConnectionSemantic);Success=$true;PrimaryError=$null;CleanupErrors=@()}
}
'@
    $native=Join-Path $fixtureStage 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1'
    [IO.File]::WriteAllText($native,$inert)
    $nativeHash=(Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash
    $baseline=New-FixtureSnapshot
    $request=[ordered]@{Schema='CNG_CFA1_GUEST_REQUEST_V1';Nonce=$fixtureNonce;NativeLibrarySha256=$nativeHash;
        ExpectedGuestSid=$baseline.UserSid;ExpectedBefore=$baseline;WatchdogSha256=('B'*64);GuestScriptSha256=('D'*64);RunnerSha256=('E'*64)}
    $requestPath=Join-Path $fixtureStage 'request.json'
    [IO.File]::WriteAllText($requestPath,($request|ConvertTo-Json -Depth 8 -Compress))
    $requestHash=(Get-FileHash -LiteralPath $requestPath -Algorithm SHA256).Hash
    $recoveryScript=Get-CFA1HostGuestPolicyScript
    $beforeJson=$baseline|ConvertTo-Json -Compress
    foreach($scenario in @('absent-intent','already-original','valid-intent','wrong-op-nonce','wrong-op-source',
        'wrong-op-guest','wrong-op-runner','wrong-op-sid','wrong-op-before','wrong-op-lease','wrong-intent-hash',
        'intent-false','wrong-request-hash')){
        foreach($name in @('watchdog-operation.json','watchdog-mutation.json')){
            $file=Join-Path $fixtureStage $name
            if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file -Force}
        }
        $script:CFA1FixtureCurrent=New-FixtureSnapshot 2 2 2
        $script:CFA1FixtureAllowSet=$null;$script:CFA1FixtureSetCount=0
        if($scenario -ceq 'already-original'){$script:CFA1FixtureCurrent=New-FixtureSnapshot}
        if($scenario -cnotin @('absent-intent','already-original','wrong-request-hash')){
            $op=[ordered]@{Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$fixtureNonce;StageRoot=$fixtureStage;
                NativeLibrarySha256=$nativeHash;WatchdogSha256=$request.WatchdogSha256;
                GuestScriptSha256=$request.GuestScriptSha256;RunnerSha256=$request.RunnerSha256;
                ExpectedGuestSid=$baseline.UserSid;LeaseSemantic=2;Before=($baseline|ConvertTo-Json|ConvertFrom-CFA1Json)}
            switch($scenario){
                'wrong-op-nonce'{$op.Nonce='f'*32}
                'wrong-op-source'{$op.WatchdogSha256='0'*64}
                'wrong-op-guest'{$op.GuestScriptSha256='0'*64}
                'wrong-op-runner'{$op.RunnerSha256='0'*64}
                'wrong-op-sid'{$op.ExpectedGuestSid='S-1-5-21-1-2-3-1002'}
                'wrong-op-before'{$op.Before.ConnectionRaw=1;$op.Before.ConnectionSemantic=1}
                'wrong-op-lease'{$op.LeaseSemantic=3}
            }
            $file=Join-Path $fixtureStage 'watchdog-operation.json'
            [IO.File]::WriteAllText($file,($op|ConvertTo-Json -Depth 8 -Compress))
            $opHash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
            $intent=[ordered]@{Schema='CNG_CFA1_WATCHDOG_MUTATION_V1';Nonce=$fixtureNonce;OperationSha256=$opHash;
                MutationMayHaveHappened=$true;LeaseSemantic=2}
            if($scenario -ceq 'wrong-intent-hash'){$intent.OperationSha256='0'*64}
            if($scenario -ceq 'intent-false'){$intent.MutationMayHaveHappened=$false}
            [IO.File]::WriteAllText((Join-Path $fixtureStage 'watchdog-mutation.json'),($intent|ConvertTo-Json -Compress))
        }
        $hash=$requestHash;if($scenario -ceq 'wrong-request-hash'){$hash='0'*64}
        if($scenario -cin @('absent-intent','already-original','valid-intent')){
            $result=& $recoveryScript $fixtureStage $fixtureNonce $nativeHash $baseline.UserSid 'Restore' $hash $beforeJson
            if($scenario -ceq 'valid-intent'){
                Check ($script:CFA1FixtureAllowSet -eq $true -and $script:CFA1FixtureSetCount -eq 1 -and $result.PolicyRestored) 'OWNED_INTENT_PERMITS_NARROW_RESTORE'
            } else {
                Check ($script:CFA1FixtureAllowSet -eq $false -and $script:CFA1FixtureSetCount -eq 0) 'ABSENT_INTENT_CANNOT_SET'
                Check ($result.PolicyRestored -eq ($scenario -ceq 'already-original')) 'QUERY_ONLY_RESTORE_DISPOSITION'
            }
        } else {
            Reject {& $recoveryScript $fixtureStage $fixtureNonce $nativeHash $baseline.UserSid 'Restore' $hash $beforeJson} ('FALLBACK_ACCEPTED_'+$scenario)
            Check ($script:CFA1FixtureSetCount -eq 0) ('FALLBACK_WROTE_'+$scenario)
        }
    }
}finally{
    $env:LOCALAPPDATA=$previousLocalAppData
    Remove-Item -LiteralPath $fixtureBase -Recurse -Force
}

# Exercise the real Guest evidence producer through the actual remoting
# serializer. No session/process is created: the held process is inert data.
$previousLocalAppData=$env:LOCALAPPDATA
$previousCoordinator=Get-Variable -Name CFA1HostCoordinator -Scope Global -ErrorAction SilentlyContinue
$evidenceBase=Join-Path ([IO.Path]::GetTempPath()) ('cng-cfa1-host-evidence-pure-'+[guid]::NewGuid().ToString('N'))
$evidenceNonce='d'*32
$evidenceStage=Join-Path $evidenceBase ('CNG-Connection-Failure-Audit-V1-'+$evidenceNonce)
[IO.Directory]::CreateDirectory($evidenceStage)|Out-Null
try{
    $env:LOCALAPPDATA=$evidenceBase
    $global:CFA1HostCoordinator=[pscustomobject]@{HasExited=$true;ExitCode=1}
    $raw=[Text.Encoding]::UTF8.GetBytes('{"Schema":"INERT_EVIDENCE_ONLY","PrimaryError":"CFA1_PROCESS_CREATION_MISMATCH"}')
    [IO.File]::WriteAllBytes((Join-Path $evidenceStage 'result.json'),$raw)
    foreach($name in @('coordinator.stdout.txt','coordinator.stderr.txt')){[IO.File]::WriteAllBytes((Join-Path $evidenceStage $name),[byte[]]@())}
    $produced=& (Get-CFA1HostGuestEvidenceScript) $evidenceStage $evidenceNonce
    Check ($produced.Files -is [Array] -and $produced.Files.Count -eq 3) 'REAL_EVIDENCE_PRODUCER_ARRAY_WITH_THREE_FILES'
    $transport=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($produced,24))
    Check ($transport.Files.GetType() -eq [Collections.ArrayList] -and $transport.Files -isnot [Array]) 'PSDIRECT_ROUNDTRIP_IS_ARRAYLIST_NOT_ARRAY'
    $outputRoot=Join-Path $evidenceBase 'transport-output';[IO.Directory]::CreateDirectory($outputRoot)|Out-Null
    $decoded=Save-CFA1HostEvidenceEnvelope $transport $evidenceNonce $outputRoot
    Check ($decoded['result.json'].PrimaryError -ceq 'CFA1_PROCESS_CREATION_MISMATCH' -and
        @([IO.Directory]::GetFiles($outputRoot)).Count -eq 3 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $outputRoot 'result.json'))) -ceq [Convert]::ToBase64String($raw)) 'DESERIALIZED_PRODUCER_FILES_PERSIST_IDENTICAL_BYTES'
    $null=Save-CFA1HostEvidenceEnvelope $transport $evidenceNonce $outputRoot -AllowExisting
    Check $true 'DESERIALIZED_IDENTICAL_EXISTING_EVIDENCE_ACCEPTED'
    [IO.File]::WriteAllText((Join-Path $outputRoot 'result.json'),'changed')
    Reject {Save-CFA1HostEvidenceEnvelope $transport $evidenceNonce $outputRoot -AllowExisting} 'CHANGED_EXISTING_EVIDENCE_REJECTED'

    foreach($count in @(0,1,3)){
        foreach($kind in @('array','arraylist','list','serialized-array','serialized-list')){
            $rows=@();for($i=0;$i -lt $count;$i++){$rows+=@($produced.Files[$i])}
            $collection=$rows
            if($kind -cin @('arraylist','list','serialized-list')){
                if($kind -ceq 'arraylist'){$collection=New-Object Collections.ArrayList}else{$collection=New-Object 'Collections.Generic.List[object]'}
                foreach($row in $rows){$null=$collection.Add($row)}
            }
            $envelope=[pscustomobject]@{Nonce=$evidenceNonce;CoordinatorExited=$true;CoordinatorExitCode=1;Files=$collection}
            if($kind.StartsWith('serialized-',[StringComparison]::Ordinal)){
                $envelope=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($envelope,24))
                Check ($envelope.Files.GetType() -eq [Collections.ArrayList]) ('COLLECTION_TRANSPORT_TYPE_'+$kind+'_'+$count)
            }
            $caseRoot=Join-Path $evidenceBase ($kind+'-'+$count);[IO.Directory]::CreateDirectory($caseRoot)|Out-Null
            $saved=Save-CFA1HostEvidenceEnvelope $envelope $evidenceNonce $caseRoot
            Check (@([IO.Directory]::GetFiles($caseRoot)).Count -eq $count -and $saved.Count -eq $(if($count -eq 0){0}else{1})) ('BOUNDED_COLLECTION_ACCEPTED_'+$kind+'_'+$count)
        }
    }
    $queue=New-Object Collections.Queue;$queue.Enqueue($produced.Files[0])
    $typedList=New-Object 'Collections.Generic.List[string]';$typedList.Add('result.json')
    $tooMany=New-Object Collections.ArrayList
    for($i=0;$i -lt 12;$i++){$null=$tooMany.Add($produced.Files[0])}
    foreach($case in @(
        [pscustomobject]@{Name='NULL';Files=$null},
        [pscustomobject]@{Name='STRING';Files='result.json'},
        [pscustomobject]@{Name='DICTIONARY';Files=@{Name='result.json'}},
        [pscustomobject]@{Name='SCALAR';Files=42},
        [pscustomobject]@{Name='OBJECT';Files=$produced.Files[0]},
        [pscustomobject]@{Name='UNSAFE_ENUMERABLE';Files=$queue},
        [pscustomobject]@{Name='UNADMITTED_GENERIC_LIST';Files=$typedList},
        [pscustomobject]@{Name='MULTIDIMENSIONAL';Files=([Array]::CreateInstance([object],[int[]]@(1,1)))},
        [pscustomobject]@{Name='OVER_COUNT_BOUND';Files=$tooMany}
    )){
        $envelope=[pscustomobject]@{Nonce=$evidenceNonce;CoordinatorExited=$true;CoordinatorExitCode=1;Files=$case.Files}
        $caseRoot=Join-Path $evidenceBase $case.Name;[IO.Directory]::CreateDirectory($caseRoot)|Out-Null
        $caught=$null;try{Save-CFA1HostEvidenceEnvelope $envelope $evidenceNonce $caseRoot|Out-Null}catch{$caught=$_.Exception.Message}
        Check ($caught -ceq 'CFA1_HOST_EVIDENCE_ENVELOPE' -and @([IO.Directory]::GetFiles($caseRoot)).Count -eq 0) ('UNSAFE_COLLECTION_REJECTED_BEFORE_WRITE_'+$case.Name)
    }

    # Extract and execute the production cancellation ScriptBlock itself. The
    # no-operation proof requires the same held coordinator to be dead. If it
    # publishes an operation while being joined, watchdog settlement stays
    # false even when a later policy observation happens to be original.
    $tokens=$null;$parseErrors=$null
    $hostAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'wfp_lab\A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1'),[ref]$tokens,[ref]$parseErrors)
    $cancelAsts=@($hostAst.FindAll({param($node)
        $node -is [Management.Automation.Language.ScriptBlockAst] -and $null -ne $node.ParamBlock -and
        @($node.ParamBlock.Parameters).Count -eq 2 -and
        $node.ParamBlock.Parameters[0].Name.VariablePath.UserPath -ceq 'Root' -and
        $node.Extent.Text.Contains('cancel.request.json') -and $node.Extent.Text.Contains('native-completion.json')
    },$true))
    Check ($cancelAsts.Count -eq 1 -and @($parseErrors).Count -eq 0) 'EXACT_PRODUCTION_CANCELLATION_SCRIPT_FOUND'
    $cancelScript=$cancelAsts[0].GetScriptBlock()
    $cancelRoot=Join-Path $evidenceBase 'cancellation';[IO.Directory]::CreateDirectory($cancelRoot)|Out-Null
    $global:CFA1HostCoordinator=[pscustomobject]@{HasExited=$true}
    $cancelled=& $cancelScript $cancelRoot $evidenceNonce
    Check ($cancelled.CoordinatorCompletionVerified -and $cancelled.WatchdogCompletionVerified -and -not $cancelled.NativeCompletionVerified) 'DEAD_HELD_COORDINATOR_WITH_NO_OPERATION_SETTLES_ABSENT_WATCHDOG'
    $global:CFA1HostCoordinator=[pscustomobject]@{HasExited=$false;OperationPath=(Join-Path $cancelRoot 'watchdog-operation.json')}
    $global:CFA1HostCoordinator|Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
        param($Milliseconds)
        [IO.File]::WriteAllText($this.OperationPath,'{"LateWriter":true}')
        $this.HasExited=$true;return $true
    }
    $cancelled=& $cancelScript $cancelRoot $evidenceNonce
    Check ($cancelled.CoordinatorCompletionVerified -and -not $cancelled.WatchdogCompletionVerified) 'LATE_OPERATION_CANNOT_INHERIT_ABSENT_WATCHDOG_PROOF'
}finally{
    $env:LOCALAPPDATA=$previousLocalAppData
    if($null -ne $previousCoordinator){$global:CFA1HostCoordinator=$previousCoordinator.Value}else{Remove-Variable -Name CFA1HostCoordinator -Scope Global -ErrorAction SilentlyContinue}
    Remove-Item -LiteralPath $evidenceBase -Recurse -Force
}
Write-Host ('CFA1_HOST_PURE_CASES='+$script:cases)
Write-Host 'CFA1_HOST_VM_OR_POLICY_ACCESS=False'
