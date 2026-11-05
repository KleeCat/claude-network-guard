# Execute the complete production HOST entrypoint with inert local fixtures.
# Every Hyper-V/remoting/process boundary is replaced below. No remote
# ScriptBlock is executed, and no Guest script or native library is imported.
# Every fake remote output passes the actual Windows PowerShell PSSerializer.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'test_a750p0_tcp_tuple_audit_v1_fixtures.ps1')
. (Join-Path $PSScriptRoot 'wfp_lab\A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1')
$script:checks=0
$script:scenarios=0
$script:fixtureRoots=New-Object 'Collections.Generic.List[string]'
$script:acceptedRehearsalPath=$null
function Check {
    param([bool]$Condition,[string]$Label)
    if(-not $Condition){throw ('HOST_ACTION_ASSERT:'+ $script:scenario+':'+$Label)}
    $script:checks++
}
function Copy-FixtureObject {param($Value);return $Value|ConvertTo-Json -Depth 64 -Compress|ConvertFrom-CFA1Json}
function ConvertTo-FixtureRemoteOutput {
    param($Value)
    return [Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($Value,64))
}
function New-FixtureSnapshot {
    param([int]$Raw=0,[int]$Semantic=0,[int]$Effective=0)
    return [pscustomobject]@{ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030';ConnectionRaw=$Raw;
        ConnectionSemantic=$Semantic;PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030';PacketDropRaw=0;
        PacketDropSemantic=0;EffectiveRaw=$Effective;EffectiveSemantic=$Effective;
        UserSid='S-1-5-21-3004590264-1843702673-2202981626-1001';CapturedUtc='2026-11-05T00:00:00.0000000Z'}
}
function Write-FixtureJson {
    param([string]$Path,$Value)
    [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 64 -Compress),(New-Object Text.UTF8Encoding($false)))
}
function New-Fixture {
    param([string]$Scenario,[string]$Mode='RestoreRehearsal')
    $script:scenario=$Scenario
    $nonce=[guid]::NewGuid().ToString('N')
    $root='C:\CDKTemp\CNG-Diagnostic-Continuation-'+[guid]::NewGuid().ToString('N')
    $script:fixtureRoots.Add($root)
    $tag='tcp-tuple-audit-v1-'+$nonce
    $inputRoot=Join-Path $root ($tag+'-input')
    [IO.Directory]::CreateDirectory($inputRoot)|Out-Null
    $payload=New-Object 'Collections.Generic.List[object]'
    $frozen=New-TcpTupleTestDescriptor
    $receipt=New-TcpTupleTestReceipt $frozen
    $receiptRaw=[Text.Encoding]::UTF8.GetBytes(($receipt|ConvertTo-Json -Depth 32 -Compress))
    $frozen.StaticReceiptSha256=Get-CFA1HostSha256 $receiptRaw
    foreach($name in @('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1',
        'A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',
        'A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1','A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1','tcp-tuple-static-receipt.json')){
        $raw=$receiptRaw
        if($name -cne 'tcp-tuple-static-receipt.json'){$raw=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot ('wfp_lab/'+$name)))}
        [IO.File]::WriteAllBytes((Join-Path $inputRoot $name),$raw)
        $payload.Add([pscustomobject]@{Name=$name;Bytes=$raw.Length;Sha256=(Get-CFA1HostSha256 $raw)})
    }
    $operation=[pscustomobject]@{Schema='CNG_TCP_TUPLE_AUDIT_HOST_OPERATION_V1';Nonce=$nonce;Mode=$Mode;
        VmId='4fd64c9b-5e10-401a-a834-d3996200e315';ExpectedGuestSid='S-1-5-21-3004590264-1843702673-2202981626-1001';
        GuestStageRoot=('C:\Users\Kleecat\AppData\Local\CNG-TcpTuple-Audit-V1-'+$nonce);
        AutomaticRetry=$false;ProductionAuthorized=$false;Payload=@($payload.ToArray());TcpTupleV1=$frozen;
        RehearsalReceiptPath='';RehearsalReceiptSha256=''}
    if($Mode -ceq 'Execute'){
        # Use the actual production acceptance artifact from the first complete
        # mocked rehearsal. Its bytes/hash remain pinned throughout Execute.
        Check ($null -ne $script:acceptedRehearsalPath -and [IO.File]::Exists($script:acceptedRehearsalPath)) 'EXECUTE_REQUIRES_PRIOR_ACCEPTED_ENTRYPOINT_REHEARSAL'
        $prior=[IO.File]::ReadAllText($script:acceptedRehearsalPath)|ConvertFrom-CFA1Json
        $receiptPath=Join-Path $root ('tcp-tuple-audit-v1-'+$prior.Nonce+'-finished.json')
        [IO.File]::Copy($script:acceptedRehearsalPath,$receiptPath)
        $operation.RehearsalReceiptPath=$receiptPath
        $operation.RehearsalReceiptSha256=(Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash
    }
    $path=Join-Path $root ($tag+'-operation.json')
    Write-FixtureJson $path $operation
    $memory=[pscustomobject]@{Startup=4294967296L;Minimum=536870912L;Maximum=1099511627776L;
        DynamicMemoryEnabled=$false;Buffer=20;Priority=50}
    $script:fixture=[pscustomobject]@{Root=$root;Tag=$tag;OperationPath=$path;
        OperationHash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash;Operation=$operation;
        Before=(New-FixtureSnapshot);Memory=$memory;OriginalMemory=(Copy-FixtureObject $memory);
        VmState='Off';Order=(New-Object 'Collections.Generic.List[string]');Session=[pscustomobject]@{FixtureSession=$nonce};
        Request=$null;RequestHash=$null;ObserveCount=0;LaunchCount=0;StopCount=0;GuardCount=0;EvidenceTransportType=$null;PollWaitCount=0;
        Coordinator=[pscustomobject]@{Pid=4100;CreatedFileTime='134000000000000000';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'};
        Watchdog=[pscustomobject]@{Pid=4101;CreatedFileTime='134000000000000001';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}}
    return $script:fixture
}
function Get-FixtureArtifact {
    param([string]$Suffix)
    $path=Join-Path $script:fixture.Root ($script:fixture.Tag+'-'+$Suffix+'.json')
    Check ([IO.File]::Exists($path)) ('ARTIFACT_'+$Suffix)
    return [IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
}

# Explicitly shadow all production side-effect boundaries. An unexpected call
# fails the test instead of falling through to a local Hyper-V/native command.
function Add-Type {throw 'FORBIDDEN_REAL_ADD_TYPE'}
function Import-Module {throw 'FORBIDDEN_REAL_MODULE_IMPORT'}
function Start-Process {throw 'FORBIDDEN_REAL_PROCESS_START'}
function Start-Job {throw 'FORBIDDEN_REAL_JOB_START'}
function Invoke-Expression {throw 'FORBIDDEN_DYNAMIC_EXECUTION'}
function Get-WinEvent {throw 'FORBIDDEN_REAL_EVENT_QUERY'}
function Clear-EventLog {throw 'FORBIDDEN_REAL_LOG_MUTATION'}
function Get-Credential {throw 'FORBIDDEN_REAL_CREDENTIAL_PROMPT'}
function Set-CFA1ConnectionPolicy {throw 'FORBIDDEN_REAL_AUDIT_WRITE'}
function Get-CFA1PolicySnapshot {throw 'FORBIDDEN_REAL_AUDIT_QUERY'}
function Get-CimInstance {
    [CmdletBinding()]param([Parameter(Position=0)][string]$ClassName)
    Check ($ClassName -ceq 'Win32_OperatingSystem') 'ONLY_OS_MEMORY_QUERY'
    return [pscustomobject]@{FreePhysicalMemory=8388608L}
}
function Get-VM {
    [CmdletBinding()]param([guid]$Id,[string]$Name)
    if($PSBoundParameters.ContainsKey('Name')){
        Check ($Name -ceq 'CNG-WFP-Lab') 'EXACT_OLD_VM_NAME'
        return [pscustomobject]@{Id='00000000-0000-0000-0000-000000000001';Name=$Name;State='Off'}
    }
    Check ([string]$Id -ceq $script:fixture.Operation.VmId) 'EXACT_VM_ID'
    $script:fixture.GuardCount++
    return [pscustomobject]@{Id=$Id;Name='CNG-A7-Disposable-Offline-20261028';State=$script:fixture.VmState}
}
function Get-VMHardDiskDrive {
    [CmdletBinding()]param($VM)
    Check ($VM.Name -ceq 'CNG-A7-Disposable-Offline-20261028') 'DISK_EXACT_VM'
    return [pscustomobject]@{Path='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'}
}
function Get-VMNetworkAdapter {
    [CmdletBinding()]param($VM)
    if($script:scenario -ceq 'isolation-connected' -and $VM.Name -ceq 'CNG-A7-Disposable-Offline-20261028'){
        return [pscustomobject]@{SwitchName='FORBIDDEN_FIXTURE_NETWORK'}
    }
    return @()
}
function Get-VMDvdDrive {[CmdletBinding()]param($VM);return [pscustomobject]@{Path=''}}
function Get-VMSnapshot {
    [CmdletBinding()]param($VM)
    if($VM.Name -ceq 'CNG-WFP-Lab'){return [pscustomobject]@{Id='ab477f2d-9128-49e1-925b-4986a78e5d5b';Name='old-inert-checkpoint'}}
    return [pscustomobject]@{Id='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f';Name='A7-Clean-Win11-Offline-Baseline'}
}
function Get-VMMemory {
    [CmdletBinding()]param($VM)
    $script:fixture.Order.Add('get-memory')
    $value=Copy-FixtureObject $script:fixture.Memory
    if($script:scenario.StartsWith('memory-readback-',[StringComparison]::Ordinal) -and $script:fixture.Order.Contains('off')){
        $field=$script:scenario.Substring('memory-readback-'.Length)
        if($field -ceq 'DynamicMemoryEnabled'){$value.$field=$true}else{$value.$field++}
    }
    return $value
}
function Set-VMMemory {
    [CmdletBinding()]param($VM,[long]$StartupBytes)
    Check ($script:fixture.VmState -ceq 'Off') 'MEMORY_ONLY_WHILE_OFF'
    $script:fixture.Order.Add('set-memory-'+$StartupBytes)
    $script:fixture.Memory.Startup=$StartupBytes
    if($StartupBytes -eq 2147483648L -and $script:scenario -ceq 'set-memory-partial'){
        throw 'FIXTURE_SET_MEMORY_AFTER_CHANGE'
    }
}
function Start-VM {
    [CmdletBinding()]param($VM,[switch]$Confirm)
    Check ($script:fixture.VmState -ceq 'Off') 'START_FROM_OFF'
    $script:fixture.Order.Add('start')
    $script:fixture.VmState='Running'
    if($script:scenario -ceq 'start-partial'){throw 'FIXTURE_START_AFTER_RUNNING'}
}
function Wait-VM {[CmdletBinding()]param($VM,[string]$For,[int]$Timeout);$script:fixture.Order.Add('heartbeat')}
function Start-Sleep {
    [CmdletBinding()]param([int]$Seconds,[int]$Milliseconds)
    $script:fixture.Order.Add('mock-sleep')
    Check ($Seconds -eq 30 -or $Milliseconds -eq 250) 'KNOWN_SOFTWARE_WAIT_ONLY'
    if($Milliseconds -eq 250){$script:fixture.PollWaitCount++}
}
function New-PSSession {
    [CmdletBinding()]param([guid]$VMId,[PSCredential]$Credential)
    Check ([string]$VMId -ceq $script:fixture.Operation.VmId) 'SESSION_EXACT_VM'
    Check ($Credential.UserName -ceq 'INERT_TEST_CREDENTIAL') 'MOCK_CREDENTIAL_ONLY'
    $script:fixture.Order.Add('session')
    return $script:fixture.Session
}
function Remove-PSSession {[CmdletBinding()]param($Session);$script:fixture.Order.Add('remove-session')}
function Stop-VM {
    [CmdletBinding()]param($VM,[switch]$AsJob,[switch]$Confirm,[switch]$TurnOff,[switch]$Force)
    $script:fixture.Order.Add('off')
    $script:fixture.StopCount++
    Check ($script:fixture.VmState -ceq 'Running') 'STOP_ONLY_RUNNING'
    if($script:fixture.LaunchCount -gt 0){
        Check ($script:fixture.Order.Contains('restore') -and $script:fixture.Order.Contains('query-final')) 'NARROW_RESTORE_AND_INDEPENDENT_QUERY_BEFORE_OFF'
        $persist=Get-FixtureArtifact 'recovery-before-off'
        Check ($persist.RestoreAttempted -eq $true) 'RECOVERY_PERSISTED_BEFORE_OFF'
    }
    if($script:scenario -ceq 'normal-off-fails' -and -not $TurnOff){throw 'FIXTURE_GRACEFUL_OFF'}
    $script:fixture.VmState='Off'
    if($AsJob){return [pscustomobject]@{State='Completed';FixtureJob=$true}}
}
function Wait-Job {
    [CmdletBinding()]param($Job,[int]$Timeout)
    if(@($Job.PSObject.Properties.Name) -ccontains 'FixtureRemote'){
        Check ($Timeout -cin @(5,20,30)) 'BOUND_REMOTE_CALL'
        if($Job.Timeout){return $null}
    }else{Check ($Timeout -eq 45) 'BOUND_VM_SHUTDOWN'}
    return $Job
}
function Receive-Job {
    [CmdletBinding()]param($Job)
    Check ($Job.FixtureRemote -eq $true) 'RECEIVE_ONLY_FAKE_REMOTE'
    if($null -ne $Job.Failure){throw $Job.Failure}
    return $Job.Output
}
function Remove-Job {
    [CmdletBinding()]param($Job,[switch]$Force)
    $script:fixture.Order.Add('remove-job')
    if(@($Job.PSObject.Properties.Name) -ccontains 'RemovalFailure' -and $Job.RemovalFailure){throw 'FIXTURE_REMOTE_JOB_REMOVAL'}
}
function Stop-Job {[CmdletBinding()]param($Job);$Job.State='Stopped';$script:fixture.Order.Add('stop-job')}

function New-FixtureGuestResult {
    param([string]$OperationHash,[bool]$Execute)
    return [pscustomobject]@{Schema='CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1';Nonce=$script:fixture.Operation.Nonce;
        Mode=$script:fixture.Operation.Mode;Before=$script:fixture.Before;EnabledSnapshot=(New-FixtureSnapshot 2 2 2);
        FinalSnapshot=$(if($Execute){New-FixtureSnapshot 4 0}else{$null});OperationSha256=$OperationHash;
        WatchdogPrepared=$true;WatchdogEnabled=$true;WatchdogFinished=$null;AuditPolicyChangedByLease=$true;
        AuditPolicyMutationMayHaveHappened=$true;NativeAttempted=$Execute;
        NativeCompletion=$(if($Execute){'Verified'}else{'Unverified'});
        Native=$(if($Execute){[pscustomobject]@{Command=[pscustomobject]@{ContainmentVerified=$true};AuditPolicyChanged=$false;PrimaryError=$null;CleanupErrors=@()}}else{$null});
        NativeRunner=$(if($Execute){[pscustomobject]@{Started=$true;TimedOut=$false;ContainmentVerified=$true;WatchdogOutsideJobBeforeResume=$true;
            WatchdogOutsideJobAfterEmpty=$true;WatchdogIdentityHeld=$true;PrimaryError=$null;CleanupErrors=@()}}else{$null});
        ActiveWindow=$(if($Execute){[pscustomobject]@{StartFileTime='134000000000000100';EndFileTime='134000000000000200';Source='TcpTupleV1NativeActiveFILETIME'}}else{$null});
        Security5157=$(if($Execute){[pscustomobject]@{Complete=$true}}else{$null});
        PolicyRestored=$Execute;PacketDropUnchanged=$Execute;Success=$Execute;
        Classification=$(if($Execute){'DIAGNOSTIC_COMPLETE_REQUIRES_OFFLINE_CORRELATION'}else{'REHEARSAL_INTENTIONAL_COORDINATOR_EXIT'});
        PrimaryError=$null;CleanupErrors=@();FallbackRestore=$null;CancellationRequested=$false;
        ProcessIdentityProved=$false;HardDeadlineProved=$false;ProductionAuthorized=$false;AutomaticRetryCount=0}
}
function New-FixtureEvidence {
    $f=$script:fixture;$r=$f.Request;$execute=($f.Operation.Mode -ceq 'Execute')
    $op=[pscustomobject]@{Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$r.Nonce;
        Mode=$(if($execute){'Traffic'}else{'Rehearsal'});ParentPid=$f.Coordinator.Pid;
        ParentCreatedFileTime=$f.Coordinator.CreatedFileTime;ParentImagePath=$f.Coordinator.ImagePath;
        StageRoot=$f.Operation.GuestStageRoot;Before=$f.Before;LeaseSemantic=2;LeaseMs=$(if($execute){240000}else{5000});
        NativeLibrarySha256=$r.NativeLibrarySha256;WatchdogSha256=$r.WatchdogSha256;
        GuestScriptSha256=$r.GuestScriptSha256;RunnerSha256=$r.RunnerSha256;ExpectedGuestSid=$r.ExpectedGuestSid}
    # Operation faults are rehashed: tests prove semantic/source/parent binding,
    # rather than relying only on the enclosing evidence hash check.
    switch -Exact ($script:scenario){
        'operation-parent' {$op.ParentPid++}
        'operation-parent-created' {$op.ParentCreatedFileTime='134000000000000002'}
        'operation-parent-image' {$op.ParentImagePath='C:\Windows\inert-other-shell.exe'}
        'image-path-case-only' {$op.ParentImagePath=$op.ParentImagePath.ToUpperInvariant();$f.Watchdog.ImagePath=$f.Watchdog.ImagePath.ToLowerInvariant()}
        'watchdog-image-different' {$f.Watchdog.ImagePath='C:\Windows\inert-other-shell.exe'}
        'operation-source' {$op.WatchdogSha256='A'*64}
        'operation-before' {$op.Before=New-FixtureSnapshot 1 1 1}
        'operation-before-time-null' {$op.Before=Copy-FixtureObject $f.Before;$op.Before.CapturedUtc=$null}
        'operation-before-time-number' {$op.Before=Copy-FixtureObject $f.Before;$op.Before.CapturedUtc=42}
        'operation-before-time-offset' {$op.Before=Copy-FixtureObject $f.Before;$op.Before.CapturedUtc='2026-11-05T00:00:00.0000000+00:00'}
        'operation-before-time-precision' {$op.Before=Copy-FixtureObject $f.Before;$op.Before.CapturedUtc='2026-11-05T00:00:00Z'}
        'operation-stage' {$op.StageRoot+='-wrong'}
        'operation-lease' {$op.LeaseMs=5001}
        'operation-mode' {$op.Mode='Traffic'}
    }
    $opRaw=[Text.Encoding]::UTF8.GetBytes(($op|ConvertTo-Json -Depth 64 -Compress));$opHash=Get-CFA1HostSha256 $opRaw
    $prepared=[pscustomobject]@{Schema='CNG_CFA1_WATCHDOG_PREPARED_V1';Nonce=$r.Nonce;OperationSha256=$opHash;
        WatchdogIdentity=$f.Watchdog;Prepared=$true;Before=$f.Before;LeaseSemantic=2;LeaseMs=$op.LeaseMs}
    $mutation=[pscustomobject]@{Schema='CNG_CFA1_WATCHDOG_MUTATION_V1';Nonce=$r.Nonce;OperationSha256=$opHash;
        WatchdogIdentity=$f.Watchdog;MutationMayHaveHappened=$true;LeaseSemantic=2}
    $enabled=[pscustomobject]@{Schema='CNG_CFA1_WATCHDOG_ENABLED_V1';Nonce=$r.Nonce;OperationSha256=$opHash;
        WatchdogIdentity=$f.Watchdog;Enabled=$true;Changed=$true;MutationMayHaveHappened=$true;Snapshot=(New-FixtureSnapshot 2 2 2)}
    $coordinatorEnabled=[pscustomobject]@{Schema='CNG_CFA1_COORDINATOR_ENABLED_V1';Nonce=$r.Nonce;OperationSha256=$opHash;Snapshot=(New-FixtureSnapshot 2 2 2)}
    $finished=[pscustomobject]@{Schema='CNG_CFA1_WATCHDOG_FINISHED_V1';Nonce=$r.Nonce;OperationSha256=$opHash;
        WatchdogIdentity=$f.Watchdog;Success=$execute;PolicyRestored=$true;PacketDropUnchanged=$true;
        Reason=$(if($execute){'NormalStop'}else{'ParentExited'});PrimaryError=$(if($execute){$null}else{'CFA1_PARENTEXITED'});
        CleanupErrors=@();FinalSnapshot=(New-FixtureSnapshot 4 0);NativeCompletion=$(if($execute){'Verified'}else{'Unverified'});
        Prepared=$true;Enabled=$true;Changed=$true;MutationMayHaveHappened=$true;RehearsalRestorationVerified=(-not $execute);
        UniversalProcessSurvivalProven=$false;OsHardDeadlineProven=$false;ProductionReady=$false}
    $result=New-FixtureGuestResult $opHash $execute
    $result.WatchdogFinished=$(if($execute){$finished}else{$null})
    $native=[pscustomobject]@{Schema='CNG_CFA1_NATIVE_COMPLETION_V1';Nonce=$r.Nonce;OperationSha256=$opHash;
        NativeAttempted=$true;NativeCompletion='Verified';ContainmentVerified=$true;
        WatchdogOutsideJobBeforeResume=$true;WatchdogOutsideJobAfterEmpty=$true;
        RunnerResult=$result.NativeRunner;PrimaryError=$null;CleanupErrors=@()}
    $files=[ordered]@{'watchdog-operation.json'=$op;'watchdog-prepared.json'=$prepared;'watchdog-mutation.json'=$mutation;
        'watchdog-enabled.json'=$enabled;'coordinator-enabled.json'=$coordinatorEnabled;'watchdog-finished.json'=$finished}
    if($execute){$files['native-completion.json']=$native;$files['result.json']=$result}else{$files['rehearsal-exit.json']=$result}
    $exitCode=$(if($execute){0}else{73})
    switch -Exact ($script:scenario){
        'exit-zero' {$exitCode=0}
        'exit-string' {$exitCode='73'}
        'exit-other' {$exitCode=74}
        'watchdog-reason' {$finished.Reason='NormalStop'}
        'watchdog-primary' {$finished.PrimaryError='OTHER_PARENT_FAILURE'}
        'watchdog-cleanup' {$finished.CleanupErrors=@('FIXTURE_WATCHDOG_CLEANUP')}
        'watchdog-rehearsal-false' {$finished.RehearsalRestorationVerified=$false}
        'watchdog-restored-string' {$finished.PolicyRestored='true'}
        'watchdog-final-drift' {$finished.FinalSnapshot=New-FixtureSnapshot 2 2 2}
        'watchdog-identity' {$finished.WatchdogIdentity=Copy-FixtureObject $f.Watchdog;$finished.WatchdogIdentity.Pid++}
        'enabled-no-effective' {$enabled.Snapshot=New-FixtureSnapshot 2 2 0}
        'coordinator-enabled-no-effective' {$coordinatorEnabled.Snapshot=New-FixtureSnapshot 2 2 0}
        'enabled-changed-string' {$enabled.Changed='true'}
        'receipt-nonce' {$enabled.Nonce='e'*32}
        'receipt-operation-hash' {$enabled.OperationSha256='A'*64}
        'missing-prepared' {$files.Remove('watchdog-prepared.json')}
        'missing-enabled' {$files.Remove('watchdog-enabled.json')}
        'missing-final' {$files.Remove('watchdog-finished.json')}
        'missing-rehearsal' {$files.Remove('rehearsal-exit.json')}
        'rehearsal-native-attempted' {$result.NativeAttempted=$true}
        'rehearsal-native-object' {$result.Native=[pscustomobject]@{Inert=$true}}
        'rehearsal-wrong-schema' {$result.Schema='OTHER_SCHEMA'}
        'rehearsal-wrong-classification' {$result.Classification='DIAGNOSTIC_COMPLETE_REQUIRES_OFFLINE_CORRELATION'}
        'unexpected-native' {$files['native-completion.json']=$native}
        'unexpected-result' {$files['result.json']=$result}
        'execute-exit-other' {$exitCode=73}
        'execute-native-incomplete' {$result.NativeCompletion='Unverified';$native.NativeCompletion='Unverified'}
        'execute-native-errors' {$native.PrimaryError='FIXTURE_NATIVE_PRIMARY'}
    }
    if($script:scenario.StartsWith('early-',[StringComparison]::Ordinal)){
        # Actual019 failed before StartWatchdog could publish its operation.
        # Preserve the same three exported files and Guest failure shape.
        $result.OperationSha256=$null;$result.WatchdogPrepared=$false;$result.WatchdogEnabled=$false
        $result.NativeAttempted=$false;$result.Success=$false;$result.Classification='FAILED_CLOSED'
        $result.PrimaryError='FIXTURE_OPENHELD_PROCESS_CREATION_MISMATCH'
        $files=[ordered]@{'result.json'=$result;'coordinator.stdout.txt'='';'coordinator.stderr.txt'=''}
        $exitCode=1
        switch -Exact ($script:scenario){
            'early-wrong-nonce' {$result.Nonce='e'*32}
            'early-wrong-mode' {$result.Mode='Execute'}
            'early-wrong-schema' {$result.Schema='OTHER_SCHEMA'}
            'early-wrong-classification' {$result.Classification='NOT_STARTED'}
            'early-success' {$result.Success=$true}
            'early-success-string' {$result.Success='false'}
            'early-empty-primary' {$result.PrimaryError=''}
            'early-long-primary' {$result.PrimaryError='X'*513}
            'early-scalar-primary' {$result.PrimaryError=42}
        }
    }
    $rows=New-Object 'Collections.Generic.List[object]'
    foreach($name in $files.Keys){
        $content=$files[$name]|ConvertTo-Json -Depth 64 -Compress
        if($name.EndsWith('.txt',[StringComparison]::Ordinal)){$content=$files[$name]}
        $raw=[Text.Encoding]::UTF8.GetBytes($content)
        $rows.Add([pscustomobject]@{Name=$name;Bytes=$raw.Length;Sha256=(Get-CFA1HostSha256 $raw);ContentBase64=[Convert]::ToBase64String($raw)})
    }
    if($script:scenario -ceq 'evidence-hash'){$rows[0].Sha256='B'*64}
    if($script:scenario -ceq 'evidence-size'){$rows[0].Bytes++}
    if($script:scenario -ceq 'evidence-duplicate'){$rows.Add($rows[0])}
    if($script:scenario -ceq 'evidence-name'){$rows[0].Name='..\owned-escape.json'}
    if($script:scenario -ceq 'evidence-bytes-string'){$rows[0].Bytes=[string]$rows[0].Bytes}
    $envelope=[pscustomobject]@{Nonce=$r.Nonce;Files=@($rows.ToArray());CoordinatorExited=$true;CoordinatorExitCode=$exitCode}
    if($script:scenario -ceq 'transport-list'){$envelope.Files=$rows}
    if($script:scenario -ceq 'transport-arraylist'){$envelope.Files=New-Object Collections.ArrayList;$envelope.Files.AddRange($rows.ToArray())}
    if($script:scenario -ceq 'envelope-nonce'){$envelope.Nonce='e'*32}
    if($script:scenario -ceq 'envelope-exited-string'){$envelope.CoordinatorExited='true'}
    return $envelope
}
function Invoke-FixtureRemote {
    [CmdletBinding()]param($Session,[scriptblock]$ScriptBlock,[object[]]$ArgumentList)
    Check ([object]::ReferenceEquals($Session,$script:fixture.Session)) 'ONLY_FAKE_SESSION'
    $text=$ScriptBlock.ToString();$f=$script:fixture
    # Deliberately never invoke $ScriptBlock: even inert payload scripts are not
    # dot sourced. Unknown protocol shapes fail rather than fall through.
    if($text.Contains('CFA1_UPLOAD_EXACT_GUEST')){
        $f.Order.Add('upload')
        Check ($ArgumentList[0] -ceq $f.Operation.GuestStageRoot -and $ArgumentList[1] -ceq $f.Operation.Nonce) 'UPLOAD_BOUND_TO_OPERATION'
        Check (@($ArgumentList[2]).Count -eq 7) 'UPLOAD_EXACT_SEVEN_INERT_FILES'
        if($script:scenario -ceq 'upload-fails'){throw 'FIXTURE_UPLOAD'}
        return
    }
    if($text.Contains('CFA1_GUEST_RECOVERY_ARGUMENTS')){
        Check ($ArgumentList[0] -ceq $f.Operation.GuestStageRoot -and $ArgumentList[1] -ceq $f.Operation.Nonce -and
            $ArgumentList[2] -ceq $f.Operation.Payload[0].Sha256 -and $ArgumentList[3] -ceq $f.Operation.ExpectedGuestSid) 'POLICY_REMOTE_PINNED_IDENTITY'
        if($ArgumentList[4] -ceq 'Restore'){
            $f.Order.Add('restore')
            Check ($ArgumentList[5] -ceq $f.RequestHash) 'RECOVERY_SAME_PRELAUNCH_REQUEST_HASH'
            $recoveryBefore=$ArgumentList[6]|ConvertFrom-CFA1Json
            Check ($recoveryBefore.ConnectionRaw -eq $f.Before.ConnectionRaw -and $recoveryBefore.UserSid -ceq $f.Before.UserSid) 'RECOVERY_EXPORTED_BEFORE'
            if($script:scenario -cin @('restore-throws','primary-and-cleanup')){throw 'FIXTURE_RESTORE_FAILURE'}
            return [pscustomobject]@{PolicyRestored=$true;Success=$true;PrimaryError=$null;CleanupErrors=@()}
        }
        Check ($ArgumentList[4] -ceq 'Observe') 'ONLY_OBSERVE_OR_NARROW_RESTORE'
        $f.ObserveCount++
        if($f.ObserveCount -eq 1){
            $f.Order.Add('observe-before')
            if($script:scenario -ceq 'observe-throws'){throw 'FIXTURE_GUEST_GUARD_FAILURE'}
            $snapshot=Copy-FixtureObject $f.Before
            # Exercise production transport metadata removal before hashing.
            $snapshot|Add-Member -NotePropertyName PSComputerName -NotePropertyValue 'FAKE_GUEST'
            if($script:scenario -ceq 'observe-invalid'){$snapshot.EffectiveSemantic=$false}
            return $snapshot
        }
        $f.Order.Add('query-final')
        if($script:scenario -cin @('query-throws','primary-and-cleanup')){throw 'FIXTURE_FINAL_QUERY_FAILURE'}
        if($script:scenario -ceq 'query-drift'){return New-FixtureSnapshot 2 2 2}
        return New-FixtureSnapshot 4 0
    }
    if($text.Contains('CFA1_LAUNCH_REQUEST_HASH')){
        $f.Order.Add('launch');$f.LaunchCount++
        $raw=[Convert]::FromBase64String($ArgumentList[3]);$f.Request=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-CFA1Json
        $f.RequestHash=$ArgumentList[4]
        Check ((Get-CFA1HostSha256 $raw) -ceq $f.RequestHash) 'LAUNCH_REQUEST_REAL_SHA256'
        $savedBefore=Get-FixtureArtifact 'policy-before';$savedRequest=Get-FixtureArtifact 'request'
        Check ($savedBefore.ConnectionRaw -eq $f.Before.ConnectionRaw -and $savedRequest.ExpectedBefore.UserSid -ceq $f.Before.UserSid) 'BEFORE_EXPORTED_AND_REQUEST_WRITTEN_BEFORE_LAUNCH'
        Check (@($savedRequest.ExpectedBefore.PSObject.Properties).Count -eq 10) 'TRANSPORT_METADATA_NOT_HASHED_IN_REQUEST'
        Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $f.Root ($f.Tag+'-request.json')))) -ceq $ArgumentList[3]) 'LAUNCH_USES_IDENTICAL_PERSISTED_BYTES'
        if($script:scenario -ceq 'launch-throws'){throw 'FIXTURE_LAUNCH_AFTER_REQUEST'}
        return $f.Coordinator
    }
    if($text.Contains('CFA1_EVIDENCE_STAGE')){
        $f.Order.Add('evidence')
        if($script:scenario -ceq 'evidence-throws'){throw 'FIXTURE_EVIDENCE_FAILURE'}
        return New-FixtureEvidence
    }
    if($text.Contains('WatchdogFinished=') -and $text.Contains('CoordinatorExited=')){
        $f.Order.Add('status')
        if($script:scenario -cin @('status-throws','primary-and-cleanup','remote-primary-and-cleanup','cancel-throws','cancel-unknown')){throw 'FIXTURE_STATUS_FAILURE'}
        return [pscustomobject]@{CoordinatorExited=$true;WatchdogFinished=(-not $script:scenario.StartsWith('early-',[StringComparison]::Ordinal));
            ResultWritten=$script:scenario.StartsWith('early-',[StringComparison]::Ordinal)}
    }
    if($text.Contains('cancel.request.json') -and $text.Contains('native-completion.json')){
        $f.Order.Add('cancel')
        if($script:scenario -ceq 'cancel-throws'){throw 'FIXTURE_CANCEL_FAILURE'}
        return [pscustomobject]@{NativeCompletionVerified=($script:scenario -cne 'cancel-unknown');
            CoordinatorCompletionVerified=($script:scenario -cne 'coordinator-cancel-unknown');
            WatchdogCompletionVerified=($script:scenario -cnotin @('watchdog-cancel-unknown','early-late-watchdog'))}
    }
    throw 'FORBIDDEN_UNRECOGNIZED_REMOTE_SCRIPTBLOCK'
}
function Invoke-Command {
    [CmdletBinding()]param($Session,[scriptblock]$ScriptBlock,[object[]]$ArgumentList,[switch]$AsJob)
    Check ([bool]$AsJob) 'ALL_REMOTE_COMMANDS_USE_BOUNDED_JOBS'
    $output=$null;$failure=$null
    try{
        $output=Invoke-FixtureRemote -Session $Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
        $output=ConvertTo-FixtureRemoteOutput $output
        if($ScriptBlock.ToString().Contains('CFA1_EVIDENCE_STAGE')){
            Check ($output.Files.GetType() -eq [Collections.ArrayList]) 'ACTUAL_PSSERIALIZER_ARRAY_PROPERTY_BECOMES_ARRAYLIST'
            $script:fixture.EvidenceTransportType=$output.Files.GetType().FullName
        }
    }
    catch{$failure=[string]$_.Exception.Message;if(-not $failure.StartsWith('FIXTURE_',[StringComparison]::Ordinal)){$failure+=' STACK '+$_.ScriptStackTrace}}
    $timeout=($script:scenario -cin @('rehearsal-preenable-timeout','coordinator-cancel-unknown','watchdog-cancel-unknown') -and
        $ScriptBlock.ToString().Contains('WatchdogFinished=') -and $ScriptBlock.ToString().Contains('CoordinatorExited='))
    return [pscustomobject]@{State=$(if($timeout){'Running'}else{'Completed'});FixtureRemote=$true;
        Output=$output;Failure=$failure;Timeout=$timeout;
        RemovalFailure=($script:scenario -ceq 'remote-primary-and-cleanup' -and $ScriptBlock.ToString().Contains('WatchdogFinished='))}
}

$credential=New-Object Management.Automation.PSCredential('INERT_TEST_CREDENTIAL',
    (ConvertTo-SecureString 'INERT_FIXTURE_NOT_A_SECRET' -AsPlainText -Force))
try{
    foreach($case in @('normal-rehearsal','normal-execute','transport-list','transport-arraylist','image-path-case-only','watchdog-image-different',
        'early-failure','early-late-watchdog','early-wrong-nonce','early-wrong-mode','early-wrong-schema','early-wrong-classification',
        'early-success','early-success-string','early-empty-primary','early-long-primary','early-scalar-primary',
        'isolation-connected','upload-fails','observe-throws','observe-invalid',
        'set-memory-partial','start-partial','launch-throws','status-throws','evidence-throws','restore-throws','query-throws','query-drift',
        'primary-and-cleanup','remote-primary-and-cleanup','normal-off-fails','exit-zero','exit-string','exit-other','watchdog-reason','watchdog-primary',
        'watchdog-cleanup','watchdog-rehearsal-false','watchdog-restored-string','watchdog-final-drift','watchdog-identity',
        'enabled-no-effective','coordinator-enabled-no-effective','enabled-changed-string','receipt-nonce','receipt-operation-hash',
        'missing-prepared','missing-enabled','missing-final','missing-rehearsal','rehearsal-native-attempted','rehearsal-native-object',
        'rehearsal-wrong-schema','rehearsal-wrong-classification','unexpected-native','unexpected-result','operation-parent',
        'operation-parent-created','operation-parent-image','operation-source','operation-before','operation-stage','operation-lease',
        'operation-before-time-null','operation-before-time-number','operation-before-time-offset','operation-before-time-precision',
        'operation-mode','evidence-hash','evidence-size','evidence-duplicate','evidence-name','evidence-bytes-string','envelope-nonce',
        'envelope-exited-string','execute-exit-other','execute-native-incomplete',
        'execute-native-errors','cancel-throws','cancel-unknown','rehearsal-preenable-timeout','coordinator-cancel-unknown','watchdog-cancel-unknown','memory-readback-Startup','memory-readback-Minimum',
        'memory-readback-Maximum','memory-readback-DynamicMemoryEnabled','memory-readback-Buffer','memory-readback-Priority')){
        $mode='RestoreRehearsal'
        if($case -ceq 'normal-execute' -or $case.StartsWith('execute-',[StringComparison]::Ordinal) -or $case.StartsWith('cancel-',[StringComparison]::Ordinal)){$mode='Execute'}
        $f=New-Fixture $case $mode
        $threw=$false;$result=$null
        try{$result=Invoke-CFA1HostAction -Credential $credential -ControlRoot $f.Root -OperationPath $f.OperationPath -ExpectedOperationSha256 $f.OperationHash}
        catch{$threw=$true;Check ($_.Exception.Message -ceq 'CFA1_HOST_OPERATION_REQUIRES_REVIEW') 'EXPECTED_CLOSED_FAILURE'}
        $finished=Get-FixtureArtifact 'finished'
        $finishedJson=$finished|ConvertTo-Json -Depth 32 -Compress
        Check ($finishedJson -cnotmatch 'HOST_ACTION_ASSERT|FORBIDDEN_') ('FIXTURE_BOUNDARIES_NOT_SWALLOWED '+$finishedJson)
        $expectedSuccess=($case -cin @('normal-rehearsal','normal-execute','transport-list','transport-arraylist','image-path-case-only'))
        Check ($threw -ne $expectedSuccess) ('ENTRYPOINT_SUCCESS_OR_FAILURE '+($finished|ConvertTo-Json -Depth 16 -Compress))
        if($case.StartsWith('operation-before-time-',[StringComparison]::Ordinal)){
            Check ($finished.PrimaryError -ceq 'CFA1_HOST_SNAPSHOT_TIME') 'SERIALIZED_EVIDENCE_TIME_REJECTED_BY_STRICT_VALIDATOR'
        }
        if($case.StartsWith('early-',[StringComparison]::Ordinal)){
            Check (@($f.Order|Where-Object {$_ -ceq 'status'}).Count -eq 1 -and $f.PollWaitCount -eq 0) 'EARLY_COORDINATOR_FAILURE_DOES_NOT_WAIT_FOR_ABSENT_WATCHDOG'
            Check ($f.Order.IndexOf('evidence') -gt $f.Order.IndexOf('status') -and $f.Order.IndexOf('evidence') -lt $f.Order.IndexOf('cancel')) 'EARLY_FAILURE_EXPORTED_BEFORE_RECOVERY'
            $exported=Get-FixtureArtifact 'guest-result'
            Check ($exported.PrimaryError -ceq $(if($case -ceq 'early-empty-primary'){''}elseif($case -ceq 'early-long-primary'){'X'*513}elseif($case -ceq 'early-scalar-primary'){42}else{'FIXTURE_OPENHELD_PROCESS_CREATION_MISMATCH'})) 'EARLY_GUEST_RESULT_EXPORTED_UNCHANGED'
            $evidenceRoot=Join-Path $f.Root ($f.Tag+'-evidence')
            Check (@([IO.Directory]::GetFiles($evidenceRoot)).Count -eq 3 -and [IO.File]::Exists((Join-Path $evidenceRoot 'result.json'))) 'EARLY_ALL_THREE_FILES_PERSISTED'
            Check ($finished.Recovery.RecoveryPersisted -and $f.EvidenceTransportType -ceq 'System.Collections.ArrayList') 'EARLY_DESERIALIZED_EVIDENCE_DOES_NOT_BREAK_RECOVERY_PERSISTENCE'
            if($case -cin @('early-failure','early-late-watchdog')){
                Check ($finished.PrimaryError -ceq 'FIXTURE_OPENHELD_PROCESS_CREATION_MISMATCH') 'REAL_GUEST_PRIMARY_RETAINED'
            }else{Check ($finished.PrimaryError -ceq 'CFA1_HOST_EARLY_GUEST_FAILURE_BINDING') 'MALFORMED_EARLY_RESULT_REJECTED'}
            if($case -ceq 'early-failure'){
                Check ($finished.Recovery.PolicyRestored -and $finished.Recovery.WatchdogCompletionVerified -and -not $finished.Recovery.Success) 'EARLY_FAILURE_RESTORATION_RECORDED_WITH_FAILED_OPERATION'
            }
            if($case -ceq 'early-late-watchdog'){
                Check ($finished.Recovery.PolicyObservedOriginal -and -not $finished.Recovery.PolicyRestored -and
                    -not $finished.Recovery.WatchdogCompletionVerified -and $finished.EmergencyVmOff) 'LATE_WATCHDOG_PREVENTS_RESTORED_CLAIM'
            }
        }
        Check (-not $finished.ProductionAuthorized -and -not $finished.HardDeadlineProved -and
            -not $finished.HostImagesExecuted -and -not $finished.HostAuditChanged -and -not $finished.AutomaticRetry) 'BROAD_PROOFS_FALSE'
        if($expectedSuccess){
            Check ($f.Request.ExpectedBefore.CapturedUtc -is [string] -and $f.Request.ExpectedBefore.CapturedUtc -ceq $f.Before.CapturedUtc -and
                $finished.Recovery.IndependentFinalSnapshot.CapturedUtc -is [string] -and
                $finished.Recovery.IndependentFinalSnapshot.CapturedUtc -ceq $f.Before.CapturedUtc) 'REQUEST_AND_SAVED_RECOVERY_PRESERVE_UTC_TEXT'
            Check ($null -ne $result -and $finished.Recovery.Success -and $finished.Recovery.PolicyRestored) 'ACTUAL_ENTRYPOINT_ACCEPTED_RESTORED'
            Check ($finished.RehearsalAccepted -eq ($mode -ceq 'RestoreRehearsal')) 'REHEARSAL_ACCEPTANCE_EXPLICIT'
            Check ($f.LaunchCount -eq 1 -and $f.GuardCount -ge 6) 'SINGLE_LAUNCH_AND_REAL_GUARDS_USED'
            if($case -ceq 'normal-rehearsal'){$script:acceptedRehearsalPath=Join-Path $f.Root ($f.Tag+'-finished.json')}
        }else{
            Check (-not $finished.RehearsalAccepted) 'FAILED_CASE_NEVER_ACCEPTS_REHEARSAL'
            Check ($null -ne $finished.PrimaryError -or @($finished.CleanupErrors).Count -gt 0 -or @($finished.Recovery.CleanupErrors).Count -gt 0) 'ERROR_NOT_LOST'
        }
        if($f.LaunchCount -gt 0){
            Check ($f.Order.IndexOf('restore') -gt $f.Order.IndexOf('launch') -and
                $f.Order.IndexOf('query-final') -gt $f.Order.IndexOf('restore') -and
                $f.Order.IndexOf('off') -gt $f.Order.IndexOf('query-final')) 'RESTORE_THEN_INDEPENDENT_QUERY_THEN_OFF'
            Check ($finished.Recovery.RestoreAttempted -eq $true) 'POSTLAUNCH_ALWAYS_INDEPENDENT_RECOVERY'
        }
        if($case -cin @('query-throws','query-drift','primary-and-cleanup')){
            Check (-not $finished.Recovery.PolicyRestored -and -not $finished.Recovery.Success) 'UNKNOWN_OR_DRIFTED_POLICY_NEVER_SUCCESS'
        }
        if($case -ceq 'restore-throws'){
            Check ($finished.Recovery.PolicyRestored -and -not $finished.Recovery.Success -and
                ($finished.Recovery.CleanupErrors -join '|').Contains('FIXTURE_RESTORE_FAILURE')) 'FAILED_RESTORE_RETAINED_WITH_INDEPENDENT_OBSERVATION'
        }
        if($case -ceq 'primary-and-cleanup'){
            Check ($finished.PrimaryError -ceq 'FIXTURE_STATUS_FAILURE' -and
                ($finished.Recovery.CleanupErrors -join '|').Contains('FIXTURE_RESTORE_FAILURE') -and
                ($finished.Recovery.CleanupErrors -join '|').Contains('FIXTURE_FINAL_QUERY_FAILURE')) 'PRIMARY_AND_BOTH_CLEANUP_ERRORS_PRESERVED'
        }
        if($case -ceq 'remote-primary-and-cleanup'){
            Check ($finished.PrimaryError -ceq 'FIXTURE_STATUS_FAILURE' -and
                ($finished.CleanupErrors -join '|').Contains('FIXTURE_REMOTE_JOB_REMOVAL')) 'REMOTE_PRIMARY_AND_JOB_CLEANUP_PRESERVED_SEPARATELY'
        }
        if($case -cin @('rehearsal-preenable-timeout','coordinator-cancel-unknown','watchdog-cancel-unknown')){
            Check ($f.Order.Contains('cancel') -and $f.Order.IndexOf('cancel') -lt $f.Order.IndexOf('restore')) 'REHEARSAL_COORDINATOR_STOPPED_BEFORE_RESTORE'
            if($case -ceq 'coordinator-cancel-unknown'){
                Check (-not $finished.Recovery.CoordinatorCompletionVerified -and -not $finished.Recovery.PolicyRestored -and
                    $finished.Recovery.PolicyObservedOriginal) 'OBSERVED_ORIGINAL_NOT_DURABLY_RESTORED_WHILE_COORDINATOR_CAN_ARM'
            }
            if($case -ceq 'watchdog-cancel-unknown'){
                Check (-not $finished.Recovery.WatchdogCompletionVerified -and -not $finished.Recovery.PolicyRestored -and
                    $finished.Recovery.PolicyObservedOriginal) 'OBSERVED_ORIGINAL_NOT_DURABLY_RESTORED_WHILE_WATCHDOG_CAN_ARM'
            }
        }
        if($case -cin @('isolation-connected','upload-fails','observe-throws','observe-invalid','set-memory-partial','start-partial')){
            Check ($f.LaunchCount -eq 0 -and -not $f.Order.Contains('restore') -and -not $finished.Recovery.PolicyRestored) 'PRELAUNCH_FAILURE_NO_FABRICATED_POLICY_RESTORE'
        }
        if($case -ceq 'set-memory-partial'){
            Check ($f.Order.Contains('set-memory-4294967296') -and -not $f.Order.Contains('start')) 'FAILED_SET_ROLLS_BACK_PARTIAL_MEMORY'
        }
        if($case -ceq 'start-partial'){Check ($f.StopCount -eq 1) 'PARTIAL_START_SHUT_DOWN'}
        if($case.StartsWith('memory-readback-',[StringComparison]::Ordinal)){
            Check (-not $finished.Recovery.MemoryRestored -and -not $finished.Recovery.Success) 'EVERY_MEMORY_FIELD_READBACK_CHECKED'
        }
        foreach($field in @('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')){
            Check ($f.Memory.$field -eq $f.OriginalMemory.$field) ('ALL_SIX_MEMORY_FIELDS_'+$field)
        }
        Check ($f.VmState -ceq 'Off') 'MOCK_VM_FINALLY_OFF'
        if($mode -ceq 'Execute' -and $case -cne 'normal-execute'){
            Check ($f.Order.Contains('cancel') -and $f.Order.IndexOf('cancel') -lt $f.Order.IndexOf('restore')) 'CANCEL_BEFORE_RESTORE_FOR_UNACCEPTED_NATIVE'
        }
        foreach($path in [IO.Directory]::GetFiles($f.Root,'*.json',[IO.SearchOption]::AllDirectories)){
            $content=[IO.File]::ReadAllText($path)
            Check (-not $content.Contains('INERT_FIXTURE_NOT_A_SECRET') -and -not $content.Contains('INERT_TEST_CREDENTIAL')) 'CREDENTIAL_NEVER_SERIALIZED'
        }
        $script:scenarios++
    }
    # Rehash forged prerequisite receipts so source/nonce admission, rather than
    # the outer SHA alone, must reject them before any VM boundary is called.
    foreach($field in @('HostModuleSha256','NativeLibrarySha256','RunnerSha256','WatchdogSha256','GuestScriptSha256','DriverSha256','RequestSha256','BuildResultSha256','ExeSha256','StaticReceiptSha256','SourceManifestSha256')){
        $f=New-Fixture ('rehearsal-source-'+$field) 'Execute'
        $prior=[IO.File]::ReadAllText($f.Operation.RehearsalReceiptPath)|ConvertFrom-CFA1Json
        $prior.SourceBinding.$field='0'*64
        Write-FixtureJson $f.Operation.RehearsalReceiptPath $prior
        $f.Operation.RehearsalReceiptSha256=(Get-FileHash -LiteralPath $f.Operation.RehearsalReceiptPath -Algorithm SHA256).Hash
        Write-FixtureJson $f.OperationPath $f.Operation
        $f.OperationHash=(Get-FileHash -LiteralPath $f.OperationPath -Algorithm SHA256).Hash
        $caught=$false;try{Invoke-CFA1HostAction $credential $f.Root $f.OperationPath $f.OperationHash|Out-Null}catch{$caught=$true}
        $finished=Get-FixtureArtifact 'finished'
        Check ($caught -and $finished.PrimaryError -ceq 'TCP_TUPLE_REHEARSAL_SOURCE_MISMATCH') ('FRESH_REHEARSAL_REQUIRES_EXACT_'+$field)
        Check ($f.Order.Count -eq 0 -and $f.VmState -ceq 'Off') 'SOURCE_MISMATCH_STOPS_BEFORE_VM_OR_AUDIT'
        $script:scenarios++
    }
    $f=New-Fixture 'rehearsal-current-nonce' 'Execute'
    $prior=[IO.File]::ReadAllText($f.Operation.RehearsalReceiptPath)|ConvertFrom-CFA1Json
    $prior.Nonce=$f.Operation.Nonce
    Write-FixtureJson $f.Operation.RehearsalReceiptPath $prior
    $f.Operation.RehearsalReceiptSha256=(Get-FileHash -LiteralPath $f.Operation.RehearsalReceiptPath -Algorithm SHA256).Hash
    Write-FixtureJson $f.OperationPath $f.Operation
    $f.OperationHash=(Get-FileHash -LiteralPath $f.OperationPath -Algorithm SHA256).Hash
    $caught=$false;try{Invoke-CFA1HostAction $credential $f.Root $f.OperationPath $f.OperationHash|Out-Null}catch{$caught=$true}
    $finished=Get-FixtureArtifact 'finished'
    Check ($caught -and $finished.PrimaryError -ceq 'TCP_TUPLE_REHEARSAL_IDENTITY') 'EXECUTE_CANNOT_REUSE_ITS_OWN_NONCE_AS_REHEARSAL'
    Check ($f.Order.Count -eq 0 -and $f.VmState -ceq 'Off') 'WRONG_REHEARSAL_IDENTITY_STOPS_BEFORE_VM'
    $script:scenarios++

    Write-Output ('CFA1_HOST_ACTION_PASS scenarios='+$script:scenarios+' checks='+$script:checks)
}finally{
    foreach($root in $script:fixtureRoots){if([IO.Directory]::Exists($root)){[IO.Directory]::Delete($root,$true)}}
}
