param([string]$SourceRoot=(Join-Path $PSScriptRoot 'generated-audit'))
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $SourceRoot 'A750P0-UDP-TUPLE-AUDIT-V1-GUEST.ps1')
. (Join-Path $SourceRoot 'A750P0-UDP-TUPLE-AUDIT-V1-HOST.ps1')

$script:Checks=0
$script:Nonce='0123456789abcdef0123456789abcdef'
$script:OpHash='A'*64
$script:Snapshot=[pscustomobject]@{
    ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030';ConnectionRaw=0;ConnectionSemantic=0
    PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030';PacketDropRaw=0;PacketDropSemantic=0
    EffectiveRaw=0;EffectiveSemantic=0;UserSid='S-1-5-21-3004590264-1843702673-2202981626-1001'
    CapturedUtc='2026-11-06T01:00:00.0000000Z'
}
$script:Window=[pscustomobject]@{StartFileTime='134068644000000000';EndFileTime='134068644010000000'
    RawStdoutSha256='B'*64;Nonce=$script:Nonce;Source='UdpTupleV1BoundNativeActiveWindowFILETIME'}
$script:Request=[pscustomobject]@{Nonce=$script:Nonce;UdpTupleV1=[pscustomobject]@{ReaderSha256='C'*64}}
$script:TestRoot=Join-Path ([IO.Path]::GetTempPath()) ('CNG-UdpTuple-Bridge-Pure-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($script:TestRoot)

function Assert-Fixture {
    param([bool]$Condition,[string]$Label)
    if(-not $Condition){throw ('UDP_TUPLE_FIXTURE_FAILED_'+$Label)}
    $script:Checks++
}
function Assert-CFA1GuestPath { param([string]$Path); return [IO.Path]::GetFullPath($Path) }
function Start-Sleep {
    param([int]$Milliseconds)
    Assert-Fixture ($Milliseconds -eq 2000) 'DELIVERY_WAIT_AFTER_RECEIPT'
    $script:Steps.Add('delivery')
}
function Invoke-CngUdpTupleV1ReadSecurity {
    param($Window,$ExpectedNonce,$StageRoot,$NativeContained,$PolicyRestored,$ExpectedAdapterSha256)
    Assert-Fixture ($Window -eq $script:Window -and $ExpectedNonce -ceq $script:Nonce -and
        $ExpectedAdapterSha256 -ceq ('C'*64) -and $NativeContained -eq $true -and $PolicyRestored -eq $true) 'READER_ARGUMENTS'
    Assert-Fixture ([IO.File]::Exists((Join-Path $StageRoot 'security-host-restored.json'))) 'READER_AFTER_HOST'
    $script:Steps.Add('reader')
    return [pscustomobject]@{Complete=$true}
}
function Write-CFA1GuestNewJson {
    param([string]$Path,$Value)
    $bytes=[Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Compress -Depth 12))
    [IO.File]::WriteAllBytes($Path,$bytes)
    $hash=Get-CFA1GuestSha256 $bytes
    if([IO.Path]::GetFileName($Path) -ceq 'security-read-ready.json.pending'){
        Assert-Fixture (-not [IO.File]::Exists($Path.Substring(0,$Path.Length-8))) 'READY_FINAL_NOT_VISIBLE_WHILE_WRITING'
        $script:Steps.Add('ready')
        $ack=[ordered]@{Schema='CNG_UDP_TUPLE_V1_SECURITY_HOST_RESTORED';Nonce=$script:Nonce
            OperationSha256=$script:OpHash;ReadySha256=$hash;Snapshot=$script:Snapshot}
        if($script:Fault -ceq 'ack-hash'){$ack.ReadySha256='0'*64}
        if($script:Fault -ceq 'ack-nonce'){$ack.Nonce='0'*32}
        if($script:Fault -ceq 'ack-policy'){
            $ack.Snapshot=$script:Snapshot.PSObject.Copy()
            $ack.Snapshot.ConnectionRaw=2;$ack.Snapshot.ConnectionSemantic=2
        }
        $ackBytes=[Text.Encoding]::UTF8.GetBytes(($ack|ConvertTo-Json -Compress -Depth 12))
        [IO.File]::WriteAllBytes((Join-Path ([IO.Path]::GetDirectoryName($Path)) 'security-host-restored.json'),$ackBytes)
    }
    return $hash
}
function New-FixtureGuestResult {
    return [pscustomobject]@{ActiveWindow=$script:Window;NativeCompletion='Verified';PolicyRestored=$true;
        WatchdogCompletionVerified=$true;PacketDropUnchanged=$true;Before=$script:Snapshot
        NativeRunner=[pscustomobject]@{ContainmentVerified=$true;TimedOut=$false}
        Native=[pscustomobject]@{Command=[pscustomobject]@{ExitCode=2}}}
}
function Assert-FixtureGuestCase {
    param([string]$Fault,[bool]$Allowed)
    $script:Fault=$Fault
    $script:Steps=New-Object 'Collections.Generic.List[string]'
    $stage=Join-Path $script:TestRoot ('guest-'+$Fault)
    $null=[IO.Directory]::CreateDirectory($stage)
    [IO.File]::WriteAllText((Join-Path $stage 'native-completion.json'),'native')
    [IO.File]::WriteAllText((Join-Path $stage 'watchdog-finished.json'),'watchdog')
    $result=New-FixtureGuestResult
    if($Fault -ceq 'restore'){$result.PolicyRestored=$false}
    if($Fault -ceq 'containment'){$result.NativeRunner.ContainmentVerified=$false}
    if($Fault -ceq 'timeout'){$result.NativeRunner.TimedOut=$true}
    if($Fault -ceq 'exit'){$result.Native.Command.ExitCode=4}
    if($Fault -ceq 'unbound'){$result.ActiveWindow=$null}
    $held=[pscustomobject]@{StageRoot=$stage;OperationSha256=$script:OpHash}
    $errorSeen=$false
    try{$actual=Invoke-CFA1UdpTuplePostRestoreSecurity $result $held $script:Request}catch{$errorSeen=$true;if($Allowed){throw}}
    Assert-Fixture ($errorSeen -ne $Allowed) ('GUEST_REJECT_'+$Fault)
    if($Allowed){
        Assert-Fixture ($actual.Complete -and ($script:Steps -join ',') -ceq 'ready,delivery,reader') ('GUEST_ORDER_'+$Fault)
        Assert-Fixture ([IO.File]::Exists((Join-Path $stage 'security-read-ready.json')) -and
            -not [IO.File]::Exists((Join-Path $stage 'security-read-ready.json.pending'))) 'READY_ATOMIC_FINAL'
    }else{
        Assert-Fixture ('reader' -cnotin $script:Steps -and 'delivery' -cnotin $script:Steps) ('GUEST_NO_READ_'+$Fault)
    }
}
function Invoke-CFA1HostBoundedCommand {
    param($Session,$PendingJobs,$CleanupErrors,$TimeoutSeconds,$ArgumentList,$ScriptBlock,$ErrorAction)
    $script:Calls++
    switch($script:Calls){
        1 { return $script:Envelope }
        2 {
            Assert-Fixture ($ArgumentList[4] -ceq 'Observe') 'HOST_READ_ONLY_POLICY'
            $value=$script:Snapshot.PSObject.Copy()
            if($script:Fault -ceq 'host-policy'){$value.ConnectionRaw=2;$value.ConnectionSemantic=2}
            return $value
        }
        3 {
            $hash=$ArgumentList[3]
            $raw=[Convert]::FromBase64String($ArgumentList[4])
            Assert-Fixture ((Get-CFA1HostSha256 $raw) -ceq $hash) 'HOST_ACK_HASH'
            if($script:Fault -ceq 'host-ack'){return ('0'*64)}
            return $hash
        }
        default { throw 'UDP_TUPLE_FIXTURE_UNEXPECTED_HOST_CALL' }
    }
}
function New-FixtureEnvelope {
    param([string]$Fault,$Operation)
    $operationRecord=@{Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$Operation.Nonce;Mode='Traffic'
        StageRoot=$Operation.GuestStageRoot;NativeLibrarySha256='D'*64;Before=$script:Snapshot}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($operationRecord|ConvertTo-Json -Compress -Depth 12))
    $opHash=Get-CFA1HostSha256 $bytes
    $files=[ordered]@{'watchdog-operation.json'=$bytes}
    $completion=@{Schema='CNG_CFA1_NATIVE_COMPLETION_V1';Nonce=$Operation.Nonce;OperationSha256=$opHash
        NativeCompletion='Verified';NativeAttempted=$true;ContainmentVerified=($Fault -cne 'host-contained')
        WatchdogOutsideJobBeforeResume=$true;WatchdogOutsideJobAfterEmpty=$true;PrimaryError=$null;CleanupErrors=@()
        RunnerResult=@{Started=$true;ContainmentVerified=$true;WatchdogIdentityHeld=$true;WatchdogOutsideJobBeforeResume=$true
            WatchdogOutsideJobAfterEmpty=$true;TimedOut=($Fault -ceq 'host-runner-timeout');PrimaryError=$null;CleanupErrors=@()}}
    $finished=@{Schema='CNG_CFA1_WATCHDOG_FINISHED_V1';Nonce=$Operation.Nonce;OperationSha256=$opHash
        NativeCompletion='Verified';Reason='NormalStop';PolicyRestored=($Fault -cne 'host-watchdog');Success=$true
        PacketDropUnchanged=$true;PrimaryError=$null;CleanupErrors=@();FinalSnapshot=$script:Snapshot}
    $files['native-completion.json']=[Text.Encoding]::UTF8.GetBytes(($completion|ConvertTo-Json -Compress -Depth 12))
    $files['watchdog-finished.json']=[Text.Encoding]::UTF8.GetBytes(($finished|ConvertTo-Json -Compress -Depth 12))
    $ready=@{Schema='CNG_UDP_TUPLE_V1_SECURITY_READ_READY';Nonce=$Operation.Nonce;OperationSha256=$opHash
        NativeCompletionSha256=(Get-CFA1HostSha256 $files['native-completion.json'])
        WatchdogFinishedSha256=(Get-CFA1HostSha256 $files['watchdog-finished.json'])
        StartFileTime=$script:Window.StartFileTime;EndFileTime=$script:Window.EndFileTime;RawStdoutSha256=$script:Window.RawStdoutSha256}
    if($Fault -ceq 'host-ready-pin'){$ready.NativeCompletionSha256='0'*64}
    if($Fault -ceq 'host-ready-window'){$ready.EndFileTime='1'}
    $files['security-read-ready.json']=[Text.Encoding]::UTF8.GetBytes(($ready|ConvertTo-Json -Compress))
    $envelope=[ordered]@{}
    foreach($name in $files.Keys){$envelope[$name]=[Convert]::ToBase64String($files[$name])}
    return [pscustomobject]$envelope
}
function Assert-FixtureHostCase {
    param([string]$Fault,[int]$ExpectedCalls)
    $operation=[pscustomobject]@{Nonce=$script:Nonce;GuestStageRoot='fake-fixture-stage';ExpectedGuestSid=$script:Snapshot.UserSid}
    $script:Envelope=New-FixtureEnvelope $Fault $operation
    $script:Fault=$Fault
    $script:Calls=0
    $path=Join-Path $script:TestRoot ('host-'+$Fault+'.json')
    $errorSeen=$false
    try{$hash=Publish-CFA1UdpTupleHostRestore $null @() @() $operation $script:Snapshot {} ('D'*64) $path}
    catch{$errorSeen=$true;if($Fault -ceq 'host-good'){throw}}
    Assert-Fixture ($errorSeen -eq ($Fault -cne 'host-good')) ('HOST_REJECT_'+$Fault)
    Assert-Fixture ($script:Calls -eq $ExpectedCalls) ('HOST_STAGES_'+$Fault)
    if($Fault -ceq 'host-good'){
        Assert-Fixture ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ceq $hash) 'HOST_PERSISTED_BEFORE_ACK'
    }
}
function Assert-FixtureCoordinator {
    param([string]$Mode)
    $trace=New-Object 'Collections.Generic.List[string]'
    $fixture=@{Before=$script:Snapshot;Current=$script:Snapshot;NormalStop=$false}
    $identity=[pscustomobject]@{Pid=120;CreatedFileTime='134068644000000000';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
    $held=[pscustomobject]@{Nonce=$script:Nonce;OperationSha256=$script:OpHash;Identity=$identity}
    $lease=$fixture.Before.PSObject.Copy()
    $lease.ConnectionRaw=2;$lease.ConnectionSemantic=2;$lease.EffectiveRaw=2;$lease.EffectiveSemantic=2
    $window=$script:Window
    $request=[pscustomobject]@{Nonce=$script:Nonce;Mode=$Mode;ExpectedBefore=$fixture.Before}
    $backend=@{
        Preflight={}
        Query={$fixture.Current}.GetNewClosure()
        StartWatchdog={$held}.GetNewClosure()
        WaitReceipt={param($Kind,$Context)
            $trace.Add('receipt-'+$Kind)
            $receipt=[ordered]@{Schema=('CNG_CFA1_WATCHDOG_'+$Kind+'_V1');Nonce=$Context.Nonce
                OperationSha256=$Context.OperationSha256;WatchdogIdentity=$Context.Identity}
            switch($Kind){
                'PREPARED' {$receipt.Prepared=$true;$receipt.Before=$fixture.Before;$receipt.LeaseSemantic=2}
                'ENABLED' {$receipt.Enabled=$true;$receipt.Changed=$true;$receipt.Snapshot=$lease}
                'FINISHED' {$receipt.Success=$true;$receipt.PolicyRestored=$true;$receipt.PacketDropUnchanged=$true
                    $receipt.NativeCompletion='Verified';$receipt.PrimaryError=$null;$receipt.CleanupErrors=@()}
            }
            return [pscustomobject]$receipt
        }.GetNewClosure()
        WriteControl={param($Kind)
            if($Kind -ceq 'ENABLE'){$fixture.Current=$lease}
            if($Kind -ceq 'STOP'){$fixture.NormalStop=$true;$fixture.Current=$fixture.Before}
        }.GetNewClosure()
        PersistEnabled={$trace.Add('enabled-persisted')}.GetNewClosure()
        AbruptExit={param($Value)
            $trace.Add('intentional-exit')
            if($Value.NativeAttempted -or $null -ne $Value.ActiveWindow -or $null -ne $Value.Security5157){throw 'UNEXPECTED_REHEARSAL_TRAFFIC'}
            throw 'SIMULATED_COORDINATOR_EXIT'
        }.GetNewClosure()
        WatchdogAlive={$true}
        RunNative={
            $trace.Add('native')
            return [pscustomobject]@{
                V4=[pscustomobject]@{Command=[pscustomobject]@{ContainmentVerified=$true}
                    PrimaryError=$null;CleanupErrors=@();RawTextEvidence='fixture-stdout'}
                Runner=[pscustomobject]@{ContainmentVerified=$true;WatchdogOutsideJobBeforeResume=$true
                    WatchdogOutsideJobAfterEmpty=$true;WatchdogIdentityHeld=$true;PrimaryError=$null;CleanupErrors=@()}}
        }.GetNewClosure()
        StopNative={$true}
        PersistNativeCompletion={'C'*64}
        BindActiveWindow={param($Evidence,$Nonce)
            if($Evidence -cne 'fixture-stdout' -or $Nonce -cne $window.Nonce -or -not $fixture.NormalStop){throw 'WINDOW_BEFORE_RESTORE'}
            $trace.Add('bound');return $window
        }.GetNewClosure()
        ReadSecurity={param($Result,$Context,$Request)
            if(-not $Result.PolicyRestored -or $Result.ActiveWindow -ne $window -or
                $Context -ne $held -or $Request.Mode -cne 'Execute'){throw 'READ_BEFORE_RESTORE'}
            $trace.Add('read');return [pscustomobject]@{Complete=$true}
        }.GetNewClosure()
        ReadMutationIntent={$null}
        Restore={throw 'SIMULATED_EXIT_FALLBACK'}
        CloseWatchdog={}
    }
    $result=Invoke-CFA1CoordinatorCore $request $backend
    if($Mode -ceq 'Execute'){
        Assert-Fixture ($result.Success -and $result.NativeAttempted -and $result.PolicyRestored) 'COORDINATOR_EXECUTE'
        Assert-Fixture (($trace -join ',') -ceq 'receipt-PREPARED,receipt-ENABLED,enabled-persisted,native,receipt-FINISHED,bound,read') 'COORDINATOR_SEQUENCE'
    }else{
        Assert-Fixture ($result.PrimaryError -ceq 'SIMULATED_COORDINATOR_EXIT' -and -not $result.NativeAttempted -and
            $null -eq $result.ActiveWindow -and $null -eq $result.Security5157) 'COORDINATOR_REHEARSAL'
        Assert-Fixture (($trace -join ',') -ceq 'receipt-PREPARED,receipt-ENABLED,enabled-persisted,intentional-exit,receipt-FINISHED') 'COORDINATOR_REHEARSAL_SEQUENCE'
    }
}
try{
    Assert-FixtureCoordinator 'Execute'
    Assert-FixtureCoordinator 'RestoreRehearsal'
    Assert-FixtureGuestCase 'good' $true
    foreach($fault in @('ack-hash','ack-nonce','ack-policy','restore','containment','timeout','exit','unbound')){
        Assert-FixtureGuestCase $fault $false
    }
    Assert-FixtureHostCase 'host-good' 3
    Assert-FixtureHostCase 'host-ready-pin' 1
    Assert-FixtureHostCase 'host-contained' 1
    Assert-FixtureHostCase 'host-runner-timeout' 1
    Assert-FixtureHostCase 'host-ready-window' 1
    Assert-FixtureHostCase 'host-watchdog' 1
    Assert-FixtureHostCase 'host-policy' 2
    Assert-FixtureHostCase 'host-ack' 3
    Write-Output ('UDP_TUPLE_V1_SECURITY_BRIDGE_PURE_ASSERTIONS='+$script:Checks)
}finally{[IO.Directory]::Delete($script:TestRoot,$true)}
