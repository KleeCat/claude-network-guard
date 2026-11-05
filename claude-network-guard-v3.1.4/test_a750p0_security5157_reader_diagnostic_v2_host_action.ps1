# Actual HOST orchestrator, injected fake VM/RAM/dispatch backends; temp files only.
param([string]$SourceRoot='')
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
$root=$SourceRoot;if(-not $root){$root=Split-Path -Parent $MyInvocation.MyCommand.Path}
$testPath=Join-Path $root 'test_a750p0_security5157_reader_diagnostic_v2_host.ps1'
$tokens=$null;$errors=$null;$testAst=[Management.Automation.Language.Parser]::ParseFile($testPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
. $testAst.GetScriptBlock() -SourceRoot $root -DefinitionsOnly
$script:ActualOsCalls=0
foreach($name in @('Get-VM','Get-VMHardDiskDrive','Get-VMNetworkAdapter','Get-VMDvdDrive','Get-VMSnapshot','Get-VMMemory','Set-VMMemory','Start-VM','Wait-VM','Stop-VM','Get-CimInstance','Get-NetAdapter','Get-ExecutionPolicy','Set-ExecutionPolicy','Invoke-Command','New-PSSession','Get-Credential')){
    Set-Item -Path ('Function:\'+$name) -Value {$script:ActualOsCalls++;throw 'S5157_HOST_ACTION_REAL_API_FORBIDDEN'}
}
function HDescriptor {
    param([string]$Path)
    $bytes=[IO.File]::ReadAllBytes($Path);return [ordered]@{Path=$Path;Length=$bytes.Length;Sha256=(Get-CngS5157V2HostHash $bytes)}
}
function HOriginalMemory {return [ordered]@{Startup=4294967296L;Minimum=536870912L;Maximum=1099511627776L;DynamicMemoryEnabled=$false;Buffer=20;Priority=50}}
function HActionFixture {
    $temp=Join-Path ([IO.Path]::GetTempPath()) ('security5157-reader-v2-host-action-'+[guid]::NewGuid().ToString('N'));$null=[IO.Directory]::CreateDirectory($temp)
    $nonce=[guid]::NewGuid().ToString('N');$guest=Join-Path $temp 'A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1'
    [IO.File]::WriteAllText($guest,'# FAKE SOURCE, NEVER EXECUTED')
    $h=HDescriptor $source;$g=HDescriptor $guest
    $request=[ordered]@{Schema='CNG_SECURITY5157_READER_REQUEST_V2';Operation='READ_EXACT_037_WINDOW_ONCE';Nonce=$nonce;SourceSha256=$g.Sha256;StartFileTime='134383241287479678';EndFileTime='134383241289915855';StageDirectory=('C:\CDKTemp\CNG-Security5157-Reader-V2-'+$nonce);ExpectedGuestSid='S-1-5-21-3004590264-1843702673-2202981626-1001'}
    $requestPath=Join-Path $temp 'request.json';[IO.File]::WriteAllBytes($requestPath,(HJsonBytes $request))
    $sourceManifest=Join-Path $temp 'source-manifest.json';[IO.File]::WriteAllBytes($sourceManifest,(HJsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_SOURCE_MANIFEST_V2';Files=@($h,$g)})))
    $history=@()
    foreach($name in @('fake-history-037.json','fake-history-038.json')){$path=Join-Path $temp $name;[IO.File]::WriteAllText($path,'{"FixtureOnly":true}');$history+=@(HDescriptor $path)}
    $historyManifest=Join-Path $temp 'history-manifest.json';[IO.File]::WriteAllBytes($historyManifest,(HJsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_HISTORY_MANIFEST_V2';Files=@($history)})))
    $op=[ordered]@{Schema='CNG_SECURITY5157_READER_HOST_OPERATION_V2';ActionId='999';Nonce=$nonce;VmId='4fd64c9b-5e10-401a-a834-d3996200e315';ExpectedGuestSid=$request.ExpectedGuestSid;SourceRevision=('a'*40);HostSource=$h;GuestSource=$g;Request=(HDescriptor $requestPath);SourceManifest=(HDescriptor $sourceManifest);HistoryManifest=(HDescriptor $historyManifest);AutomaticRetry=$false;NoProduction=$true;NoHostAuditNetworkClashChange=$true}
    $opPath=Join-Path $temp 'operation.json';[IO.File]::WriteAllBytes($opPath,(HJsonBytes $op))
    return @{Temp=$temp;Operation=$op;OperationPath=$opPath;OperationDescriptor=(HDescriptor $opPath);History=$history;Request=$request}
}
function HFakeAction {
    param($Fixture,[string]$Fault='None')
    $s=@{Calls=(New-Object 'Collections.Generic.List[string]');Memory=(HOriginalMemory);Fault=$Fault;State='Off';SetCalls=0;DispatchCalls=0;Temp=$Fixture.Temp;Operation=$Fixture.Operation;ObservedRaw=$null;ExportHash=$null}
    $makeFixture=Get-Command HFixture -CommandType Function;$seal=Get-Command HSeal -CommandType Function;$jsonBytes=Get-Command HJsonBytes -CommandType Function;$policy=Get-Command HPolicy -CommandType Function
    $b=@{
        Guard={param($Required);$s.Calls.Add('Guard:'+ $Required);if($s.Fault -ceq 'GuardOff' -and $Required -ceq 'Off'){throw 'FAKE_EXACT_VM_GUARD'};if($s.State -cne $Required){throw 'FAKE_VM_STATE'};return [ordered]@{VmId='4fd64c9b-5e10-401a-a834-d3996200e315';State=$Required;GuestIdentityProved=$false}}.GetNewClosure()
        ReadMemory={
            $s.Calls.Add('ReadMemory');$m=[ordered]@{};foreach($key in $s.Memory.Keys){$m[$key]=$s.Memory[$key]}
            if($s.Fault -like 'Before:*' -and $s.SetCalls -eq 0){$key=$s.Fault.Substring(7);if($key -ceq 'DynamicMemoryEnabled'){$m[$key]=$true}else{$m[$key]++}}
            if($s.Fault -like 'During:*' -and $s.SetCalls -eq 1){$key=$s.Fault.Substring(7);if($key -ceq 'DynamicMemoryEnabled'){$m[$key]=$true}else{$m[$key]++}}
            if($s.Fault -like 'Restore:*' -and $s.SetCalls -ge 2){$key=$s.Fault.Substring(8);if($key -ceq 'DynamicMemoryEnabled'){$m[$key]=$true}else{$m[$key]++}}
            return $m
        }.GetNewClosure()
        FreeKiB={$s.Calls.Add('FreeKiB');if($s.Fault -ceq 'LowRAM'){return 3145727L};return 3145728L}.GetNewClosure()
        SetStartup={param($Bytes);$s.Calls.Add('SetStartup:'+ $Bytes);$s.SetCalls++;if($s.Fault -ceq 'SetTemp' -and $s.SetCalls -eq 1){throw 'FAKE_SET_TEMP'};if($s.Fault -ceq 'RestoreSet' -and $s.SetCalls -ge 2){throw 'FAKE_SET_RESTORE'};$s.Memory.Startup=$Bytes}.GetNewClosure()
        Start={$s.Calls.Add('Start');if($s.Fault -ceq 'Start'){throw 'FAKE_VM_START'};$s.State='Running'}.GetNewClosure()
        Dispatch={
            param($Operation,$GuestBytes,$RequestBytes)
            $s.Calls.Add('Dispatch');$s.DispatchCalls++
            if($s.Fault -ceq 'Dispatch'){throw 'FAKE_REMOTE_TIMEOUT'}
            $f=& $makeFixture -Nonce $Operation.Nonce -SourceHash $Operation.GuestSource.Sha256 -ReadError:($s.Fault -ceq 'GuestReadError')
            if($s.Fault -ceq 'FinalizationLate'){$f.Finalization.ObservedElapsedMs=3000;$f.Finalization.TotalBudgetExceeded=$true;$f.Finalization.ReaderCompleteAfterExport=$false}
            $raw=[Text.Encoding]::UTF8.GetString((& $jsonBytes (& $seal $f)))
            if($s.Fault -ceq 'MalformedEnvelope'){$raw='{bad'}
            $p=& $policy;$primary=$null;$cleanup=@()
            if($s.Fault -ceq 'PolicyRestore'){$p.Restored=$false};if($s.Fault -ceq 'PersistentPolicy'){$p.AfterPersistent=([ordered]@{MachinePolicy='Undefined';UserPolicy='Undefined';CurrentUser='RemoteSigned';LocalMachine='Bypass'})}
            if($s.Fault -ceq 'GuestPrimary'){$primary='FAKE_GUEST_PRIMARY'};if($s.Fault -ceq 'GuestCleanup'){$cleanup=@('FAKE_GUEST_CLEANUP')}
            $s.ObservedRaw=$raw
            return [Text.Encoding]::UTF8.GetString((& $jsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_DISPATCH_V2';Nonce=$Operation.Nonce;RawJson=$raw;SourceSha256=$Operation.GuestSource.Sha256;SourceUnchanged=($s.Fault -cne 'GuestSourceDrift');PrimaryError=$primary;CleanupErrors=@($cleanup);ProcessExecutionPolicy=$p})))
        }.GetNewClosure()
        NormalOff={$s.Calls.Add('NormalOff');if($s.Fault -ceq 'NormalOff'){throw 'FAKE_NORMAL_OFF_TIMEOUT'};$s.State='Off'}.GetNewClosure()
        EmergencyOff={$s.Calls.Add('EmergencyOff');if($s.Fault -ceq 'EmergencyOff' -or $s.Fault -ceq 'BothOff'){throw 'FAKE_EMERGENCY_OFF_FAILURE'};$s.State='Off'}.GetNewClosure()
        CleanupJobs={$s.Calls.Add('CleanupJobs');if($s.Fault -ceq 'CleanupJobs'){throw 'FAKE_JOB_CLEANUP'}}.GetNewClosure()
    }
    if($Fault -cin @('EmergencyOff','BothOff')){$b.NormalOff={$s.Calls.Add('NormalOff');throw 'FAKE_NORMAL_OFF_FAILURE'}.GetNewClosure()}
    return @{State=$s;Backend=$b}
}
function HInvokeAction {
    param($Fixture,$Fake)
    $d=$Fixture.OperationDescriptor
    return Invoke-CngS5157V2Host -ExecuteFixedOperation -OperationPath $d.Path -ExpectedOperationSha256 $d.Sha256 -ExpectedOperationLength $d.Length -ControlRoot $Fixture.Temp -Backend $Fake.Backend
}
$faults=@('None','GuestReadError','FinalizationLate','GuardOff','LowRAM','SetTemp','Start','Dispatch','MalformedEnvelope','PolicyRestore','PersistentPolicy','GuestSourceDrift','GuestPrimary','GuestCleanup','NormalOff','BothOff','RestoreSet','CleanupJobs')
foreach($field in @('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority')){$faults+=@(('Before:'+ $field),('During:'+ $field),('Restore:'+ $field))}
foreach($fault in $faults){
    $f=HActionFixture;$fake=HFakeAction $f $fault
    try{
        $r=HInvokeAction $f $fake;$s=$fake.State
        HCheck (-not $r.IndependentGuestIdentityProved -and -not $r.ProcessIdentityProved -and -not $r.NoBlockProved -and -not $r.ProductionAuthorized -and -not $r.HardDeadline -and -not $r.AutomaticRetry -and -not $r.HostAuditChanged -and -not $r.HostNetworkChanged -and -not $r.HostClashChanged) ('no promotion '+$fault)
        HCheck ($s.DispatchCalls -le 1) ('no retry '+$fault)
        if($fault -ceq 'None'){
            HCheck ($r.DiagnosticEvidenceRecorded -and $r.ReaderComplete -and $r.Availability -ceq 'Available' -and $r.GuestSavedRenderedBytesTransported -and $r.SourceClosureUnchanged -and $r.VmOffConfirmed -and $r.MemoryRestored -and -not $r.EmergencyVmOff) 'normal result'
            HEqual ($s.Calls -join ',') 'Guard:Off,ReadMemory,FreeKiB,SetStartup:2147483648,ReadMemory,Start,Guard:Running,Dispatch,NormalOff,Guard:Off,Guard:Off,SetStartup:4294967296,ReadMemory,CleanupJobs'
        }elseif($fault -ceq 'GuestReadError' -or $fault -ceq 'FinalizationLate'){
            HCheck ($r.DiagnosticEvidenceRecorded -and -not $r.ReaderComplete -and $r.Availability -ceq 'Unavailable' -and -not $r.EmergencyVmOff -and $r.MemoryRestored) ('recorded incomplete '+$fault)
        }else{HCheck (-not $r.DiagnosticEvidenceRecorded -and -not $r.ReaderComplete -and $r.Availability -ceq 'Unavailable') ('failed closed '+$fault)}
        if($fault -ceq 'GuardOff' -or $fault -ceq 'LowRAM' -or $fault -like 'Before:*' -or $fault -like 'During:*' -or $fault -ceq 'SetTemp'){
            HCheck (-not $r.VmStartAttempted -and $s.Calls -notcontains 'Start' -and $s.DispatchCalls -eq 0) ('failure before start '+$fault)
        }
        if($fault -ceq 'Dispatch'){HCheck ($r.EmergencyVmOff -and $r.VmOffConfirmed -and $r.MemoryRestored -and $s.Calls -notcontains 'NormalOff' -and $s.Calls -contains 'EmergencyOff') 'unknown remote job containment'}
        if($fault -ceq 'NormalOff'){HCheck ($r.EmergencyVmOff -and $r.VmOffConfirmed -and $r.MemoryRestored -and $r.CleanupErrors.Count -gt 0) 'normal off failure retained'}
        if($fault -ceq 'BothOff'){HCheck (-not $r.VmOffConfirmed -and -not $r.MemoryRestored -and $s.SetCalls -eq 1 -and $r.CleanupErrors.Count -ge 3) 'never restore running VM'}
        if($fault -like 'Restore:*' -or $fault -ceq 'RestoreSet'){HCheck (-not $r.MemoryRestored -and $r.CleanupErrors.Count -gt 0) ('six field restore verification '+$fault)}
        if($r.RawReturnedSaved){HCheck (Test-Path -LiteralPath (Join-Path $f.Temp ('security5157-reader-v2-'+$f.Operation.Nonce+'-raw-dispatch-returned.json'))) 'outer raw dispatch retained';HEqual ([IO.File]::ReadAllText((Join-Path $f.Temp ('security5157-reader-v2-'+$f.Operation.Nonce+'-raw-returned.json')))) $s.ObservedRaw ('raw bytes '+$fault)}
        HCheck (Test-Path -LiteralPath (Join-Path $f.Temp ('security5157-reader-v2-'+$f.Operation.Nonce+'-finished.json'))) ('finished receipt '+$fault)
        HReject {HInvokeAction $f $fake}
    }finally{[IO.Directory]::Delete($f.Temp,$true)}
}
# Every admission descriptor/closed-request/manifest gate precedes VM start.
foreach($fault in @('OperationHash','OperationLength','UnknownOperation','WrongVm','WrongHostPath','WrongGuestPath','WrongSid','Retry','SourceHash','RequestNumericTime','RequestUnknown','HistoryMissing','HistoryHash','HistoryDuplicate','SourceManifestMissingGuest')){
    $f=HActionFixture;$fake=HFakeAction $f
    try{
        switch($fault){
            'OperationHash' {$f.OperationDescriptor.Sha256='B'*64};'OperationLength' {$f.OperationDescriptor.Length++}
            'UnknownOperation' {$f.Operation.Add('Unknown','x')};'WrongVm' {$f.Operation.VmId='00000000-0000-0000-0000-000000000000'};'WrongHostPath' {$f.Operation.HostSource=$f.Operation.GuestSource};'WrongGuestPath' {$f.Operation.GuestSource=$f.Operation.Request}
            'WrongSid' {$f.Operation.ExpectedGuestSid='S-1-0'};'Retry' {$f.Operation.AutomaticRetry=$true};'SourceHash' {$f.Operation.GuestSource.Sha256='B'*64}
            'RequestNumericTime' {$f.Request.StartFileTime=134383241287479678L;[IO.File]::WriteAllBytes($f.Operation.Request.Path,(HJsonBytes $f.Request));$f.Operation.Request=HDescriptor $f.Operation.Request.Path}
            'RequestUnknown' {$f.Request.Add('Unknown',1);[IO.File]::WriteAllBytes($f.Operation.Request.Path,(HJsonBytes $f.Request));$f.Operation.Request=HDescriptor $f.Operation.Request.Path}
            'HistoryMissing' {[IO.File]::Delete($f.History[0].Path)};'HistoryHash' {[IO.File]::WriteAllText($f.History[0].Path,'corrupt')}
            'HistoryDuplicate' {[IO.File]::WriteAllBytes($f.Operation.HistoryManifest.Path,(HJsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_HISTORY_MANIFEST_V2';Files=@($f.History[0],$f.History[0])})));$f.Operation.HistoryManifest=HDescriptor $f.Operation.HistoryManifest.Path}
            'SourceManifestMissingGuest' {[IO.File]::WriteAllBytes($f.Operation.SourceManifest.Path,(HJsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_SOURCE_MANIFEST_V2';Files=@($f.Operation.HostSource,$f.History[0])})));$f.Operation.SourceManifest=HDescriptor $f.Operation.SourceManifest.Path}
        }
        if($fault -cnotin @('OperationHash','OperationLength','HistoryMissing','HistoryHash')){[IO.File]::WriteAllBytes($f.OperationPath,(HJsonBytes $f.Operation));$f.OperationDescriptor=HDescriptor $f.OperationPath}
        try{$r=HInvokeAction $f $fake;HCheck (-not $r.VmStartAttempted -and -not $r.DiagnosticEvidenceRecorded) ('admission failed receipt '+$fault)}catch{HCheck ($_.Exception.Message -notlike '*S5157_HOST_TEST*') ('admission threw '+$fault)}
        HCheck ($fake.State.Calls -notcontains 'Start' -and $fake.State.DispatchCalls -eq 0) ('gate before APIs '+$fault)
    }finally{[IO.Directory]::Delete($f.Temp,$true)}
}
# Empty original historical evidence is pinned exactly; adding one byte later
# fails admission. Source closure descriptors remain strictly positive.
foreach($mode in @('EmptyHistory','EmptyHistoryDrift','EmptySource')){
    $f=HActionFixture
    try{
        [IO.File]::WriteAllBytes($f.History[0].Path,([byte[]]@()));$f.History[0]=HDescriptor $f.History[0].Path
        [IO.File]::WriteAllBytes($f.Operation.HistoryManifest.Path,(HJsonBytes ([ordered]@{Schema='CNG_SECURITY5157_READER_HISTORY_MANIFEST_V2';Files=@($f.History)})))
        $f.Operation.HistoryManifest=HDescriptor $f.Operation.HistoryManifest.Path
        if($mode -ceq 'EmptySource'){
            [IO.File]::WriteAllBytes($f.Operation.GuestSource.Path,([byte[]]@()));$f.Operation.GuestSource=HDescriptor $f.Operation.GuestSource.Path
        }
        [IO.File]::WriteAllBytes($f.OperationPath,(HJsonBytes $f.Operation));$f.OperationDescriptor=HDescriptor $f.OperationPath
        if($mode -ceq 'EmptyHistoryDrift'){[IO.File]::WriteAllBytes($f.History[0].Path,([byte[]]@(1)))}
        $fake=HFakeAction $f
        if($mode -ceq 'EmptyHistory'){$r=HInvokeAction $f $fake;HCheck ($r.DiagnosticEvidenceRecorded -and $r.ReaderComplete) 'empty historical pin accepted'}
        else{
            try{$r=HInvokeAction $f $fake;HCheck (-not $r.DiagnosticEvidenceRecorded -and -not $r.VmStartAttempted) $mode}catch{HCheck ($_.Exception.Message -notlike '*S5157_HOST_TEST*') $mode}
            HCheck ($fake.State.Calls -notcontains 'Start' -and $fake.State.DispatchCalls -eq 0) ('empty mutation gate '+$mode)
        }
    }finally{[IO.Directory]::Delete($f.Temp,$true)}
}
# Real exact-VM guard function, fake Hyper-V cmdlets returning data only.
& {
    $s=@{Fault='None'}
    function Get-VM {param($Id,$Name,$ErrorAction);if($Name){return [pscustomobject]@{Id='old';State=if($s.Fault -ceq 'OldRunning'){'Running'}else{'Off'}}};return [pscustomobject]@{Id=if($s.Fault -ceq 'VmId'){'00000000-0000-0000-0000-000000000000'}else{'4fd64c9b-5e10-401a-a834-d3996200e315'};Name='CNG-A7-Disposable-Offline-20261028';State='Off'}}
    function Get-VMHardDiskDrive {param($VM,$ErrorAction);return [pscustomobject]@{Path=if($s.Fault -ceq 'Disk'){'D:\wrong.avhdx'}else{'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'}}}
    function Get-VMNetworkAdapter {param($VM,$ErrorAction);if(($VM.Id -ceq 'old' -and $s.Fault -ceq 'OldConnected') -or ($VM.Id -cne 'old' -and $s.Fault -ceq 'NIC')){return [pscustomobject]@{SwitchName='Internet'}}}
    function Get-VMDvdDrive {param($VM,$ErrorAction);return [pscustomobject]@{Path=if($s.Fault -ceq 'DVD'){'D:\disk.iso'}else{''}}}
    function Get-VMSnapshot {param($VM,$ErrorAction);if($VM.Id -ceq 'old'){return [pscustomobject]@{Id=if($s.Fault -ceq 'OldCheckpoint'){'wrong'}else{'ab477f2d-9128-49e1-925b-4986a78e5d5b'}}};return [pscustomobject]@{Id=if($s.Fault -ceq 'Checkpoint'){'wrong'}else{'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'};Name='A7-Clean-Win11-Offline-Baseline'}}
    $g=Assert-CngS5157V2HostExactVm 'Off';HEqual $g.State 'Off'
    foreach($fault in @('VmId','Disk','NIC','DVD','Checkpoint','OldCheckpoint','OldConnected','OldRunning')){$s.Fault=$fault;HReject {Assert-CngS5157V2HostExactVm 'Off'}}
}
HEqual $script:ActualOsCalls 0
Write-Host ('A750P0_SECURITY5157_V2_HOST_ACTION_PURE_CHECKS='+$script:HostCases)
Write-Host 'A750P0_SECURITY5157_V2_HOST_ACTION_REAL_OS_API_CALLS=0'
