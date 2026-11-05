# Full production HOST body with one test-only control-root regex mapping.
# All effect boundaries are fake. No remote ScriptBlock is executed.
[CmdletBinding()]
param([switch]$KeepFixtures)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'test_a750p0_audit_lease_expiry_v1_host.ps1') -FixturesOnly
$script:checks=0;$script:scenarios=0;$script:fixtureRoots=New-Object 'Collections.Generic.List[string]'
$script:ActionSandbox=Join-Path (Get-AleHostTestTempRoot) ('audit-lease-expiry-v1-host-action-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($script:ActionSandbox)|Out-Null
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1'),[ref]$tokens,[ref]$errors)
if(@($errors).Count){throw 'HOST_ACTION_PARSE'}
$original=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Invoke-CFA1HostAction'})[0].Extent.Text
$literal="'^C:\\CDKTemp\\CNG-Diagnostic-Continuation-[a-f0-9]{32}$'"
if(([regex]::Matches($original,[regex]::Escape($literal))).Count -ne 1){throw 'HOST_ACTION_TEST_REQUIRES_ONE_PATH_LITERAL'}
$mappedLiteral="'"+[regex]::Escape($script:ActionSandbox)+"$'"
$mapped=$original.Replace($literal,$mappedLiteral)
if($mapped.Replace($mappedLiteral,$literal) -cne $original){throw 'HOST_ACTION_NONPATH_DELTA'}
. ([scriptblock]::Create($mapped))
function Check {param([bool]$Condition,[string]$Label);$script:checks++;if(-not $Condition){throw ('ALE_ACTION_ASSERT:'+ $script:scenario+':'+$Label)}}
function ConvertTo-FixtureRemoteOutput {param($Value);return [Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($Value,64))}
function Get-FixtureArtifact {param([string]$Suffix);return [IO.File]::ReadAllText((Join-Path $script:fixture.Root ($script:fixture.Tag+'-'+$Suffix+'.json')))|ConvertFrom-CFA1Json}
function Add-Type {throw 'FORBIDDEN_REAL_NATIVE_COMPILE'}
function Start-Process {throw 'FORBIDDEN_REAL_PROCESS'}
function Get-Credential {throw 'FORBIDDEN_REAL_CREDENTIAL'}
function Get-CFA1PolicySnapshot {throw 'FORBIDDEN_REAL_POLICY_QUERY'}
function Set-CFA1ConnectionPolicy {throw 'FORBIDDEN_REAL_POLICY_SET'}
function Get-WinEvent {throw 'FORBIDDEN_REAL_EVENT_QUERY'}
function Import-Module {throw 'FORBIDDEN_REAL_IMPORT'}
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
    $value=Clone-Host $script:fixture.Memory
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
        if($script:scenario -cnotin @('writers-unsettled','native-load-fails','start-process-fails')){Check ($script:fixture.Order.Contains('restore')) 'RESTORE_BEFORE_OFF'}
        Check ($script:fixture.Order.Contains('query-final')) 'INDEPENDENT_QUERY_BEFORE_OFF'
        $persist=Get-FixtureArtifact 'recovery-before-off'
        Check ($persist.RecoveryPersisted -eq $false) 'RECOVERY_RECORD_WRITTEN_BEFORE_OFF'
        if($script:scenario -cin @('writers-unsettled','native-load-fails','start-process-fails')){Check (-not $persist.RestoreAttempted -and -not $persist.PolicyRestored) 'UNKNOWN_WRITER_CANNOT_RESTORE_OR_CLAIM'}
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

function New-ActionFixture {
 param([string]$Scenario,[string]$Mode='RestoreRehearsal')
 $script:scenario=$Scenario;$script:scenarios++
 $data=New-AleHostFixture $Mode ([guid]::NewGuid().ToString('N'));$nonce=$data.Operation.Nonce;$root=$script:ActionSandbox;$tag='audit-lease-expiry-v1-'+$nonce
 $operation=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_OPERATION';Nonce=$nonce;Mode=$Mode;VmId='4fd64c9b-5e10-401a-a834-d3996200e315';ExpectedGuestSid=$data.Operation.ExpectedGuestSid;GuestStageRoot=$data.Operation.GuestStageRoot;AutomaticRetry=$false;ProductionAuthorized=$false;Payload=$data.Operation.Payload;RehearsalReceiptPath='';RehearsalReceiptSha256=''}
 if($Mode -ceq 'LeaseExpiryWhileAlive'){$operation.RehearsalReceiptPath=$script:acceptedRehearsalPath;$operation.RehearsalReceiptSha256=(Get-FileHash -LiteralPath $script:acceptedRehearsalPath -Algorithm SHA256).Hash}
 $inputRoot=Join-Path $root ($tag+'-input');[IO.Directory]::CreateDirectory($inputRoot)|Out-Null
 foreach($row in $operation.Payload){[IO.File]::Copy((Join-Path $PSScriptRoot ('wfp_lab/'+$row.Name)),(Join-Path $inputRoot $row.Name))}
 $path=Join-Path $root ($tag+'-operation.json');Write-CFA1HostNewJson $path $operation
 $mem=[pscustomobject]@{Startup=4294967296L;Minimum=536870912L;Maximum=1099511627776L;DynamicMemoryEnabled=$false;Buffer=20;Priority=50}
 $script:fixture=[pscustomobject]@{Data=$data;Root=$root;Tag=$tag;OperationPath=$path;OperationHash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash;Operation=$operation;Before=$data.Before;Coordinator=$data.Launch;Session=[pscustomobject]@{FakeSession=$nonce};
 Memory=$mem;OriginalMemory=(Clone-Host $mem);VmState='Off';Order=(New-Object 'Collections.Generic.List[string]');GuardCount=0;LaunchCount=0;StopCount=0;ObserveCount=0;PollWaitCount=0;RequestHash=$null;Request=$null}
}
function Invoke-ActionRemote {
 param($Session,[scriptblock]$ScriptBlock,[object[]]$ArgumentList)
 Check ([object]::ReferenceEquals($Session,$script:fixture.Session)) 'FAKE_SESSION'
 $f=$script:fixture;$t=$ScriptBlock.ToString()
 if($t.Contains('CFA1_UPLOAD_EXACT_GUEST')){$f.Order.Add('upload');Check (@($ArgumentList[2]).Count -eq 5) 'FIVE_PASSIVE_SOURCE_PAYLOAD';if($script:scenario -ceq 'upload-fails'){throw 'FAKE_UPLOAD'};return}
 if($t.Contains('CFA1_GUEST_RECOVERY_ARGUMENTS')){
   if($ArgumentList[4] -ceq 'Restore'){
    $f.Order.Add('restore');Check ($ArgumentList[5] -ceq $f.Data.RequestHash) 'EXACT_REQUEST_RECOVERY'
    if($script:scenario -ceq 'restore-throws'){throw 'FAKE_RESTORE'}
    return [pscustomobject]@{Success=$true;PrimaryError=$null;CleanupErrors=@();PolicyRestored=$true;FinalSnapshot=(New-TestSnapshot 4);Decision=$(if($script:scenario -ceq 'fallback-set'){'RestoreLease'}else{'AlreadyOriginal'});SetAttempted=($script:scenario -ceq 'fallback-set')}
   }
   $f.ObserveCount++;if($f.ObserveCount -eq 1){$f.Order.Add('observe-before');$s=Clone-Host $f.Before;$s|Add-Member NoteProperty PSComputerName FAKE;return $s}
   $f.Order.Add('query-final');if($script:scenario -ceq 'query-drift'){return New-TestSnapshot 2};return New-TestSnapshot 4
 }
 if($t.Contains('CFA1_LAUNCH_REQUEST_HASH')){
   $f.Order.Add('launch');$f.LaunchCount++;$f.RequestHash=$ArgumentList[4];$f.Request=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ArgumentList[3]))|ConvertFrom-CFA1Json
   Check ($f.RequestHash -ceq $f.Data.RequestHash) 'EXACT_REQUEST_10_FIELD_SERIALIZATION'
   if($script:scenario -ceq 'launch-fails'){throw 'FAKE_LAUNCH'}
   if($script:scenario -ceq 'native-load-fails'){throw 'ALE_LAUNCH_NATIVE_PARSE'}
   if($script:scenario -ceq 'start-process-fails'){throw 'ALE_TEST_START_PROCESS_FAILURE'}
   return $f.Coordinator
 }
 if($t.Contains('ALE_LAUNCH_IMAGE_OBSERVATION_UNAVAILABLE')){
   $f.Order.Add('image-observation');$image=New-AleHostImageObservation $f.Data
   if($script:scenario -ceq 'image-observation-extra'){$image|Add-Member NoteProperty Unknown 1}
   if($script:scenario -ceq 'image-observation-source'){$image.NativeLibrarySha256='0'*64}
   if($script:scenario -ceq 'image-observation-native'){$image.CoordinatorNativeIdentity.Pid++}
   if($script:scenario -ceq 'image-observation-path'){$image.CoordinatorMainModuleIdentity.ImagePath='C:\Windows\other.exe'}
   return $image
 }
 if($t.Contains('CFA1_EVIDENCE_STAGE')){
   $f.Order.Add('evidence')
   if($script:scenario -cin @('native-load-fails','start-process-fails')){
    $partial=Clone-Host $f.Data.Envelope;$partial.Files=@($partial.Files|Where-Object {$_.Name -ceq 'request.json'})
    $partial.CoordinatorExited=$false;$partial.CoordinatorExitCode=$null;$partial.WatchdogExited=$false;$partial.WatchdogExitCode=$null;$partial.CoordinatorIdentity=$null;$partial.WatchdogIdentity=$null;$partial.Runtime=$null
    return $partial
   }
   return $f.Data.Envelope
 }
 if($t.Contains('WatchdogFinished=') -and $t.Contains('CoordinatorExited=')){
   $f.Order.Add('status');if($script:scenario -ceq 'writers-unsettled'){throw 'FAKE_STATUS'}
   return [pscustomobject]@{CoordinatorExited=$true;WatchdogFinished=$true;ResultWritten=$false}
 }
 if($t.Contains('cancel.request.json') -and $t.Contains('WatchdogCompletionVerified')){
   $f.Order.Add('cancel');return [pscustomobject]@{NativeCompletionVerified=$false;CoordinatorCompletionVerified=($script:scenario -cnotin @('native-load-fails','start-process-fails'));WatchdogCompletionVerified=($script:scenario -cnotin @('writers-unsettled','native-load-fails','start-process-fails'))}
 }
 throw 'FORBIDDEN_UNMOCKED_REMOTE_SCRIPT'
}
function Invoke-Command {
 [CmdletBinding()]param($Session,[scriptblock]$ScriptBlock,[object[]]$ArgumentList,[switch]$AsJob)
 Check $AsJob.IsPresent 'BOUNDED_REMOTE_JOB_ONLY'
 $output=$null;$failure=$null;try{$output=Invoke-ActionRemote $Session $ScriptBlock $ArgumentList}catch{$failure=$_.Exception.Message}
 return [pscustomobject]@{FixtureRemote=$true;State='Completed';Output=(ConvertTo-FixtureRemoteOutput $output);Failure=$failure;Timeout=$false}
}
$secure=ConvertTo-SecureString 'INERT_NOT_A_REAL_PASSWORD' -AsPlainText -Force
$credential=New-Object PSCredential('INERT_TEST_CREDENTIAL',$secure)
try{
 New-ActionFixture 'good-rehearsal';$r=Invoke-CFA1HostAction $credential $script:fixture.Root $script:fixture.OperationPath $script:fixture.OperationHash
 Check ($r.RehearsalAccepted -and -not $r.SampleAccepted -and $r.Recovery.GuestRestoreResult.Decision -ceq 'AlreadyOriginal' -and -not $r.Recovery.GuestRestoreResult.SetAttempted) 'REHEARSAL_ORIGINAL_FAILURE_ACCEPTED_SEPARATELY'
 $script:acceptedRehearsalPath=Join-Path $script:fixture.Root ($script:fixture.Tag+'-finished.json')
 New-ActionFixture 'good-expiry' 'LeaseExpiryWhileAlive';$r=Invoke-CFA1HostAction $credential $script:fixture.Root $script:fixture.OperationPath $script:fixture.OperationHash
 Check ($r.SampleAccepted -and -not $r.RehearsalAccepted -and $r.Recovery.PolicyRestored -and $r.Recovery.VmOffConfirmed -and $r.Recovery.MemoryRestored) 'SAME_SOURCE_TARGET_ACCEPTED'
 $prior=Read-CngAleHostOriginalJson $script:acceptedRehearsalPath;$priorTag='audit-lease-expiry-v1-'+$prior.Nonce
 foreach($fault in @('missing-export','memory-original','recovery-original','vm-original','ticket-scope','image-original','image-missing')){
   $path=$script:acceptedRehearsalPath
   if($fault -ceq 'missing-export'){$path=Join-Path (Join-Path $script:ActionSandbox ($priorTag+'-evidence')) 'watchdog-mutation.json'}
   if($fault -ceq 'memory-original'){$path=Join-Path $script:ActionSandbox ($priorTag+'-memory-restored.json')}
   if($fault -ceq 'recovery-original'){$path=Join-Path $script:ActionSandbox ($priorTag+'-recovery-before-off.json')}
   if($fault -ceq 'vm-original'){$path=Join-Path $script:ActionSandbox ($priorTag+'-after.json')}
   if($fault -cin @('image-original','image-missing')){$path=Join-Path $script:ActionSandbox ($priorTag+'-launch-image-observation.json')}
   $originalBytes=[IO.File]::ReadAllBytes($path)
   try{
     if($fault -cin @('missing-export','image-missing')){[IO.File]::Delete($path)}else{
       $value=[Text.Encoding]::UTF8.GetString($originalBytes)|ConvertFrom-CFA1Json
       switch($fault){'memory-original' {$value.Memory.Priority++};'recovery-original' {$value.IndependentFinalSnapshot=New-TestSnapshot 2};'vm-original' {$value.Adapters=1};'ticket-scope' {$value.ProductionAuthorized=$true};'image-original' {$value.CoordinatorMainModuleIdentity.ImagePath='C:\Windows\other.exe'}}
       [IO.File]::WriteAllBytes($path,[Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Depth 64 -Compress)))
     }
     New-ActionFixture ('prerequisite-'+$fault) 'LeaseExpiryWhileAlive';$threw=$false
     try{$null=Invoke-CFA1HostAction $credential $script:fixture.Root $script:fixture.OperationPath $script:fixture.OperationHash}catch{$threw=$true}
     Check ($threw -and $script:fixture.LaunchCount -eq 0 -and -not $script:fixture.Order.Contains('start')) 'PREREQUISITE_ORIGINAL_REJECTS_BEFORE_VM_START'
     if($fault -cin @('missing-export','image-missing')){Check (-not [IO.File]::Exists($path)) 'ORIGINAL_EXPORT_NOT_RECREATED'}
   }finally{[IO.File]::WriteAllBytes($path,$originalBytes)}
 }
 foreach($scenario in @('image-observation-extra','image-observation-source','image-observation-native','image-observation-path','upload-fails','launch-fails','native-load-fails','start-process-fails','writers-unsettled','fallback-set','restore-throws','query-drift','normal-off-fails','set-memory-partial','start-partial','isolation-connected','memory-readback-Startup','memory-readback-Minimum','memory-readback-Maximum','memory-readback-DynamicMemoryEnabled','memory-readback-Buffer','memory-readback-Priority')){
   New-ActionFixture $scenario;$threw=$false;try{$null=Invoke-CFA1HostAction $credential $script:fixture.Root $script:fixture.OperationPath $script:fixture.OperationHash}catch{$threw=$true}
   Check $threw 'FAULT_MUST_REJECT';$finished=Get-FixtureArtifact 'finished';Check (-not $finished.RehearsalAccepted -and -not $finished.SampleAccepted) 'FAULT_NEVER_ACCEPTS'
   if($scenario -ceq 'writers-unsettled'){Check (-not $script:fixture.Order.Contains('restore') -and -not $finished.Recovery.PolicyRestored -and $finished.EmergencyVmOff) 'WRITER_UNKNOWN_PREVENTS_SET_BEFORE_CONTAINMENT'}
   if($scenario -cin @('native-load-fails','start-process-fails')){
    $expected=$(if($scenario -ceq 'native-load-fails'){'ALE_LAUNCH_NATIVE_PARSE'}else{'ALE_TEST_START_PROCESS_FAILURE'})
    Check ($finished.PrimaryError -ceq $expected -and $finished.Recovery.PrimaryError -ceq $expected) 'EARLY_LAUNCH_PRIMARY_PRESERVED'
    Check (-not $script:fixture.Order.Contains('restore') -and -not $finished.Recovery.RestoreAttempted -and -not $finished.Recovery.PolicyRestored -and -not $finished.Recovery.CoordinatorCompletionVerified -and -not $finished.Recovery.WatchdogCompletionVerified -and $finished.EmergencyVmOff) 'ABSENT_OR_AMBIGUOUS_WRITER_UNVERIFIED_NO_FALLBACK'
    Check ($finished.Recovery.RecoveryPersisted -and $script:fixture.Order.IndexOf('cancel') -lt $script:fixture.Order.IndexOf('query-final') -and $script:fixture.Order.IndexOf('query-final') -lt $script:fixture.Order.IndexOf('evidence') -and $script:fixture.Order.IndexOf('evidence') -lt $script:fixture.Order.IndexOf('off')) 'EARLY_LAUNCH_RECOVERY_PERSISTED_BEFORE_CONTAINMENT'
    Check (($finished.Recovery.CleanupErrors -join '|') -notmatch 'cannot be retrieved|not been set|RECOVERY_PERSIST:') 'NO_UNDEFINED_GLOBAL_OR_PERSIST_ERROR_MASKS_PRIMARY'
    $partial=Get-FixtureArtifact 'recovery-returned'
    Check (-not $partial.CoordinatorExited -and $null -eq $partial.Runtime -and $null -eq $partial.CoordinatorIdentity -and @($partial.Files).Count -eq 1 -and $partial.Files[0].Name -ceq 'request.json') 'PARTIAL_RAW_REQUEST_SAVED_WITHOUT_INVENTED_IDENTITY'
    Check (-not [IO.File]::Exists((Join-Path $script:fixture.Root ($script:fixture.Tag+'-returned.json'))) -and -not [IO.File]::Exists((Join-Path $script:fixture.Root ($script:fixture.Tag+'-launch-image-observation.json')))) 'FAILED_LAUNCH_CANNOT_CREATE_ACCEPTED_RETURN_OR_IMAGE_OBSERVATION'
   }
   if($scenario -like 'memory-readback-*'){Check (-not $finished.Recovery.MemoryRestored) 'ALL_SIX_MEMORY_FIELDS_CHECKED'}
   if($scenario -cnotin @('isolation-connected')){Check ($script:fixture.VmState -ceq 'Off') 'OFF_AFTER_FAILURE'}
 }
}finally{if(-not $KeepFixtures -and [IO.Directory]::Exists($script:ActionSandbox)){[IO.Directory]::Delete($script:ActionSandbox,$true)}}
if($KeepFixtures){Write-Output ('FAKE_ARTIFACT_ROOT='+$script:ActionSandbox)}
Write-Output ('ALE1 HOST action FAKE lifecycle tests passed: '+$script:checks+' assertions / '+$script:scenarios+' scenarios; one test path literal mapped; RemoteBlocksExecuted=0;PolicyCalls=0;VmCalls=0;NetworkCalls=0')
