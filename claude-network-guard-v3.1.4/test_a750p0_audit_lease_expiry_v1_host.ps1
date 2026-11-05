# Pure data-only HOST admission fixtures. Original watchdog core uses FAKE
# Query/Set/held identity/clock callbacks. No native declarations are compiled.
[CmdletBinding()]
param([switch]$FixturesOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:HostFixtureOnly=$FixturesOnly
$script:HostTestOriginalPath=$PSCommandPath
. (Join-Path $PSScriptRoot 'test_a750p0_audit_lease_expiry_v1_watchdog.ps1') -FixturesOnly
. (Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1')
$script:HostChecks=0
function Get-AleHostTestTempRoot {
    $testSourceRoot=[IO.Path]::GetDirectoryName($script:HostTestOriginalPath)
    if($testSourceRoot.StartsWith('\\wsl.localhost\',[StringComparison]::OrdinalIgnoreCase) -or $testSourceRoot.StartsWith('\\wsl$\',[StringComparison]::OrdinalIgnoreCase)){
        $parts=$testSourceRoot.Substring(2).Split([char]92);return ('\\'+$parts[0]+'\'+$parts[1]+'\tmp')
    }
    return [IO.Path]::GetTempPath()
}
function Check-Host {param([bool]$Value,[string]$Label);$script:HostChecks++;if(-not $Value){throw ('ALE_HOST_ASSERT:'+ $Label)}}
function Reject-Host {param([scriptblock]$Action,[string]$Label,[string]$Expected='');$script:HostChecks++;try{& $Action}catch{if($Expected -and $_.Exception.Message -cne $Expected){throw};return};throw ('ALE_HOST_EXPECTED_REJECT:'+ $Label)}
# Clone typed fixture objects without changing their numeric widths. PS7 JSON
# parsing turns even a small Int32 PID into Int64; the real WinPS5.1 recovery
# operation deliberately requires the original Int32 coordinator PID.
function Clone-Host {param($Value);return [Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($Value,64))}
function New-AleHostFixture {
    param([string]$Mode='LeaseExpiryWhileAlive',[string]$Nonce=('a'*32))
    $op=New-TestOperation;$op.Nonce=$Nonce;$op.StageRoot='C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+$Nonce
    $payload=New-Object 'Collections.Generic.List[object]';$hs=@{}
    foreach($name in @('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1')){
        $bytes=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot ('wfp_lab/'+$name)));$hash=Get-CFA1HostSha256 $bytes;$hs[$name]=$hash;$payload.Add([pscustomobject]@{Name=$name;Bytes=$bytes.Length;Sha256=$hash})
    }
    $binding=New-CngAleSourceBinding $hs $hs['A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1'] @($payload.ToArray())
    $op.NativeLibrarySha256=$binding.NativeLibrarySha256;$op.RunnerSha256=$binding.RunnerSha256;$op.WatchdogSha256=$binding.WatchdogSha256;$op.GuestScriptSha256=$binding.GuestScriptSha256
    $oph=Get-CFA1HostSha256 ([Text.Encoding]::UTF8.GetBytes(($op|ConvertTo-Json -Depth 48 -Compress)))
    $ending='LeaseExpired';if($Mode -ceq 'RestoreRehearsal'){$ending='ParentExited'}
    $h=New-TestHarness $op $ending;$ob=New-CngAleObservation $op $h.Hash;$backend=New-CngAleObservationBackend $h.Backend $ob
    $finished=Invoke-CFA1WatchdogCore $op $h.Hash $Nonce $backend
    Add-CngAleObservationEvent $ob 'ObservationPublicationAttempt' '' $null $null
    $observation=Complete-CngAleObservation $ob
    # Rebind the pure seam's arbitrary F*64 operation hash to the exact fixture
    # serialization. No actual file/evidence is repaired by production code.
    $finished=($finished|ConvertTo-Json -Depth 48 -Compress).Replace(('F'*64),$oph)|ConvertFrom-CFA1Json
    $observation=($observation|ConvertTo-Json -Depth 48 -Compress).Replace(('F'*64),$oph)|ConvertFrom-CFA1Json
    $request=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST';Nonce=$Nonce;Mode=$Mode;ExpectedGuestSid=$op.ExpectedGuestSid;ExpectedBefore=$op.Before;NativeLibrarySha256=$op.NativeLibrarySha256;WatchdogSha256=$op.WatchdogSha256;GuestScriptSha256=$op.GuestScriptSha256;RunnerSha256=$op.RunnerSha256;HostScriptSha256=$binding.HostModuleSha256}
    $requestHash=Get-CFA1HostSha256 ([Text.Encoding]::UTF8.GetBytes(($request|ConvertTo-Json -Depth 48 -Compress)))
    $decoded=@{'request.json'=$request;'watchdog-operation.json'=$op;'watchdog-finished.json'=$finished;'watchdog-observation.json'=$observation}
    foreach($r in $h.State.Records){$name='watchdog-'+$r.Kind+'.json';if($r.Kind -ceq 'cancel'){$name='cancel.request.json'};$decoded[$name]=($r.Value|ConvertTo-Json -Depth 48 -Compress).Replace(('F'*64),$oph)|ConvertFrom-CFA1Json}
    $decoded['enable.request.json']=[pscustomobject]@{Schema='CNG_CFA1_ENABLE_REQUEST_V1';Nonce=$Nonce;OperationSha256=$oph}
    $decoded['coordinator-enabled.json']=[pscustomobject]@{Schema='CNG_CFA1_COORDINATOR_ENABLED_V1';Nonce=$Nonce;OperationSha256=$oph;Snapshot=(New-TestSnapshot 2)}
    $launch=[pscustomobject]@{Pid=$op.ParentPid;CreatedFileTime=$op.ParentCreatedFileTime;ImagePath=$op.ParentImagePath}
    $ack=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG';Nonce=$Nonce;OperationSha256=$oph;CoordinatorIdentity=$launch;WatchdogIdentity=$finished.WatchdogIdentity;
        FinishedSha256=(Get-CFA1HostSha256 ([Text.Encoding]::UTF8.GetBytes(($finished|ConvertTo-Json -Depth 48 -Compress))));ObservationSha256=(Get-CFA1HostSha256 ([Text.Encoding]::UTF8.GetBytes(($observation|ConvertTo-Json -Depth 48 -Compress))));
        Snapshot=(New-TestSnapshot 0);Utc='2026-11-05T00:00:00.0000000Z';Ticks=[long]($observation.Events[-1].Ticks+1);Frequency=$observation.Frequency;SelfAlive=$true;NativeAttempted=$false;StopSent=$false;CancellationSent=$false}
    $accepted=($Mode -ceq 'LeaseExpiryWhileAlive');$classification='FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE_ACCEPTED';if(-not $accepted){$classification='REHEARSAL_INTENTIONAL_COORDINATOR_EXIT'}
    $result=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT';Nonce=$Nonce;Mode=$Mode;Success=$accepted;SampleAccepted=$accepted;LeaseExpiryWhileAliveSampleAccepted=$accepted;Classification=$classification;RequestSha256=$requestHash;OperationSha256=$oph;
        Before=$op.Before;EnabledSnapshot=(New-TestSnapshot 2);FinalSnapshot=$(if($accepted){New-TestSnapshot 0}else{$null});WatchdogPrepared=$true;WatchdogEnabled=$true;WatchdogFinished=$(if($accepted){$finished}else{$null});WatchdogObservation=$(if($accepted){$observation}else{$null});CoordinatorAfterWatchdog=$(if($accepted){$ack}else{$null});WatchdogExitCode=$(if($accepted){0}else{$null});WatchdogCompletionVerified=$accepted;
        PolicyObservedOriginal=$accepted;PolicyRestored=$accepted;PacketDropUnchanged=$accepted;AuditPolicyChangedByLease=$true;AuditPolicyMutationMayHaveHappened=$true;NativeAttempted=$false;NativeCompletion='Unverified';CancellationRequested=$false;FallbackRestore=$null;PrimaryError=$null;CleanupErrors=@();UniversalProcessSurvivalProven=$false;OsHardDeadlineProven=$false;ProductionReady=$false}
    if($accepted){$decoded['coordinator-after-watchdog.json']=$ack;$decoded['result.json']=$result}else{$decoded['rehearsal-exit.json']=$result}
    $runtime=[pscustomobject]@{WindowsVersion='10.0.26200.7171';PowerShellVersion='5.1.26100.7171';PSEdition='Desktop';ImagePath=$launch.ImagePath;ImageBytes=123456;ImageSha256=('E'*64);ImageFileVersion='10.0.26100.1';CoordinatorIdentity=$launch;WatchdogIdentity=$finished.WatchdogIdentity}
    $env=[pscustomobject]@{Nonce=$Nonce;Files=@();CoordinatorExited=$true;CoordinatorExitCode=$(if($accepted){0}else{73});WatchdogExited=$true;WatchdogExitCode=0;CoordinatorIdentity=$launch;WatchdogIdentity=$finished.WatchdogIdentity;Runtime=$runtime}
    foreach($name in @('request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json','coordinator-after-watchdog.json','rehearsal-exit.json','result.json')){
        if(-not $decoded.Contains($name)){continue};$raw=[Text.Encoding]::UTF8.GetBytes(($decoded[$name]|ConvertTo-Json -Depth 64 -Compress));$env.Files+=@([pscustomobject]@{Name=$name;Bytes=$raw.Length;Sha256=(Get-CFA1HostSha256 $raw);ContentBase64=[Convert]::ToBase64String($raw)})
    }
    return [pscustomobject]@{Decoded=$decoded;Operation=[pscustomobject]@{Nonce=$Nonce;Mode=$Mode;ExpectedGuestSid=$op.ExpectedGuestSid;GuestStageRoot=$op.StageRoot;Payload=@($payload.ToArray())};Before=$op.Before;Launch=$launch;OpHash=$oph;Envelope=$env;RequestHash=$requestHash;SourceBinding=$binding}
}
function Admit-AleHostFixture {param($F);Assert-CFA1HostExperimentEvidence $F.Decoded $F.Operation $F.Before $F.Launch $F.OpHash $F.Envelope.CoordinatorExitCode $F.Envelope $F.RequestHash $F.SourceBinding}

function New-AleHostImageObservation {
    param($F)
    $coordinator=Clone-Host $F.Launch;$watchdog=Clone-Host $F.Envelope.WatchdogIdentity
    $coordinatorMain=Clone-Host $coordinator;$coordinatorMain.ImagePath='C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe'
    $watchdogMain=Clone-Host $watchdog;$watchdogMain.ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    return [pscustomobject]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_LAUNCH_IMAGE_OBSERVATION';Nonce=$F.Operation.Nonce;NativeLibrarySha256=$F.SourceBinding.NativeLibrarySha256;CoordinatorMainModuleIdentity=$coordinatorMain;CoordinatorNativeIdentity=$coordinator;WatchdogMainModuleIdentity=$watchdogMain;WatchdogNativeIdentity=$watchdog}
}

if($script:HostFixtureOnly){return}
# Import only the actual nested data validators, never their remote blocks.
$tok=$null;$err=$null;$hostAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1'),[ref]$tok,[ref]$err)
foreach($name in @('Assert-CngAleUploadName','Assert-CngAleStageEntries','Assert-CngAleRecoveryProperties','Assert-CngAleRecoveryIntent','Test-CngAleEvidencePublicationReady')){
 $node=@($hostAst.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object {$_.Name -ceq $name})
 Check-Host ($node.Count -eq 1) ('single production nested validator '+$name)
 . ([scriptblock]::Create($node[0].Extent.Text))
}
for($mask=0;$mask -lt 16;$mask++){
 $ready=Test-CngAleEvidencePublicationReady ([bool]($mask -band 1)) ([bool]($mask -band 2)) ([bool]($mask -band 4)) ([bool]($mask -band 8))
 Check-Host ($ready -eq ($mask -eq 15)) ('publication requires held death and both complete files: '+$mask)
}
$imageFunctions=@($hostAst.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-CngAleProcessImageIdentity'},$true))
Check-Host ($imageFunctions.Count -eq 2) 'both actual Guest and HOST image-binding definitions retained'

# Execute the actual remote launch only through declaration load / a throwing
# process fake. Restricted Process policy is restored in finally; no API runs.
function Test-AleHostPinnedDefinitionLaunch {
 param($HostAst)
 $launchNodes=@($HostAst.FindAll({param($n) $n -is [Management.Automation.Language.ScriptBlockExpressionAst] -and $null -ne $n.ScriptBlock.ParamBlock -and $n.Extent.Text.Contains('CFA1_LAUNCH_REQUEST_HASH')},$true))
 $cancelNodes=@($HostAst.FindAll({param($n) $n -is [Management.Automation.Language.ScriptBlockExpressionAst] -and $null -ne $n.ScriptBlock.ParamBlock -and $n.Extent.Text.Contains('$coordinatorDone=')},$true))
 Check-Host ($launchNodes.Count -eq 1 -and $cancelNodes.Count -eq 1) 'actual unique launch and cancellation remote blocks extracted'
 $launchBlock=$launchNodes[0].ScriptBlock.GetScriptBlock();$cancelBlock=$cancelNodes[0].ScriptBlock.GetScriptBlock()
 $null=Get-ExecutionPolicy -Scope Process # Load the cmdlet before restricting module file imports.
 $priorPolicy=$env:PSExecutionPolicyPreference;$priorLocal=$env:LOCALAPPDATA;$priorComputer=$env:COMPUTERNAME
 $names=@('CFA1HostCoordinator','CngAleHostWatchdog','CngAleHostWatchdogIdentity','CngAleHostRuntime','CngAleHostCoordinatorIdentity','CngAleHostImageObservation','AleMockNativePath','AleMockInitialized','AleMockPinHeld')
 $saved=@{};foreach($name in $names){$saved[$name]=Get-Variable -Scope Global -Name $name -ErrorAction SilentlyContinue}
 $sandbox=Join-Path (Get-AleHostTestTempRoot) ('audit-lease-native-load-fix-'+[guid]::NewGuid().ToString('N'))
 $null=[IO.Directory]::CreateDirectory($sandbox)
 $script:AleLaunchProcessCalls=0;$script:AleLaunchReparsePath=$null
 function Start-Process {
  [CmdletBinding()]param($FilePath,$ArgumentList,[switch]$PassThru,$WindowStyle)
  $script:AleLaunchProcessCalls++;throw 'ALE_TEST_START_PROCESS_FAILURE'
 }
 function Get-Item {
  [CmdletBinding()]param($LiteralPath,[switch]$Force)
  if($LiteralPath -ceq $script:AleLaunchReparsePath){return [pscustomobject]@{Attributes=[IO.FileAttributes]::ReparsePoint}}
  Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
 }
 try{
  $env:PSExecutionPolicyPreference='Restricted';$env:LOCALAPPDATA=$sandbox
  Check-Host ((Get-ExecutionPolicy -Scope Process) -ceq 'Restricted' -and (Get-ExecutionPolicy) -ceq 'Restricted') 'mocked declaration import runs under Restricted Process policy'
  $uploadNodes=@($HostAst.FindAll({param($n) $n -is [Management.Automation.Language.ScriptBlockExpressionAst] -and $null -ne $n.ScriptBlock.ParamBlock -and $n.Extent.Text.Contains('CFA1_UPLOAD_EXACT_GUEST')},$true))
  Check-Host ($uploadNodes.Count -eq 1) 'actual upload block initializes session before any launch dispatch'
  foreach($name in $names){Remove-Variable -Scope Global -Name $name -ErrorAction SilentlyContinue}
  $env:COMPUTERNAME='ALE_MOCK_REJECT';$uploadError=$null
  try{& $uploadNodes[0].ScriptBlock.GetScriptBlock() 'INERT_REJECTED_ROOT' ('a'*32) @() 'INERT_REJECTED_SID'}catch{$uploadError=$_.Exception.Message}
  Check-Host ($uploadError -ceq 'CFA1_UPLOAD_EXACT_GUEST') 'upload guard refuses before all IO and effects'
  foreach($name in $names[0..5]){Check-Host ($null -eq (Get-Variable -Scope Global -Name $name -ErrorAction Stop).Value) ('session held global initialized before possible undispatched launch '+$name)}
  $undispatched=& $cancelBlock $sandbox ('a'*32)
  Check-Host (-not $undispatched.CoordinatorCompletionVerified -and -not $undispatched.WatchdogCompletionVerified) 'undispatched or timed out launch remains unsettled'
  foreach($fault in @('start-process','native-missing','hash','parse','reparse-file','reparse-parent','missing-initializer','duplicate-initializer','initialize-throws','request-hash')){
   $nonce=[guid]::NewGuid().ToString('N');$root=Join-Path $sandbox ('CNG-Audit-Lease-Expiry-V1-'+$nonce);$null=[IO.Directory]::CreateDirectory($root)
   $nativePath=Join-Path $root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1';$guestPath=Join-Path $root 'A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1'
   $source=@'
throw 'ALE_TEST_TOP_LEVEL_BODY_MUST_NOT_RUN'
function Initialize-CFA1Native {
 $global:AleMockInitialized++
 try{$writer=[IO.File]::Open($global:AleMockNativePath,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite);$writer.Dispose()}
 catch [IO.IOException] {$global:AleMockPinHeld=$true}
 if(-not $global:AleMockPinHeld){throw 'ALE_TEST_NATIVE_PIN_NOT_HELD'}
}
function Unused-CFA1Mock {throw 'ALE_TEST_UNUSED_DEFINITION_MUST_NOT_RUN'}
'@
   switch($fault){
    'parse' {$source='function Initialize-CFA1Native {'}
    'missing-initializer' {$source="throw 'ALE_TEST_TOP_LEVEL_BODY_MUST_NOT_RUN'; function Other-Mock {}"}
    'duplicate-initializer' {$source+="`nfunction Initialize-CFA1Native {}"}
    'initialize-throws' {$source="throw 'ALE_TEST_TOP_LEVEL_BODY_MUST_NOT_RUN'; function Initialize-CFA1Native {throw 'ALE_TEST_INITIALIZE_FAILURE'}"}
   }
   [IO.File]::WriteAllText($nativePath,$source);[IO.File]::WriteAllText($guestPath,"throw 'ALE_TEST_GUEST_FILE_MUST_NOT_RUN'")
   $nativeHash=(Get-FileHash -LiteralPath $nativePath -Algorithm SHA256).Hash;$guestHash=(Get-FileHash -LiteralPath $guestPath -Algorithm SHA256).Hash
   if($fault -ceq 'hash'){[IO.File]::AppendAllText($nativePath,"`n# modified after pin selection")}
   if($fault -ceq 'native-missing'){[IO.File]::Delete($nativePath)}
   $script:AleLaunchReparsePath=$null
   if($fault -ceq 'reparse-file'){$script:AleLaunchReparsePath=$nativePath};if($fault -ceq 'reparse-parent'){$script:AleLaunchReparsePath=$root}
   foreach($name in $names){Remove-Variable -Scope Global -Name $name -ErrorAction SilentlyContinue}
   $global:AleMockNativePath=$nativePath;$global:AleMockInitialized=0;$global:AleMockPinHeld=$false
   # An old function from policy observation cannot satisfy a missing import.
   function Initialize-CFA1Native {throw 'ALE_TEST_STALE_INITIALIZER_MUST_NOT_RUN'}
   $raw=[Text.Encoding]::UTF8.GetBytes('{}');$requestHash=Get-CFA1HostSha256 $raw;if($fault -ceq 'request-hash'){$requestHash='0'*64}
   $beforeCalls=$script:AleLaunchProcessCalls;$primary=$null
   try{& $launchBlock $root $nonce 'RestoreRehearsal' ([Convert]::ToBase64String($raw)) $requestHash $guestHash $nativeHash}catch{$primary=$_.Exception.Message}
   $expected=@{'start-process'='ALE_TEST_START_PROCESS_FAILURE';'hash'='ALE_LAUNCH_NATIVE_HASH';'parse'='ALE_LAUNCH_NATIVE_PARSE';'reparse-file'='ALE_LAUNCH_NATIVE_REPARSE';'reparse-parent'='ALE_LAUNCH_NATIVE_REPARSE';'missing-initializer'='ALE_LAUNCH_NATIVE_INITIALIZER';'duplicate-initializer'='ALE_LAUNCH_NATIVE_INITIALIZER';'initialize-throws'='ALE_TEST_INITIALIZE_FAILURE';'request-hash'='CFA1_LAUNCH_REQUEST_HASH'}
   if($fault -ceq 'native-missing'){Check-Host (-not [string]::IsNullOrWhiteSpace($primary) -and $primary -notmatch 'cannot be retrieved|not been set') 'missing native preserves IO primary'}else{Check-Host ($primary -ceq $expected[$fault]) ('actual launch primary '+$fault)}
   Check-Host ($script:AleLaunchProcessCalls-$beforeCalls -eq [int]($fault -ceq 'start-process')) ('real process boundary never crossed '+$fault)
   Check-Host ($global:AleMockInitialized -eq [int]($fault -ceq 'start-process') -and ($fault -cne 'start-process' -or $global:AleMockPinHeld)) ('only pinned initializer runs '+$fault)
   foreach($name in $names[0..5]){Check-Host ($null -eq (Get-Variable -Scope Global -Name $name -ErrorAction Stop).Value) ('early held global initialized '+$fault+':'+$name)}
   $cancel=& $cancelBlock $root $nonce
   Check-Host (-not $cancel.CoordinatorCompletionVerified -and -not $cancel.WatchdogCompletionVerified -and -not $cancel.NativeCompletionVerified) ('absent or ambiguous process remains unsettled '+$fault)
   $partial=& (Get-CFA1HostGuestEvidenceScript) $root $nonce
   Check-Host (-not $partial.CoordinatorExited -and $null -eq $partial.CoordinatorExitCode -and -not $partial.WatchdogExited -and $null -eq $partial.Runtime -and $null -eq $partial.CoordinatorIdentity -and $null -eq $partial.WatchdogIdentity) ('partial original collection has no invented process evidence '+$fault)
   Check-Host (@($partial.Files).Count -eq [int]($fault -cne 'request-hash')) ('partial collector preserves only written request '+$fault)
   Check-Host ((Get-ExecutionPolicy -Scope Process) -ceq 'Restricted') ('launch does not change Process policy '+$fault)
  }
 }finally{
  $env:PSExecutionPolicyPreference=$priorPolicy;$env:LOCALAPPDATA=$priorLocal;$env:COMPUTERNAME=$priorComputer
  foreach($name in $names){if($null -ne $saved[$name]){Set-Variable -Scope Global -Name $name -Value $saved[$name].Value}else{Remove-Variable -Scope Global -Name $name -ErrorAction SilentlyContinue}}
  if([IO.Directory]::Exists($sandbox)){[IO.Directory]::Delete($sandbox,$true)}
 }
 Check-Host ($env:PSExecutionPolicyPreference -ceq $priorPolicy) 'test restores exact Process execution policy environment'
}
Test-AleHostPinnedDefinitionLaunch $hostAst

foreach($imageFunction in $imageFunctions){
 . ([scriptblock]::Create($imageFunction.Extent.Text))
 $native=[pscustomobject]@{Pid=3928;CreatedFileTime='134383298213108732';ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
 $reported=Clone-Host $native;$reported.ImagePath='C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe'
 Assert-CngAleProcessImageIdentity $reported $native $native;Check-Host $true '041 MainModule case variant joins strict native tuple'
 Check-Host ($reported.ImagePath -cne $native.ImagePath) 'reported MainModule and native strings remain distinct raw values'
 foreach($fault in @('Pid','Created','NativePid','NativeCreated','ExpectedPid','ExpectedCreated','ExpectedImage','Alias','Unc','Dot','Slash','WrongExe','TrailingDot','NativeCase','Unicode','Bool','String','Extra','Null')){
  $r=Clone-Host $reported;$n=Clone-Host $native;$e=Clone-Host $native
  switch($fault){
   'Pid' {$r.Pid++};'Created' {$r.CreatedFileTime='134383298213108733'};'NativePid' {$n.Pid++};'NativeCreated' {$n.CreatedFileTime='134383298213108733'}
   'ExpectedPid' {$e.Pid++};'ExpectedCreated' {$e.CreatedFileTime='134383298213108733'};'ExpectedImage' {$e.ImagePath='C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe'}
   'Alias' {$r.ImagePath='C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe'};'Unc' {$r.ImagePath='\\localhost\c$\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
   'Dot' {$r.ImagePath='C:\Windows\System32\..\System32\WindowsPowerShell\v1.0\powershell.exe'};'Slash' {$r.ImagePath='C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'}
   'WrongExe' {$r.ImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\other.exe'};'TrailingDot' {$r.ImagePath+='.'};'NativeCase' {$n.ImagePath=$r.ImagePath}
   'Unicode' {$r.ImagePath=$r.ImagePath.Replace('System32',([string][char]0x17f)+'ystem32')};'Bool' {$r.Pid=$true};'String' {$r.Pid=[string]$r.Pid};'Extra' {$r|Add-Member NoteProperty Extra 1};'Null' {$r=$null}
  }
  Reject-Host {Assert-CngAleProcessImageIdentity $r $n $e} ('image-binding rejects '+$fault)
 }
}
$f=New-AleHostFixture;$image=New-AleHostImageObservation $f
Assert-CngAleLaunchImageObservation $image $f.Operation.Nonce $f.SourceBinding.NativeLibrarySha256 $f.Launch $f.Envelope.WatchdogIdentity
Check-Host $true 'immutable HOST image observation binds both native identities and source'

$transportImage=Clone-Host $image
$transportImage|Add-Member NoteProperty PSComputerName 'CNG-A7-Disposable-Offline-20261028';$transportImage|Add-Member NoteProperty RunspaceId ([guid]'12345678-1234-1234-1234-123456789abc');$transportImage|Add-Member NoteProperty PSShowComputerName $true
Assert-CngAleLaunchImageObservation $transportImage $f.Operation.Nonce $f.SourceBinding.NativeLibrarySha256 $f.Launch $f.Envelope.WatchdogIdentity
Check-Host $true 'raw remoting metadata retained after closed validation'
foreach($fault in @('Computer','Runspace','Boolean','Missing')){
 $bad=Clone-Host $transportImage
 switch($fault){'Computer' {$bad.PSComputerName='OTHER'};'Runspace' {$bad.RunspaceId=[guid]::Empty};'Boolean' {$bad.PSShowComputerName=1};'Missing' {$bad.PSObject.Properties.Remove('RunspaceId')}}
 Reject-Host {Assert-CngAleLaunchImageObservation $bad $f.Operation.Nonce $f.SourceBinding.NativeLibrarySha256 $f.Launch $f.Envelope.WatchdogIdentity} ('image transport '+$fault)
}

foreach($fault in @('Nonce','Source','Extra','Coordinator','Watchdog','MainModule')){
 $bad=Clone-Host $image
 switch($fault){'Nonce' {$bad.Nonce='f'*32};'Source' {$bad.NativeLibrarySha256='0'*64};'Extra' {$bad|Add-Member NoteProperty Extra 1};'Coordinator' {$bad.CoordinatorNativeIdentity.Pid++};'Watchdog' {$bad.WatchdogNativeIdentity.CreatedFileTime='134383298213108733'};'MainModule' {$bad.CoordinatorMainModuleIdentity.ImagePath='C:\Windows\other.exe'}}
 Reject-Host {Assert-CngAleLaunchImageObservation $bad $f.Operation.Nonce $f.SourceBinding.NativeLibrarySha256 $f.Launch $f.Envelope.WatchdogIdentity} ('image observation '+$fault)
}
$f=New-AleHostFixture
foreach($row in $f.Operation.Payload){Assert-CngAleUploadName $row.Name;Check-Host $true ('upload permits '+$row.Name)}
foreach($bad in @('A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1','A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1','tcp-tuple-static-receipt.json','unknown.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1.pending')){Reject-Host {Assert-CngAleUploadName $bad} ('upload rejects '+$bad)}
$stage=@($f.Operation.Payload|ForEach-Object {[pscustomobject]@{Name=$_.Name;PSIsContainer=$false}})
Assert-CngAleStageEntries $stage;Check-Host $true 'collector exact source set'
foreach($bad in @('stop.request.json','native-completion.json','unknown.json','result.json.pending')){Reject-Host {Assert-CngAleStageEntries @($stage+[pscustomobject]@{Name=$bad;PSIsContainer=$false})} ('stage rejects '+$bad)}
Reject-Host {Assert-CngAleStageEntries @([pscustomobject]@{Name='request.json';PSIsContainer=$true})} 'stage refuses directory'
Assert-CngAleRecoveryIntent $f.Decoded['watchdog-operation.json'] $f.Decoded['watchdog-mutation.json'] $f.OpHash $f.Operation.Nonce $f.Operation.GuestStageRoot $f.Decoded['request.json'] $f.Before $f.Envelope.WatchdogIdentity $f.Launch
Check-Host $true 'exact held durable intent owns only fixed lease'
$opWithFreshTime=Clone-Host $f.Decoded['watchdog-operation.json'];$opWithFreshTime.Before.CapturedUtc='2026-11-05T00:00:00.0000001Z'
Check-Host ($opWithFreshTime.ParentPid -is [int]) 'typed fixture clone retains Int32 coordinator PID on each test runtime'
Assert-CngAleRecoveryIntent $opWithFreshTime $f.Decoded['watchdog-mutation.json'] $f.OpHash $f.Operation.Nonce $f.Operation.GuestStageRoot $f.Decoded['request.json'] $f.Before $f.Envelope.WatchdogIdentity $f.Launch
Check-Host $true 'independent Guest baseline timestamp preserved without requiring HOST capture instant'
foreach($fault in @('WrongIdentity','MissingField','UnknownField','WrongMode','WrongLease','NoHeld','WrongCoordinatorPid','WrongCoordinatorCreation','WrongCoordinatorImage','ParentPidLong','ParentPidBoolean')){
 $f=New-AleHostFixture;$op=Clone-Host $f.Decoded['watchdog-operation.json'];$intent=Clone-Host $f.Decoded['watchdog-mutation.json'];$held=$f.Envelope.WatchdogIdentity;$expected=''
 switch($fault){
  'WrongIdentity' {$intent.WatchdogIdentity.Pid++}
  'MissingField' {$intent.PSObject.Properties.Remove('WatchdogIdentity')}
  'UnknownField' {$intent|Add-Member NoteProperty Extra $true}
  'WrongMode' {$op.Mode='Traffic'}
  'WrongLease' {$op.LeaseMs=5001}
  'NoHeld' {$held=$null}
  'WrongCoordinatorPid' {$op.ParentPid++}
  'WrongCoordinatorCreation' {$op.ParentCreatedFileTime='134000000000000009'}
  'WrongCoordinatorImage' {$op.ParentImagePath='C:\Windows\System32\WindowsPowerShell\v1.0\other.exe'}
  'ParentPidLong' {$op.ParentPid=[long]$op.ParentPid}
  'ParentPidBoolean' {$op.ParentPid=$true}
 }
 if($fault -in @('WrongCoordinatorPid','WrongCoordinatorCreation','WrongCoordinatorImage','ParentPidLong','ParentPidBoolean')){$expected='ALE_RECOVERY_COORDINATOR_IDENTITY'}
 Reject-Host {Assert-CngAleRecoveryIntent $op $intent $f.OpHash $f.Operation.Nonce $f.Operation.GuestStageRoot $f.Decoded['request.json'] $f.Before $held $f.Launch} ('fallback ownership '+$fault) $expected
}
foreach($mode in @('RestoreRehearsal','LeaseExpiryWhileAlive')){$f=New-AleHostFixture $mode;Admit-AleHostFixture $f;Check-Host $true ($mode+' distinct original disposition accepted')}
foreach($fault in @('4999','ParentAliveFalse','Reason','Incomplete','MissingIntent','WrongNonce','WrongSource','WrongCreation','UnknownEvent','UnknownField','WrongHash','WrongExit','WrongRuntime','OtherMode','DuplicateReceipt','ExtraQuery','SetFalse','MissingCancel','AckBefore','NoHeldWd','UnknownRaw','CoreWindow','PreparedOrder','BeforeMirrorUtc','EnabledMirrorUtc','FinalMirrorUtc')){
 $f=New-AleHostFixture;$o=$f.Decoded['watchdog-observation.json']
 switch($fault){
 '4999' {$last=@($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs'})[-1];$last.Data.Value=$o.LeaseStartCoreNowMs+4999;foreach($e in $o.Events){if($e.Ordinal -ge $last.Ordinal){$e.CoreNowMs=$last.Data.Value}}}
 'ParentAliveFalse' {@($o.Events|Where-Object {$_.Kind -ceq 'ParentAlive'})[-1].Data.Value=$false}
 'Reason' {$f.Decoded['watchdog-finished.json'].Reason='NormalStop'}
 'Incomplete' {$o.ObservationComplete=$false}
 'MissingIntent' {$f.Decoded.Remove('watchdog-mutation.json')}
 'WrongNonce' {$f.Decoded['request.json'].Nonce='b'*32}
 'WrongSource' {$f.Decoded['request.json'].HostScriptSha256='0'*64}
 'WrongCreation' {$o.ParentIdentity.CreatedFileTime='134000000000000009'}
 'UnknownEvent' {$o.Events[0].Kind='Unknown'}
 'UnknownField' {$o.Events[0]|Add-Member NoteProperty Extra $true}
 'WrongHash' {$f.Envelope.Files[0].Sha256='0'*64}
 'WrongExit' {$f.Envelope.WatchdogExitCode=73}
 'WrongRuntime' {$f.Envelope.Runtime.ImageSha256='wrong'}
 'OtherMode' {$f.Operation.Mode='RestoreRehearsal'}
 'DuplicateReceipt' {@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0].Data.Name='prepared'}
 'ExtraQuery' {$o.Events[0].Kind='Query';$o.Events[0].Data.Value=New-TestSnapshot 0}
 'SetFalse' {@($o.Events|Where-Object {$_.Kind -ceq 'SetEnd'})[-1].Data.Value=$false}
 'MissingCancel' {$f.Decoded.Remove('cancel.request.json')}
 'AckBefore' {$f.Decoded['coordinator-after-watchdog.json'].Ticks=0}
 'NoHeldWd' {$f.Envelope.WatchdogExited=$false}
 'UnknownRaw' {$f.Decoded['stop.request.json']=[pscustomobject]@{}}
 'BeforeMirrorUtc' {$f.Decoded['result.json'].Before=Clone-Host $f.Decoded['result.json'].Before;$f.Decoded['result.json'].Before.CapturedUtc='2026-11-05T00:00:00.0000001Z'}
 'EnabledMirrorUtc' {$f.Decoded['result.json'].EnabledSnapshot.CapturedUtc='2026-11-05T00:00:00.0000001Z'}
 'FinalMirrorUtc' {$f.Decoded['result.json'].FinalSnapshot.CapturedUtc='2026-11-05T00:00:00.0000001Z'}
 'CoreWindow' {
  $events=New-Object 'Collections.Generic.List[object]';foreach($event in $o.Events){$events.Add($event)}
  $mutation=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0]
  $extra=Clone-Host @($o.Events|Where-Object {$_.Kind -ceq 'CoreNowMs'})[2];$events.Insert([int]$mutation.Ordinal,$extra)
  $o.Events=$events.ToArray();for($i=0;$i -lt $o.Events.Count;$i++){$o.Events[$i].Ordinal=$i+1;$o.Events[$i].Ticks=100L+$i}
 }
 'PreparedOrder' {
  $events=New-Object 'Collections.Generic.List[object]';foreach($event in $o.Events){$events.Add($event)}
  $prepared=@($o.Events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'prepared'})[0];$events.Remove($prepared)|Out-Null
  $mutation=@($events|Where-Object {$_.Kind -ceq 'ReceiptPersisted' -and $_.Data.Name -ceq 'mutation'})[0];$events.Insert($events.IndexOf($mutation)+1,$prepared)
  $o.Events=$events.ToArray();for($i=0;$i -lt $o.Events.Count;$i++){$o.Events[$i].Ordinal=$i+1;$o.Events[$i].Ticks=100L+$i}
 }

 }
 Reject-Host {Admit-AleHostFixture $f} $fault
}
Reject-Host {Assert-CngAleJsonNoDuplicateKeys '{"x":1,"x":2}'} 'duplicate root key'
Reject-Host {Assert-CngAleJsonNoDuplicateKeys '{"nested":{"x":1,"\u0078":2}}'} 'duplicate escaped nested key'
Assert-CngAleJsonNoDuplicateKeys '{"x":"{}[],\"x\":1","nested":{"x":1},"array":[{"x":2}]}'
Check-Host $true 'JSON structural characters inside strings do not confuse duplicate scan'
$f=New-AleHostFixture;$root=Join-Path (Get-AleHostTestTempRoot) ('audit-lease-expiry-v1-host-raw-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($root)|Out-Null
try{
 $d=Save-CFA1HostEvidenceEnvelope $f.Envelope $f.Operation.Nonce $root;Check-Host ($d.Count -eq $f.Decoded.Count) 'raw export exact count'
 $bad=Clone-Host $f.Envelope;$bad.Files[0].Bytes++;Reject-Host {Save-CFA1HostEvidenceEnvelope $bad $f.Operation.Nonce $root -AllowExisting} 'raw bytes mismatch'
 $bad=Clone-Host $f.Envelope;$bad.Files[0].Sha256='0'*64;Reject-Host {Save-CFA1HostEvidenceEnvelope $bad $f.Operation.Nonce $root -AllowExisting} 'raw hash mismatch'
 $bad=Clone-Host $f.Envelope;$bad.Files[0]|Add-Member NoteProperty Extra 1;Reject-Host {Save-CFA1HostEvidenceEnvelope $bad $f.Operation.Nonce $root -AllowExisting} 'raw unknown row field'
 [IO.File]::Delete((Join-Path $root 'request.json'));Reject-Host {Save-CFA1HostEvidenceEnvelope $f.Envelope $f.Operation.Nonce $root -AllowExisting -RequireExisting} 'prerequisite raw may not be backfilled'
 Check-Host (-not [IO.File]::Exists((Join-Path $root 'request.json'))) 'missing original remains missing'
}finally{[IO.Directory]::Delete($root,$true)}
Write-Output ('ALE1 HOST admission pure tests passed: '+$script:HostChecks+' assertions; PolicyCalls=0;VmCalls=0;NetworkCalls=0')
