# Separate exact offline Guest coordinator. Dot-source is definition-only.
# HOST must independently export Before and verify restoration before VM off.
[CmdletBinding()]
param([ValidateSet('','RestoreRehearsal','Execute')][string]$Mode='',
      [string]$StageRoot='', [string]$ExpectedRequestSha256='', [string]$ExecutionNonce='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:CFA1GuestScriptPath=$PSCommandPath

function ConvertFrom-CFA1Json {
    param([Parameter(Mandatory=$true,ValueFromPipeline=$true)][string]$InputObject)
    process {
        # Defined here because the request is parsed before pinned native imports.
        $converter=Get-Command Microsoft.PowerShell.Utility\ConvertFrom-Json -CommandType Cmdlet -ErrorAction Stop
        if($converter.Parameters.ContainsKey('DateKind')){
            return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -DateKind String -ErrorAction Stop
        }
        if($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1){
            return Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -ErrorAction Stop
        }
        throw 'CFA1_JSON_RUNTIME_REQUIRES_WINDOWS_POWERSHELL_51_OR_POWERSHELL_75'
    }
}

function Get-CFA1GuestSha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}finally{$sha.Dispose()}
}
function Limit-CFA1GuestError {
    param([string]$Message)
    if($Message.Length -gt 512){return $Message.Substring(0,498)+'...[truncated]'};return $Message
}
function Assert-CFA1GuestProperties {
    param($Value,[string[]]$Names)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw 'CFA1_OBJECT_SHAPE'}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw 'CFA1_OBJECT_SHAPE'}}
}
function Assert-CFA1GuestPath {
    param([string]$Path)
    if($Path -cnotmatch '^C:\\' -or $Path.Substring(2).Contains(':') -or $Path.Contains('/') -or
       $Path -match '[%!^&|<>"\x00-\x1f\x7f]' -or $Path -match '[\\/](?:[ .]|[^\\/]*[ .])(?:[\\/]|$)' -or
       $Path -cne [IO.Path]::GetFullPath($Path).TrimEnd('\')){throw 'CFA1_LOCAL_CANONICAL_PATH'}
    $cursor=$Path
    while($cursor){
        if((Test-Path -LiteralPath $cursor) -and (((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)){throw 'CFA1_REPARSE_PATH'}
        $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
    }
    return $Path
}
function Write-CFA1GuestNewJson {
    param([string]$Path,$Value)
    $bytes=[Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Depth 48 -Compress))
    $pending=$Path+'.pending'
    $stream=[IO.File]::Open($pending,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    [IO.File]::Move($pending,$Path)
    return Get-CFA1GuestSha256 $bytes
}
function Assert-CFA1GuestSnapshot {
    param($Snapshot)
    Assert-CFA1GuestProperties $Snapshot @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')
    if($Snapshot.ConnectionGuid -cne '0CCE9226-69AE-11D9-BED3-505054503030' -or
       $Snapshot.PacketDropGuid -cne '0CCE9225-69AE-11D9-BED3-505054503030' -or
       $Snapshot.UserSid -cnotmatch '^S-1-5-[0-9-]+$'){throw 'CFA1_SNAPSHOT_IDENTITY'}
    $captured=[DateTimeOffset]::MinValue
    if(-not [DateTimeOffset]::TryParse([string]$Snapshot.CapturedUtc,[ref]$captured)){throw 'CFA1_SNAPSHOT_TIME'}
    foreach($pair in @(@('ConnectionRaw','ConnectionSemantic'),@('PacketDropRaw','PacketDropSemantic'),@('EffectiveRaw','EffectiveSemantic'))){
        $raw=$Snapshot.($pair[0]);$semantic=$Snapshot.($pair[1])
        if($raw -isnot [ValueType] -or $raw -is [bool] -or [decimal]$raw -notin @(0,1,2,3,4) -or
           $semantic -isnot [ValueType] -or $semantic -is [bool] -or
           [decimal]$semantic -ne $(if([int]$raw -eq 4){0}else{[int]$raw})){throw 'CFA1_SNAPSHOT_MASK'}
    }
}
function Assert-CFA1SameGuestBefore {
    param($Actual,$Expected)
    Assert-CFA1GuestSnapshot $Actual;Assert-CFA1GuestSnapshot $Expected
    foreach($field in @('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')){
        if([string]$Actual.$field -ine [string]$Expected.$field){throw ('CFA1_BEFORE_MISMATCH:'+ $field)}
    }
}
function Assert-CFA1LeaseReadback {
    param($Snapshot,$Before,[int]$LeaseSemantic)
    Assert-CFA1GuestSnapshot $Snapshot
    if($Snapshot.UserSid -cne $Before.UserSid -or $Snapshot.ConnectionSemantic -ne $LeaseSemantic -or
       ($Snapshot.EffectiveSemantic -band 2) -ne 2 -or ($Snapshot.EffectiveSemantic -band 1) -ne ($Before.EffectiveSemantic -band 1) -or
       $Snapshot.PacketDropRaw -ne $Before.PacketDropRaw -or $Snapshot.PacketDropSemantic -ne $Before.PacketDropSemantic){throw 'CFA1_LEASE_READBACK_OR_EFFECTIVE_FAILED'}
}
function Assert-CFA1GuestRestoredSnapshot {
    param($Snapshot,$Before)
    Assert-CFA1GuestSnapshot $Snapshot
    if($Snapshot.UserSid -cne $Before.UserSid -or $Snapshot.ConnectionSemantic -ne $Before.ConnectionSemantic -or
       $Snapshot.PacketDropRaw -ne $Before.PacketDropRaw -or $Snapshot.PacketDropSemantic -ne $Before.PacketDropSemantic -or
       $Snapshot.EffectiveSemantic -ne $Before.EffectiveSemantic){throw 'CFA1_FINAL_POLICY_UNVERIFIED'}
}
function Assert-CFA1GuestRequest {
    param($Request,[string]$Operation,[string]$Nonce)
    Assert-CFA1GuestProperties $Request @('Schema','Nonce','Mode','ExpectedGuestSid','ExpectedBefore','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','FrozenV4')
    if($Request.Schema -cne 'CNG_CFA1_GUEST_REQUEST_V1' -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or
       $Request.Nonce -cne $Nonce -or $Operation -cnotin @('RestoreRehearsal','Execute') -or $Request.Mode -cne $Operation -or
       $Request.ExpectedGuestSid -cnotmatch '^S-1-[0-9-]+$'){throw 'CFA1_REQUEST_BINDING'}
    Assert-CFA1GuestSnapshot $Request.ExpectedBefore
    if($Request.ExpectedBefore.UserSid -cne $Request.ExpectedGuestSid){throw 'CFA1_BEFORE_SID'}
    foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')){if($Request.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_SCRIPT_PIN_FORMAT'}}
    $v=$Request.FrozenV4
    Assert-CFA1GuestProperties $v @('RequestRoot','RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256')
    $pins=@{
        RequestSha256='6D8FE959CA4DCBE4A40ED7910F466114D777A9E32EF73544AEA2BD0D024053A1'
        DriverSha256='D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643'
        BuildResultSha256='57E436ABC921D671411C4C43D34992B4DAB35D5797FDBDC185D2A58C975983F3'
        ExeSha256='D15B4C64A36FA0AA02D78C3416471A88C37A34178750D37323C561310E72751C'
        ReaderSha256='CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C'
        StaticReceiptSha256='F9ECE5B2439D4F7834486E42669A0386BBE481CB27761634CE00C9D85BFC5892'
    }
    foreach($field in $pins.Keys){if($v.$field -cne $pins[$field]){throw ('CFA1_FROZEN_PIN:'+ $field)}}
    if($v.RequestRoot -cne (Join-Path $env:LOCALAPPDATA 'CNG-A750P0-Diagnostic-V4-Package-769cc1466dc44723b3f12b690139240e')){throw 'CFA1_FROZEN_ROOT'}
}
function Import-CFA1PinnedFunctions {
    param([string]$Path,[string]$Hash,[switch]$RenameV4Import)
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-CFA1GuestSha256 $raw) -cne $Hash){throw 'CFA1_IMPORT_HASH'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($raw),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'CFA1_IMPORT_PARSE'}
    foreach($node in @($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})){
        $name=$node.Name
        if($RenameV4Import -and $name -ceq 'Import-V4BuildLibrary'){$name='Import-CFA1FrozenBuildLibrary'}
        $definition=$node.Extent.Text -creplace ('^function '+[regex]::Escape($node.Name)),('function script:'+$name)
        . ([scriptblock]::Create($definition))
    }
}
# This wrapper only substitutes supervision after importing the exact original
# library. The frozen driver's validation, command, tool and evidence code run unchanged.
function Import-V4BuildLibrary {
    param([string]$Path)
    Import-CFA1FrozenBuildLibrary $Path
    function script:Invoke-DiagnosticChildJob {
        param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
        if($script:CFA1NativeInvocationAttempted){throw 'CFA1_NATIVE_ONCE_ONLY'}
        $script:CFA1NativeInvocationAttempted=$true
        $script:CFA1LastRunner=Invoke-CFA1NativeRunner $Plan $Cmd $EnvironmentBlock $BudgetMs $script:CFA1RunnerContext
        return $script:CFA1LastRunner
    }
}
function Get-CFA1NativeActiveWindow {
    param($V4)
    if($null -eq $V4 -or $null -eq $V4.RawTextEvidence -or $V4.RawTextEvidence.Complete -ne $true){throw 'CFA1_NATIVE_RAW_INCOMPLETE'}
    $rows=@($V4.RawTextEvidence.Files|Where-Object {$_.Name -ceq 'candidate.stdout.txt'})
    if($rows.Count -ne 1 -or $rows[0].State -cne 'Captured' -or $rows[0].Partial -ne $false -or $rows[0].Truncated -ne $false){throw 'CFA1_NATIVE_STDOUT_INCOMPLETE'}
    $bytes=[Convert]::FromBase64String($rows[0].ContentBase64)
    if($bytes.Length -ne $rows[0].CapturedBytes -or (Get-CFA1GuestSha256 $bytes) -cne $rows[0].CapturedSha256){throw 'CFA1_NATIVE_STDOUT_HASH'}
    # The frozen native PrintEventEvidence summary retains the actual Active
    # FILETIMEs after existing-event observation. The earlier EVENT_WINDOW trace
    # can share a cmd prompt prefix; it is not the canonical summary contract.
    $text=[Text.Encoding]::UTF8.GetString($bytes)
    if([regex]::Matches($text,'\bA750P0_DIAGNOSTIC_V4_EVENT_OBSERVATION\b').Count -ne 1){throw 'CFA1_ACTUAL_ACTIVE_WINDOW_MISSING'}
    $match=[regex]::Match($text,'(?m)^A750P0_DIAGNOSTIC_V4_EVENT_OBSERVATION count=([0-9]{1,2}) complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=([0-9]{1,10}) options_typed=1 options_unchanged=1 window_start=([1-9][0-9]{0,18}) window_end=([1-9][0-9]{0,18})\r?$')
    [uint32]$keywords=0
    if(-not $match.Success -or [int]$match.Groups[1].Value -gt 64 -or
        -not [uint32]::TryParse($match.Groups[2].Value,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$keywords)){
        throw 'CFA1_ACTUAL_ACTIVE_WINDOW_SOURCE_INVALID'
    }
    $start=0L;$end=0L
    if(-not [long]::TryParse($match.Groups[3].Value,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$start) -or
        -not [long]::TryParse($match.Groups[4].Value,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$end)){
        throw 'CFA1_ACTUAL_ACTIVE_WINDOW_RANGE'
    }
    if($end -lt $start -or $end-$start -gt 600000000L){throw 'CFA1_ACTUAL_ACTIVE_WINDOW_RANGE'}
    return [pscustomobject]@{StartFileTime=[string]$start;EndFileTime=[string]$end;Source='FrozenV4NativeEventObservationFILETIME';Mode='EventObservationComplete'}
}
function Invoke-CFA1CoordinatorCore {
    param($Request,$Backend)
    $cleanup=New-Object 'Collections.Generic.List[string]'
    $result=[ordered]@{Schema='CNG_CFA1_GUEST_RESULT_V1';Nonce=$Request.Nonce;Mode=$Request.Mode
        Before=$null;EnabledSnapshot=$null;FinalSnapshot=$null;OperationSha256=$null
        WatchdogPrepared=$false;WatchdogEnabled=$false;WatchdogFinished=$null;AuditPolicyChangedByLease=$false;AuditPolicyMutationMayHaveHappened=$false
        NativeAttempted=$false;NativeCompletion='Unverified';Native=$null;NativeRunner=$null;ActiveWindow=$null;Security5157=$null
        PolicyObservedOriginal=$false;WatchdogCompletionVerified=$false;PolicyRestored=$false;PacketDropUnchanged=$false;Success=$false;Classification='NOT_STARTED'
        PrimaryError=$null;CleanupErrors=@();FallbackRestore=$null;CancellationRequested=$false
        ProcessIdentityProved=$false;HardDeadlineProved=$false;ProductionAuthorized=$false;AutomaticRetryCount=0}
    $held=$null;$armed=$false;$nativeStopped=$false;$finishedAccepted=$false;$normalStopSent=$false
    try{
        # Includes every source pin, actual Guest/token/Before check and native compile.
        $null=& $Backend.Preflight $Request
        $result.Before=& $Backend.Query
        Assert-CFA1SameGuestBefore $result.Before $Request.ExpectedBefore
        $lease=([int]$result.Before.ConnectionSemantic -bor 2)
        $held=& $Backend.StartWatchdog $Request $result.Before $lease
        $result.OperationSha256=$held.OperationSha256
        $prepared=& $Backend.WaitReceipt 'PREPARED' $held
        Assert-CFA1CoordinatorReceiptBinding $prepared 'PREPARED' $held
        Assert-CFA1SameGuestBefore $prepared.Before $result.Before
        if($prepared.Prepared -isnot [bool] -or $prepared.Prepared -ne $true -or $prepared.LeaseSemantic -isnot [ValueType] -or $prepared.LeaseSemantic -is [bool] -or $prepared.LeaseSemantic -ne $lease){throw 'CFA1_WATCHDOG_NOT_PREPARED'}
        $result.WatchdogPrepared=$true
        # Arming is tracked before the request: failure can occur after a write.
        $armed=$true
        $result.AuditPolicyMutationMayHaveHappened=($lease -ne $result.Before.ConnectionSemantic)
        if($result.AuditPolicyMutationMayHaveHappened){$result.AuditPolicyChangedByLease=$null}
        $null=& $Backend.WriteControl 'ENABLE' $held $null
        $enabled=& $Backend.WaitReceipt 'ENABLED' $held
        Assert-CFA1CoordinatorReceiptBinding $enabled 'ENABLED' $held
        if($enabled.Enabled -isnot [bool] -or $enabled.Enabled -ne $true -or $enabled.Changed -isnot [bool]){throw 'CFA1_WATCHDOG_ENABLE_FAILED'}
        Assert-CFA1LeaseReadback $enabled.Snapshot $result.Before $lease
        $result.WatchdogEnabled=$true;$result.AuditPolicyChangedByLease=($enabled.Changed -eq $true)
        $result.EnabledSnapshot=& $Backend.Query
        Assert-CFA1LeaseReadback $result.EnabledSnapshot $result.Before $lease
        $null=& $Backend.PersistEnabled $result.EnabledSnapshot $held
        if($Request.Mode -ceq 'RestoreRehearsal'){
            # No probe, listener, WFP or native command is reachable on this path.
            $result.Classification='REHEARSAL_INTENTIONAL_COORDINATOR_EXIT'
            $null=& $Backend.AbruptExit $result $held
            throw 'CFA1_REHEARSAL_ABRUPT_EXIT_RETURNED'
        }
        if(-not (& $Backend.WatchdogAlive $held)){throw 'CFA1_WATCHDOG_LOST_BEFORE_NATIVE'}
        $result.NativeAttempted=$true
        $native=& $Backend.RunNative $held
        $result.Native=$native.V4;$result.NativeRunner=$native.Runner
        # Native errors remain separate from cleanup, even after containment succeeds.
        if($null -ne $native.V4){
            if($null -ne $native.V4.PrimaryError){$result.PrimaryError=Limit-CFA1GuestError $native.V4.PrimaryError}
            foreach($errorText in @($native.V4.CleanupErrors)){$cleanup.Add('V4:'+ (Limit-CFA1GuestError $errorText))}
        }
        if($null -ne $native.Runner){
            if($null -ne $native.Runner.PrimaryError){$result.PrimaryError=Limit-CFA1GuestError $native.Runner.PrimaryError}
            foreach($errorText in @($native.Runner.CleanupErrors)){$cleanup.Add('NATIVE:'+ (Limit-CFA1GuestError $errorText))}
        }
        $nativeStopped=(& $Backend.StopNative $held) -eq $true
        if(-not $nativeStopped){throw 'CFA1_NATIVE_COMPLETION_UNVERIFIED'}
        if($null -eq $native.Runner -or $native.Runner.ContainmentVerified -ne $true -or
           $native.Runner.WatchdogOutsideJobBeforeResume -ne $true -or $native.Runner.WatchdogOutsideJobAfterEmpty -ne $true -or
           $native.Runner.WatchdogIdentityHeld -ne $true){throw 'CFA1_NATIVE_WATCHDOG_JOB_UNVERIFIED'}
        if($null -eq $native.V4.Command -or $native.V4.Command.ContainmentVerified -ne $true){throw 'CFA1_FROZEN_NATIVE_CONTAINMENT_UNVERIFIED'}
        $result.NativeCompletion='Verified'
        $evidence=& $Backend.PersistNativeCompletion $held $native
        $null=& $Backend.WriteControl 'STOP' $held $evidence;$normalStopSent=$true
        $result.WatchdogFinished=& $Backend.WaitReceipt 'FINISHED' $held
        $finished=$result.WatchdogFinished
        Assert-CFA1CoordinatorReceiptBinding $finished 'FINISHED' $held
        if($finished.Success -isnot [bool] -or $finished.Success -ne $true -or
           $finished.PolicyRestored -isnot [bool] -or $finished.PolicyRestored -ne $true -or
           $finished.PacketDropUnchanged -isnot [bool] -or $finished.PacketDropUnchanged -ne $true -or
           $finished.NativeCompletion -cne 'Verified' -or $null -ne $finished.PrimaryError -or @($finished.CleanupErrors).Count){throw 'CFA1_WATCHDOG_RESTORE_UNVERIFIED'}
        $result.FinalSnapshot=& $Backend.Query
        Assert-CFA1GuestRestoredSnapshot $result.FinalSnapshot $result.Before
        $result.PolicyObservedOriginal=$true;$result.WatchdogCompletionVerified=$true;$result.PolicyRestored=$true;$result.PacketDropUnchanged=$true;$finishedAccepted=$true
        # Restore immediately after the contained V4 tree exits. Delivery wait and
        # the unchanged bounded Security reader run only after policy restoration.
        $result.ActiveWindow=Get-CFA1NativeActiveWindow $result.Native
        $null=& $Backend.DeliveryWait
        $result.Security5157=& $Backend.ReadSecurity $result.ActiveWindow
        if($null -eq $result.Security5157 -or $result.Security5157.Complete -ne $true){throw 'CFA1_SECURITY5157_READ_INCOMPLETE'}
        $result.Success=($null -eq $result.PrimaryError -and -not $cleanup.Count)
        $result.Classification=$(if($result.Success){'DIAGNOSTIC_COMPLETE_REQUIRES_OFFLINE_CORRELATION'}else{'DIAGNOSTIC_FAILED_CONTAINED_RESTORED'})
    }catch{
        $errorText=Limit-CFA1GuestError $_.Exception.Message
        if($null -eq $result.PrimaryError){$result.PrimaryError=$errorText}else{$cleanup.Add('COORDINATOR:'+ $errorText)}
        $result.Classification='FAILED_CLOSED'
    }finally{
        if($armed -and -not $finishedAccepted){
            # Cancellation is always issued before native stop/reap and restore.
            try{$null=& $Backend.WriteControl 'CANCEL' $held $null;$result.CancellationRequested=$true}catch{$cleanup.Add('CANCEL:'+ (Limit-CFA1GuestError $_.Exception.Message))}
            try{$nativeStopped=(& $Backend.StopNative $held) -eq $true}catch{$cleanup.Add('NATIVE_STOP:'+ (Limit-CFA1GuestError $_.Exception.Message));$nativeStopped=$false}
            if(-not $nativeStopped){$cleanup.Add('NATIVE_COMPLETION_UNVERIFIED');$result.NativeCompletion='Unverified'}
            # First let the independently held watchdog finish its narrow restore.
            # If it died or failed, use the same conditional restoration function.
            try{
                $result.WatchdogFinished=& $Backend.WaitReceipt 'FINISHED' $held
                Assert-CFA1CoordinatorReceiptBinding $result.WatchdogFinished 'FINISHED' $held
                $result.WatchdogCompletionVerified=$true
                if($null -ne $result.WatchdogFinished.PrimaryError){$cleanup.Add('WATCHDOG_PRIMARY:'+ (Limit-CFA1GuestError $result.WatchdogFinished.PrimaryError))}
                foreach($errorText in @($result.WatchdogFinished.CleanupErrors)){$cleanup.Add('WATCHDOG_CLEANUP:'+ (Limit-CFA1GuestError $errorText))}
            }catch{$cleanup.Add('WATCHDOG_FINISH:'+ (Limit-CFA1GuestError $_.Exception.Message))}
            if(-not $result.WatchdogCompletionVerified){
                # A bound final receipt is its last policy operation. Otherwise
                # only the still-held exact process handle can establish death.
                try{
                    $alive=& $Backend.WatchdogAlive $held
                    if($alive -is [bool] -and $alive -eq $false){$result.WatchdogCompletionVerified=$true}
                }catch{$cleanup.Add('WATCHDOG_SETTLE:'+ (Limit-CFA1GuestError $_.Exception.Message))}
            }
            # An ENABLE publication attempt does not prove that this run owns a
            # matching current lease. Only the watchdog's durable, bound intent
            # permits a fallback write, including a FALSE-but-changed Set.
            $allowSet=$false
            try{
                $mutation=& $Backend.ReadMutationIntent $held
                if($null -ne $mutation){
                    Assert-CFA1GuestMutationIntent $mutation $held $result.Before
                    $allowSet=$true
                }
            }catch{$cleanup.Add('MUTATION_INTENT:'+ (Limit-CFA1GuestError $_.Exception.Message))}
            try{
                $result.FallbackRestore=& $Backend.Restore $result.Before ([int]$result.Before.ConnectionSemantic -bor 2) $allowSet
                if($null -eq $result.FallbackRestore){throw 'CFA1_FALLBACK_RESTORE_UNVERIFIED'}
                if($null -ne $result.FallbackRestore.PrimaryError){$cleanup.Add('RESTORE_PRIMARY:'+ (Limit-CFA1GuestError $result.FallbackRestore.PrimaryError))}
                foreach($errorText in @($result.FallbackRestore.CleanupErrors)){$cleanup.Add('RESTORE_CLEANUP:'+ (Limit-CFA1GuestError $errorText))}
                if($result.FallbackRestore.PolicyRestored -ne $true -or $result.FallbackRestore.PacketDropUnchanged -ne $true){throw 'CFA1_FALLBACK_RESTORE_UNVERIFIED'}
                $result.FinalSnapshot=& $Backend.Query
                Assert-CFA1GuestRestoredSnapshot $result.FinalSnapshot $result.Before
                $result.PolicyObservedOriginal=$true;$result.PacketDropUnchanged=$true
                if(-not $result.WatchdogCompletionVerified){throw 'CFA1_WATCHDOG_MAY_STILL_WRITE'}
                $result.PolicyRestored=$true
            }catch{$cleanup.Add('RESTORE:'+ (Limit-CFA1GuestError $_.Exception.Message));$result.PolicyRestored=$false}
        }
        if($null -ne $held){try{$null=& $Backend.CloseWatchdog $held}catch{$cleanup.Add('WATCHDOG_CLOSE:'+ (Limit-CFA1GuestError $_.Exception.Message))}}
        $result.CleanupErrors=$cleanup.ToArray()
        $result.Success=$result.Success -and $result.PolicyRestored -and $result.PacketDropUnchanged -and $nativeStopped -and -not $cleanup.Count -and $null -eq $result.PrimaryError
    }
    return $result
}
function Add-CFA1GuestFilePin {
    param([string]$Path,[string]$Hash,$Pins,[long]$Maximum=8388608)
    $null=Assert-CFA1GuestPath $Path
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $Pins.Add($stream)
    if($stream.Length -lt 1 -or $stream.Length -gt $Maximum){throw 'CFA1_PIN_FILE_SIZE'}
    $bytes=[IO.File]::ReadAllBytes($Path)
    if((Get-CFA1GuestSha256 $bytes) -cne $Hash){throw ('CFA1_PIN_CHANGED:'+ [IO.Path]::GetFileName($Path))}
}
function Test-CFA1FrozenV4Preflight {
    param($Request,[string]$Root,$Pins)
    $v=$Request.FrozenV4
    Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-DIAGNOSTIC-V4-GUEST.ps1') $v.DriverSha256 -RenameV4Import
    Import-V4BuildLibrary (Join-Path $v.RequestRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')
    $library=Join-Path $v.RequestRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
    Add-CFA1GuestFilePin $library '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568' $Pins
    $facts=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $facts
    if($facts.Sid -cne $Request.ExpectedGuestSid){throw 'CFA1_FROZEN_GUEST_SID'}
    $old=Read-V4Request $v.RequestRoot $v.RequestSha256
    if($old.BuildNonce -cne '769cc1466dc44723b3f12b690139240e'){throw 'CFA1_FROZEN_BUILD_NONCE'}
    Add-CFA1GuestFilePin (Join-Path $v.RequestRoot 'request.json') $v.RequestSha256 $Pins 32768
    $buildRoot=Join-Path $env:LOCALAPPDATA 'CNG-A750P0-Diagnostic-V4-Build-769cc1466dc44723b3f12b690139240e'
    $buildResult=Join-Path $buildRoot 'result.json'
    Add-CFA1GuestFilePin $buildResult $v.BuildResultSha256 $Pins 4194304
    $prior=[IO.File]::ReadAllText($buildResult)|ConvertFrom-CFA1Json
    if($prior.Schema -cne 'CNG_A750P0_DIAGNOSTIC_V4_GUEST_OPERATION_RESULT_V1' -or $prior.Mode -cne 'BuildOnly' -or
       $prior.BuildOnlyCompleted -ne $true -or $prior.BuildNonce -cne $old.BuildNonce -or $prior.RequestSha256 -cne $v.RequestSha256 -or
       $null -ne $prior.PrimaryError -or @($prior.CleanupErrors).Count -or $prior.RawTextEvidence.Complete -ne $true -or
       $prior.Classification -cne 'BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW' -or $prior.PostGuestGuardPassed -ne $true){throw 'CFA1_FROZEN_BUILD_RECEIPT'}
    $exe=Join-Path $buildRoot 'build\CNG-A750P0-Diagnostic-V4.exe'
    Add-CFA1GuestFilePin $exe $v.ExeSha256 $Pins
    $record=@($prior.Artifacts|Where-Object {$_.Role -ceq 'Exe'})
    if($record.Count -ne 1 -or $record[0].Sha256 -cne $v.ExeSha256 -or $record[0].Path -cne $exe -or
       $record[0].Bytes -ne (Get-Item -LiteralPath $exe).Length){throw 'CFA1_FROZEN_EXE_RECEIPT'}
    Assert-V4Pe ([IO.File]::ReadAllBytes($exe))
    Assert-V4Inputs $v.RequestRoot $old $Pins (Join-Path $buildRoot 'source')
    # All compilation completes before starting the watchdog or writing enable.
    Initialize-CFA1NativeRunner
    Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1') $v.ReaderSha256
}
function Assert-CFA1CoordinatorReceiptBinding {
    param($Value,[string]$Kind,$Held)
    if($Value.Schema -cne ('CNG_CFA1_WATCHDOG_'+$Kind+'_V1') -or $Value.Nonce -cne $Held.Nonce -or
       $Value.OperationSha256 -cne $Held.OperationSha256){throw 'CFA1_RECEIPT_BINDING'}
    $identity=$Value.WatchdogIdentity
    Assert-CFA1GuestProperties $identity @('Pid','CreatedFileTime','ImagePath')
    if($identity.Pid -isnot [ValueType] -or $identity.Pid -is [bool] -or $identity.CreatedFileTime -isnot [string]){throw 'CFA1_RECEIPT_PROCESS_IDENTITY_TYPE'}
    if($identity.Pid -ne $Held.Identity.Pid -or [string]$identity.CreatedFileTime -cne [string]$Held.Identity.CreatedFileTime -or
       $identity.ImagePath -cne $Held.Identity.ImagePath){throw 'CFA1_RECEIPT_PROCESS_IDENTITY'}
}
function Assert-CFA1GuestMutationIntent {
    param($Value,$Held,$Before)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','WatchdogIdentity','MutationMayHaveHappened','LeaseSemantic')
    foreach($field in @('Schema','Nonce','OperationSha256')){
        if($Value.$field -isnot [string]){throw 'CFA1_MUTATION_INTENT_STRING_TYPE'}
    }
    Assert-CFA1CoordinatorReceiptBinding $Value 'MUTATION' $Held
    if($Value.MutationMayHaveHappened -isnot [bool] -or $Value.MutationMayHaveHappened -ne $true -or
       $Value.LeaseSemantic -isnot [ValueType] -or $Value.LeaseSemantic -is [bool] -or
       [decimal]$Value.LeaseSemantic -ne ([int]$Before.ConnectionSemantic -bor 2)){throw 'CFA1_MUTATION_INTENT_LEASE'}
}
function Read-CFA1GuestReceipt {
    param([string]$Kind,$Held)
    $path=Join-Path $Held.StageRoot ('watchdog-'+$Kind.ToLowerInvariant()+'.json')
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){return $null}
    $null=Assert-CFA1GuestPath $path
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -lt 1 -or $stream.Length -gt 2097152){throw 'CFA1_RECEIPT_SIZE'}
        $reader=New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8,$true,4096,$true)
        try{$value=$reader.ReadToEnd()|ConvertFrom-CFA1Json}finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
    Assert-CFA1CoordinatorReceiptBinding $value $Kind $Held
    return $value
}
function Wait-CFA1GuestReceipt {
    param([string]$Kind,$Held)
    if($Kind -cnotin @('PREPARED','ENABLED','FINISHED')){throw 'CFA1_RECEIPT_KIND'}
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $budget=$(if($Kind -ceq 'FINISHED'){20000}else{15000})
    do{
        $receipt=Read-CFA1GuestReceipt $Kind $Held
        if($null -ne $receipt){return $receipt}
        if(-not (Test-CFA1ProcessIdentity -Held $Held.Handle)){throw ('CFA1_WATCHDOG_LOST:'+ $Kind)}
        Start-Sleep -Milliseconds 50
    }while($clock.ElapsedMilliseconds -lt $budget)
    throw ('CFA1_RECEIPT_TIMEOUT:'+ $Kind)
}
function Write-CFA1GuestControl {
    param([string]$Kind,$Held,$Evidence)
    if($Kind -cnotin @('ENABLE','STOP','CANCEL')){throw 'CFA1_CONTROL_KIND'}
    $path=Join-Path $Held.StageRoot ($Kind.ToLowerInvariant()+'.request.json')
    $value=[ordered]@{Schema=('CNG_CFA1_'+$Kind+'_REQUEST_V1');Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256}
    if($Kind -ceq 'STOP'){
        if($Evidence -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_COMPLETION_EVIDENCE_HASH'}
        $value.NativeCompletion='Verified';$value.NativeCompletionEvidenceHash=$Evidence
    }
    if($Kind -ceq 'CANCEL' -and (Test-Path -LiteralPath $path -PathType Leaf)){
        $null=Assert-CFA1GuestPath $path
        $prior=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
        Assert-CFA1GuestProperties $prior @('Schema','Nonce','OperationSha256')
        foreach($key in $value.Keys){if($prior.$key -cne $value[$key]){throw 'CFA1_EXISTING_CANCEL_BINDING'}}
        return
    }
    try{$null=Write-CFA1GuestNewJson $path $value}catch{
        if($Kind -cne 'CANCEL'){throw}
        # The watchdog may publish the identical operation-bound cancellation
        # concurrently. Wait only for its atomic fixed-name publication.
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while(-not (Test-Path -LiteralPath $path -PathType Leaf) -and $clock.ElapsedMilliseconds -lt 1000){Start-Sleep -Milliseconds 20}
        if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw}
        $null=Assert-CFA1GuestPath $path
        $prior=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
        Assert-CFA1GuestProperties $prior @('Schema','Nonce','OperationSha256')
        foreach($key in $value.Keys){if($prior.$key -cne $value[$key]){throw 'CFA1_CONCURRENT_CANCEL_BINDING'}}
    }
}
function Start-CFA1GuestWatchdog {
    param($Request,$Before,[int]$Lease,[string]$Root,$Pins)
    $parent=Get-CFA1CurrentProcessIdentity
    $operation=[ordered]@{Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$Request.Nonce
        Mode=$(if($Request.Mode -ceq 'RestoreRehearsal'){'Rehearsal'}else{'Traffic'})
        ParentPid=$parent.Pid;ParentCreatedFileTime=[string]$parent.CreatedFileTime;ParentImagePath=$parent.ImagePath
        StageRoot=$Root;Before=$Before;LeaseSemantic=$Lease;LeaseMs=$(if($Request.Mode -ceq 'RestoreRehearsal'){5000}else{240000})
        NativeLibrarySha256=$Request.NativeLibrarySha256;WatchdogSha256=$Request.WatchdogSha256
        GuestScriptSha256=$Request.GuestScriptSha256;RunnerSha256=$Request.RunnerSha256;ExpectedGuestSid=$Request.ExpectedGuestSid}
    $operationPath=Join-Path $Root 'watchdog-operation.json'
    $hash=Write-CFA1GuestNewJson $operationPath $operation
    Add-CFA1GuestFilePin $operationPath $hash $Pins 131072
    $script:CFA1RunnerContext=[pscustomobject]@{Nonce=$Request.Nonce;StageRoot=$Root;OperationSha256=$hash;WatchdogIdentity=$null;WatchdogImageSha256=$null}
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$parent.ImagePath;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.WorkingDirectory=$Root
    $info.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1')+'" -OperationPath "'+$operationPath+'" -ExpectedOperationSha256 '+$hash+' -ExecutionNonce '+$Request.Nonce
    $process=[Diagnostics.Process]::Start($info)
    if($null -eq $process){throw 'CFA1_WATCHDOG_START_FAILED'}
    $handle=$null
    try{
        # Drain managed pipes without PowerShell event handlers; bound receipts
        # carry watchdog evidence, so console formatting cannot block its exit.
        $process.BeginOutputReadLine();$process.BeginErrorReadLine()
        $identity=[pscustomobject]@{Pid=$process.Id;CreatedFileTime=[string]$process.StartTime.ToUniversalTime().ToFileTimeUtc();ImagePath=$parent.ImagePath}
        $handle=Open-CFA1ProcessIdentity -Identity $identity
        $imageBytes=[IO.File]::ReadAllBytes($identity.ImagePath)
        $script:CFA1RunnerContext.WatchdogIdentity=$identity
        $script:CFA1RunnerContext.WatchdogImageSha256=Get-CFA1GuestSha256 $imageBytes
        return [pscustomobject]@{StageRoot=$Root;Nonce=$Request.Nonce;OperationSha256=$hash;Identity=$identity;Handle=$handle;Process=$process}
    }catch{
        if($null -ne $handle){Close-CFA1ProcessIdentity -Held $handle}
        $process.Dispose();throw
    }
}
function New-CFA1GuestBackend {
    param([string]$Root,$Pins)
    $backend=@{
        Preflight={param($Request)
            $null=Assert-CFA1GuestGuard -ExpectedGuestSid $Request.ExpectedGuestSid
            $null=Test-CFA1RestoreCapability
            Test-CFA1FrozenV4Preflight $Request $Root $Pins
        }.GetNewClosure()
        Query={Get-CFA1PolicySnapshot}
        StartWatchdog={param($Request,$Before,[int]$Lease);Start-CFA1GuestWatchdog $Request $Before $Lease $Root $Pins}.GetNewClosure()
        WaitReceipt={param($Kind,$Held);Wait-CFA1GuestReceipt $Kind $Held}
        ReadMutationIntent={param($Held);Read-CFA1GuestReceipt 'MUTATION' $Held}
        WriteControl={param($Kind,$Held,$Evidence);Write-CFA1GuestControl $Kind $Held $Evidence}
        WatchdogAlive={param($Held);return Test-CFA1ProcessIdentity -Held $Held.Handle}
        PersistEnabled={param($Snapshot,$Held)
            $null=Write-CFA1GuestNewJson (Join-Path $Root 'coordinator-enabled.json') ([ordered]@{
                Schema='CNG_CFA1_COORDINATOR_ENABLED_V1';Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256;Snapshot=$Snapshot})
        }.GetNewClosure()
        AbruptExit={param($Result,$Held)
            $null=Write-CFA1GuestNewJson (Join-Path $Root 'rehearsal-exit.json') $Result
            # An intentional hard process exit exercises the independent watchdog.
            # The enabled snapshot is already durably flushed before this call.
            [Environment]::Exit(73)
            throw 'CFA1_REHEARSAL_PROCESS_EXIT_RETURNED'
        }.GetNewClosure()
        RunNative={param($Held)
            if($script:CFA1V4InvocationAttempted){throw 'CFA1_FROZEN_V4_ONCE_ONLY'}
            $script:CFA1V4InvocationAttempted=$true
            $v4=Invoke-DiagnosticV4Guest 'Execute' $script:CFA1ActiveRequest.FrozenV4.RequestRoot $script:CFA1ActiveRequest.FrozenV4.RequestSha256 $Held.Nonce $script:CFA1ActiveRequest.FrozenV4.ExeSha256 $script:CFA1ActiveRequest.FrozenV4.BuildResultSha256
            return [pscustomobject]@{V4=$v4;Runner=$script:CFA1LastRunner}
        }
        StopNative={param($Held)
            # The synchronous native runner always terminates/reaps its owned Job
            # on cancellation/loss/deadline before it can return to PowerShell.
            if(-not $script:CFA1NativeInvocationAttempted){return $true}
            return ($null -ne $script:CFA1LastRunner -and $script:CFA1LastRunner.ContainmentVerified -eq $true)
        }
        PersistNativeCompletion={param($Held,$Native)
            return Write-CFA1GuestNewJson (Join-Path $Root 'native-completion.json') ([ordered]@{
                Schema='CNG_CFA1_NATIVE_COMPLETION_V1';Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256
                NativeAttempted=$true;NativeCompletion='Verified';ContainmentVerified=$Native.Runner.ContainmentVerified
                WatchdogOutsideJobBeforeResume=$Native.Runner.WatchdogOutsideJobBeforeResume
                WatchdogOutsideJobAfterEmpty=$Native.Runner.WatchdogOutsideJobAfterEmpty
                RunnerResult=$Native.Runner;PrimaryError=$Native.Runner.PrimaryError;CleanupErrors=@($Native.Runner.CleanupErrors)})
        }.GetNewClosure()
        Restore={param($Before,[int]$Lease,[Parameter(Mandatory=$true)][bool]$AllowSet);Restore-CFA1ConnectionPolicy -Before $Before -LeaseSemantic $Lease -AllowSet:$AllowSet}
        CloseWatchdog={param($Held)
            try{Close-CFA1ProcessIdentity -Held $Held.Handle}finally{$Held.Process.Dispose()}
        }
        DeliveryWait={Start-Sleep -Milliseconds 2000}
        ReadSecurity={param($Window);Invoke-ExistingSecurity5157Read $Window.StartFileTime $Window.EndFileTime}
    }
    return $backend
}
function Invoke-CFA1Guest {
    param([string]$Operation,[string]$Root,[string]$RequestHash,[string]$Nonce)
    if($Operation -cnotin @('RestoreRehearsal','Execute') -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or
       $RequestHash -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_EXPLICIT_TYPED_ENTRY_REQUIRED'}
    if($env:LOCALAPPDATA -cne 'C:\Users\Kleecat\AppData\Local' -or
       $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-Connection-Failure-Audit-V1-'+$Nonce))){throw 'CFA1_FRESH_CANONICAL_GUEST_STAGE'}
    $null=Assert-CFA1GuestPath $Root
    $pins=New-Object 'Collections.Generic.List[object]';$result=$null
    try{
        $path=Join-Path $Root 'request.json';Add-CFA1GuestFilePin $path $RequestHash $pins 131072
        $request=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
        Assert-CFA1GuestRequest $request $Operation $Nonce
        $stagePins=@(
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1',$request.NativeLibrarySha256),
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1',$request.WatchdogSha256),
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1',$request.GuestScriptSha256),
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',$request.RunnerSha256),
            @('A750P0-DIAGNOSTIC-V4-GUEST.ps1',$request.FrozenV4.DriverSha256),
            @('A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1',$request.FrozenV4.ReaderSha256),
            @('v4-static-receipt.json',$request.FrozenV4.StaticReceiptSha256))
        foreach($row in $stagePins){Add-CFA1GuestFilePin (Join-Path $Root $row[0]) $row[1] $pins}
        if($script:CFA1GuestScriptPath -cne (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1')){throw 'CFA1_RUNNING_GUEST_SOURCE_PATH'}
        foreach($name in @('watchdog-operation.json','watchdog-prepared.json','enable.request.json','watchdog-enabled.json','stop.request.json','cancel.request.json','watchdog-finished.json','watchdog-mutation.json','coordinator-enabled.json','native-completion.json','rehearsal-exit.json','result.json')){
            if((Test-Path -LiteralPath (Join-Path $Root $name)) -or (Test-Path -LiteralPath (Join-Path $Root ($name+'.pending')))){throw 'CFA1_STAGE_ALREADY_USED'}
        }
        Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1') $request.NativeLibrarySha256
        Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1') $request.RunnerSha256
        $script:CFA1ActiveRequest=$request;$script:CFA1V4InvocationAttempted=$false;$script:CFA1NativeInvocationAttempted=$false;$script:CFA1LastRunner=$null
        $result=Invoke-CFA1CoordinatorCore $request (New-CFA1GuestBackend $Root $pins)
        try{$null=Write-CFA1GuestNewJson (Join-Path $Root 'result.json') $result}catch{$result.Success=$false;$result.CleanupErrors+=@('RESULT_PERSIST:'+ (Limit-CFA1GuestError $_.Exception.Message))}
    }finally{
        foreach($pin in $pins){try{$pin.Dispose()}catch{if($null -ne $result){$result.Success=$false;$result.CleanupErrors+=@('PIN_DISPOSE:'+ (Limit-CFA1GuestError $_.Exception.Message))}else{throw}}}
    }
    return $result
}
if($MyInvocation.InvocationName -cne '.'){
    if($Mode -or $StageRoot -or $ExpectedRequestSha256 -or $ExecutionNonce){Invoke-CFA1Guest $Mode $StageRoot $ExpectedRequestSha256 $ExecutionNonce}
}
