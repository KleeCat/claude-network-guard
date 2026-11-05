# Separate exact TCP tuple offline Guest coordinator. Dot-source is definition-only.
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
# Exact closed descriptor for one reviewed TCP tuple experiment build. It is
# data, never an arbitrary executable, entrypoint or scriptblock selector.
function Assert-CFA1TcpTupleProperties {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('TCP_TUPLE_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('TCP_TUPLE_SHAPE_'+$Label)}}
}
function Test-CFA1TcpTupleInteger {
    param($Value,[long]$Minimum,[long]$Maximum)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and $Value -ge $Minimum -and $Value -le $Maximum)
}
function Assert-CFA1TcpTupleDescriptor {
    param($Value)
    Assert-CFA1TcpTupleProperties $Value @('BuildNonce','RequestRoot','RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256','SourceManifestSha256','ToolBindings') 'DESCRIPTOR'
    if($Value.BuildNonce -isnot [string] -or $Value.BuildNonce -cnotmatch '^[a-f0-9]{32}$' -or
       $Value.RequestRoot -isnot [string] -or $Value.RequestRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-A750P0-TcpTuple-Diagnostic-V1-Package-'+$Value.BuildNonce)){
        throw 'TCP_TUPLE_BUILD_ROOT'
    }
    foreach($field in @('RequestSha256','DriverSha256','BuildResultSha256','ExeSha256','ReaderSha256','StaticReceiptSha256','SourceManifestSha256')){
        if($Value.$field -isnot [string] -or $Value.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'TCP_TUPLE_DESCRIPTOR_PIN'}
    }
    if($Value.DriverSha256 -cne '848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131' -or
       $Value.ReaderSha256 -cne 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C'){
        throw 'TCP_TUPLE_FIXED_DRIVER_READER'
    }
    if($Value.ToolBindings -isnot [Array] -or @($Value.ToolBindings).Count -ne 2){throw 'TCP_TUPLE_TOOL_SET'}
    $toolNonce=$null
    for($index=0;$index -lt 2;$index++){
        $tool=$Value.ToolBindings[$index];$role=@('Target','NonTarget')[$index]
        Assert-CFA1TcpTupleProperties $tool @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'TOOL'
        if($tool.Role -cne $role -or $tool.Path -isnot [string] -or
           $tool.Path -cnotmatch '^C:\\Users\\Kleecat\\AppData\\Local\\CNG-A750P0-Diagnostic-Preparation-([a-f0-9]{32})\\build\\CNG-TcpTupleProbe-Diagnostic-V1-(Target|NonTarget)\.exe$'){
            throw 'TCP_TUPLE_TOOL_PATH'
        }
        $capturedNonce=$Matches[1];$capturedRole=$Matches[2]
        if($capturedRole -cne $role -or ($null -ne $toolNonce -and $toolNonce -cne $capturedNonce)){throw 'TCP_TUPLE_TOOL_PREPARATION'}
        $toolNonce=$capturedNonce
        if(-not (Test-CFA1TcpTupleInteger $tool.Bytes 512 2097152) -or
           -not (Test-CFA1TcpTupleInteger $tool.AppIdBytes 2 8192) -or ($tool.AppIdBytes % 2) -ne 0 -or
           $tool.Sha256 -isnot [string] -or $tool.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
           $tool.AppIdSha256 -isnot [string] -or $tool.AppIdSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TCP_TUPLE_TOOL_IDENTITY'}
    }
    if($Value.ToolBindings[0].Sha256 -ceq $Value.ToolBindings[1].Sha256 -or
       $Value.ToolBindings[0].AppIdSha256 -ceq $Value.ToolBindings[1].AppIdSha256){throw 'TCP_TUPLE_DISTINCT_TOOL_IDENTITIES'}
}
function Assert-CFA1TcpTupleRowsEqual {
    param($Actual,$Expected,[string[]]$Fields,[string]$Label)
    if($Actual -isnot [Array] -or $Expected -isnot [Array] -or $Actual.Count -ne $Expected.Count){throw ('TCP_TUPLE_ROWS_'+$Label)}
    for($index=0;$index -lt $Expected.Count;$index++){
        Assert-CFA1TcpTupleProperties $Actual[$index] $Fields $Label
        Assert-CFA1TcpTupleProperties $Expected[$index] $Fields $Label
        foreach($field in $Fields){
            if($Actual[$index].$field -cne $Expected[$index].$field -or
               $Actual[$index].$field.GetType() -ne $Expected[$index].$field.GetType()){throw ('TCP_TUPLE_ROWS_'+$Label)}
        }
    }
}
function Assert-CFA1TcpTupleStaticReceipt {
    param($Receipt,$Descriptor)
    Assert-CFA1TcpTupleDescriptor $Descriptor
    if($Receipt.schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_STATIC_REVIEW_V1' -or
       $Receipt.mode -cne 'BuildOnly' -or $Receipt.build_nonce -cne $Descriptor.BuildNonce -or
       $Receipt.request_sha256 -cne $Descriptor.RequestSha256 -or $Receipt.source_manifest_sha256 -cne $Descriptor.SourceManifestSha256 -or
       $Receipt.exact_build_result_sha256 -cne $Descriptor.BuildResultSha256 -or $Receipt.exact_exe_sha256 -cne $Descriptor.ExeSha256){
        throw 'TCP_TUPLE_STATIC_RECEIPT_BINDING'
    }
    foreach($field in @('object_format_passed','pe_protections_passed','imports_passed','fixed_stack_frames_passed')){
        if($Receipt.$field -isnot [bool] -or $Receipt.$field -ne $true){throw 'TCP_TUPLE_STATIC_RECEIPT_PASS'}
    }
    foreach($field in @('persisted_guest_result_bytes_read_by_reviewer','guest_api_observations_independently_requeried','host_executed_images','candidate_executed','guest_accessed_by_reviewer','wfp_or_audit_changed_by_reviewer','production_authorized')){
        if($Receipt.$field -isnot [bool] -or $Receipt.$field -ne $false){throw 'TCP_TUPLE_STATIC_RECEIPT_LIMIT'}
    }
    Assert-CFA1TcpTupleRowsEqual $Receipt.tool_bindings $Descriptor.ToolBindings @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'TOOLS'
    if($Receipt.sources -isnot [Array] -or $Receipt.sources.Count -ne 19){throw 'TCP_TUPLE_STATIC_SOURCE_COUNT'}
}

function Assert-CFA1GuestRequest {
    param($Request,[string]$Operation,[string]$Nonce)
    Assert-CFA1GuestProperties $Request @('Schema','Nonce','Mode','ExpectedGuestSid','ExpectedBefore','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','TcpTupleV1')
    if($Request.Schema -cne 'CNG_TCP_TUPLE_AUDIT_GUEST_REQUEST_V1' -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or
       $Request.Nonce -cne $Nonce -or $Operation -cnotin @('RestoreRehearsal','Execute') -or $Request.Mode -cne $Operation -or
       $Request.ExpectedGuestSid -cnotmatch '^S-1-[0-9-]+$'){throw 'CFA1_REQUEST_BINDING'}
    Assert-CFA1GuestSnapshot $Request.ExpectedBefore
    if($Request.ExpectedBefore.UserSid -cne $Request.ExpectedGuestSid){throw 'CFA1_BEFORE_SID'}
    foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')){if($Request.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'CFA1_SCRIPT_PIN_FORMAT'}}
    if($Request.NativeLibrarySha256 -cne 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97' -or
       $Request.RunnerSha256 -cne '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'){throw 'TCP_TUPLE_SHARED_LIBRARY_PIN'}
    Assert-CFA1TcpTupleDescriptor $Request.TcpTupleV1
}
function Import-CFA1PinnedFunctions {
    param([string]$Path,[string]$Hash,[switch]$RenameTcpTupleImport)
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-CFA1GuestSha256 $raw) -cne $Hash){throw 'CFA1_IMPORT_HASH'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($raw),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'CFA1_IMPORT_PARSE'}
    foreach($node in @($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})){
        $name=$node.Name
        if($RenameTcpTupleImport -and $name -ceq 'Import-TcpTupleBuildLibrary'){$name='Import-CFA1TcpTupleBuildLibrary'}
        $definition=$node.Extent.Text -creplace ('^function '+[regex]::Escape($node.Name)),('function script:'+$name)
        . ([scriptblock]::Create($definition))
    }
}
# Import the exact TCP driver and shared build definitions, then substitute
# only child supervision with the reviewed unchanged CFA1 runner.
function Import-TcpTupleBuildLibrary {
    param([string]$Path)
    Import-CFA1TcpTupleBuildLibrary $Path
    function script:Invoke-DiagnosticChildJob {
        param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
        if($script:CFA1NativeInvocationAttempted){throw 'CFA1_NATIVE_ONCE_ONLY'}
        $script:CFA1NativeInvocationAttempted=$true
        $script:CFA1LastRunner=Invoke-CFA1TcpTupleNativeRunner $Plan $Cmd $EnvironmentBlock $BudgetMs $script:CFA1RunnerContext $script:CFA1ActiveRequest.TcpTupleV1
        return $script:CFA1LastRunner
    }
}
function Read-CFA1TcpTupleNativePlanText {
    param([string]$Path)
    $null=Assert-CFA1GuestPath $Path
    $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($file.PSIsContainer -or $file.Length -lt 1 -or $file.Length -gt 8192){throw 'TCP_TUPLE_NATIVE_PLAN_SIZE'}
    $bytes=[IO.File]::ReadAllBytes($Path)
    if($bytes.Length -lt 1 -or $bytes.Length -gt 8192){throw 'TCP_TUPLE_NATIVE_PLAN_SIZE'}
    foreach($byte in $bytes){if($byte -gt 127){throw 'TCP_TUPLE_NATIVE_PLAN_ENCODING'}}
    return [Text.Encoding]::ASCII.GetString($bytes)
}
function Assert-CFA1TcpTupleNativePlan {
    param($Plan,[string]$Cmd,[int]$BudgetMs,$Context,$Descriptor)
    Assert-CFA1TcpTupleDescriptor $Descriptor
    # The pinned driver creates a Hashtable. Its keys are the plan schema;
    # adapted-object metadata such as Count/Keys/Values are not input fields.
    if($Plan -isnot [Collections.IDictionary] -or @($Plan.Keys).Count -ne 3){throw 'TCP_TUPLE_SHAPE_NATIVE_PLAN'}
    foreach($field in @('CmdPath','StdoutPath','StderrPath')){
        if(@($Plan.Keys) -cnotcontains $field){throw 'TCP_TUPLE_SHAPE_NATIVE_PLAN'}
    }
    if($BudgetMs -ne 180000 -or $Cmd -cne (Join-Path $env:SystemRoot 'System32\cmd.exe') -or
       $Context.Nonce -isnot [string] -or $Context.Nonce -cnotmatch '^[a-f0-9]{32}$' -or
       $Context.StageRoot -cne (Join-Path $env:LOCALAPPDATA ('CNG-TcpTuple-Audit-V1-'+$Context.Nonce))){throw 'TCP_TUPLE_FIXED_NATIVE_RUN'}
    $expectedRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Execution-'+$Context.Nonce)
    foreach($pair in @(@('CmdPath','execute.cmd'),@('StdoutPath','candidate.stdout.txt'),@('StderrPath','candidate.stderr.txt'))){
        if($Plan.($pair[0]) -isnot [string] -or $Plan.($pair[0]) -cne (Join-Path $expectedRoot $pair[1])){throw 'TCP_TUPLE_NATIVE_PLAN_BINDING'}
    }
    $exe=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Build-'+$Descriptor.BuildNonce+'\build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe')
    $confirmation=Join-Path $expectedRoot 'confirmation.txt'
    $expected=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply --run-nonce {1} <"{2}"' -f $exe,$Context.Nonce,$confirmation),'exit /b %ERRORLEVEL%')
    if((Read-CFA1TcpTupleNativePlanText $Plan.CmdPath) -cne (($expected -join "`r`n")+"`r`n") -or
       (Read-CFA1TcpTupleNativePlanText $confirmation) -cne "A750 P0 TCP TUPLE DIAGNOSTIC V1 - ISOLATED VM ONLY`r`n"){
        throw 'TCP_TUPLE_FIXED_COMMAND_BINDING'
    }
    return $expectedRoot
}
function Invoke-CFA1TcpTupleNativeRunner {
    param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs,$Context,$Descriptor)
    $expectedRoot=Assert-CFA1TcpTupleNativePlan $Plan $Cmd $BudgetMs $Context $Descriptor
    # This type is compiled before arming from the byte-identical pinned CFA1
    # library. The old V4-specific PS command validator is never dispatched.
    if($null -eq ('Cng.ConnectionFailureAuditV1.NativeJob' -as [type])){throw 'CFA1_RUNNER_NOT_PREFLIGHTED'}
    $identity=$Context.WatchdogIdentity
    $arguments='"'+$Cmd+'" /D /C ""'+$Plan.CmdPath+'""'
    return [Cng.ConnectionFailureAuditV1.NativeJob]::Run($Cmd,$arguments,$expectedRoot,
        $Plan.StdoutPath,$Plan.StderrPath,$EnvironmentBlock,180000,
        [int]$identity.Pid,[long]$identity.CreatedFileTime,[string]$identity.ImagePath,[string]$Context.WatchdogImageSha256,
        (Join-Path $Context.StageRoot 'cancel.request.json'),(Join-Path $Context.StageRoot 'watchdog-operation.json'),[string]$Context.OperationSha256)
}

function Get-CFA1NativeActiveWindow {
    param($V4)
    if($null -eq $V4 -or $null -eq $V4.RawTextEvidence -or $V4.RawTextEvidence.Complete -ne $true){throw 'CFA1_NATIVE_RAW_INCOMPLETE'}
    $rows=@($V4.RawTextEvidence.Files|Where-Object {$_.Name -ceq 'candidate.stdout.txt'})
    if($rows.Count -ne 1 -or $rows[0].State -cne 'Captured' -or $rows[0].Partial -ne $false -or $rows[0].Truncated -ne $false){throw 'CFA1_NATIVE_STDOUT_INCOMPLETE'}
    $bytes=[Convert]::FromBase64String($rows[0].ContentBase64)
    if($bytes.Length -ne $rows[0].CapturedBytes -or (Get-CFA1GuestSha256 $bytes) -cne $rows[0].CapturedSha256){throw 'CFA1_NATIVE_STDOUT_HASH'}
    # The new native emits one canonical complete observation with real Active
    # FILETIMEs. Never infer an interval from outer coordinator timings.
    $text=[Text.Encoding]::UTF8.GetString($bytes)
    if([regex]::Matches($text,'\bA750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION\b').Count -ne 1){throw 'CFA1_ACTUAL_ACTIVE_WINDOW_MISSING'}
    $match=[regex]::Match($text,'(?m)^A750P0_TCP_TUPLE_DIAGNOSTIC_V1_EVENT_OBSERVATION count=([0-9]{1,2}) complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=([0-9]{1,10}) options_typed=1 options_unchanged=1 window_start=([1-9][0-9]{0,18}) window_end=([1-9][0-9]{0,18})\r?$')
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
    return [pscustomobject]@{StartFileTime=[string]$start;EndFileTime=[string]$end;Source='TcpTupleV1NativeEventObservationFILETIME';Mode='EventObservationComplete'}
}
function Invoke-CFA1CoordinatorCore {
    param($Request,$Backend)
    $cleanup=New-Object 'Collections.Generic.List[string]'
    $result=[ordered]@{Schema='CNG_TCP_TUPLE_AUDIT_GUEST_RESULT_V1';Nonce=$Request.Nonce;Mode=$Request.Mode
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
        if($null -eq $native.V4.Command -or $native.V4.Command.ContainmentVerified -ne $true){throw 'TCP_TUPLE_NATIVE_CONTAINMENT_UNVERIFIED'}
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
function Test-CFA1TcpTuplePreflight {
    param($Request,[string]$Root,$Pins)
    $v=$Request.TcpTupleV1
    Assert-CFA1TcpTupleDescriptor $v
    Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1') $v.DriverSha256 -RenameTcpTupleImport
    Import-TcpTupleBuildLibrary (Join-Path $v.RequestRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')
    Add-CFA1GuestFilePin (Join-Path $v.RequestRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1') '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568' $Pins
    $facts=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $facts
    if($facts.Sid -cne $Request.ExpectedGuestSid){throw 'TCP_TUPLE_GUEST_SID'}
    $old=Read-TcpTupleRequest $v.RequestRoot $v.RequestSha256 'Execute' $Pins
    if($old.BuildNonce -cne $v.BuildNonce){throw 'TCP_TUPLE_BUILD_NONCE'}
    Add-CFA1GuestFilePin (Join-Path $v.RequestRoot 'request.json') $v.RequestSha256 $Pins 32768
    $buildRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Build-'+$v.BuildNonce)
    $buildResult=Join-Path $buildRoot 'result.json'
    Add-CFA1GuestFilePin $buildResult $v.BuildResultSha256 $Pins 4194304
    $prior=[IO.File]::ReadAllText($buildResult)|ConvertFrom-CFA1Json
    Assert-TcpTuplePriorBuild $prior $v.RequestSha256 $v.BuildNonce
    $exe=Join-Path $buildRoot 'build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe'
    Add-CFA1GuestFilePin $exe $v.ExeSha256 $Pins
    $record=@($prior.Artifacts|Where-Object {$_.Role -ceq 'Exe'})
    if($record.Count -ne 1 -or $record[0].Sha256 -cne $v.ExeSha256 -or $record[0].Path -cne $exe -or
       $record[0].Bytes -ne (Get-Item -LiteralPath $exe).Length){throw 'TCP_TUPLE_EXE_RECEIPT'}
    Assert-TcpTuplePe ([IO.File]::ReadAllBytes($exe))
    Assert-TcpTupleInputs $v.RequestRoot $old $Pins 'Execute' (Join-Path $buildRoot 'source')
    Assert-CFA1TcpTupleRowsEqual $old.Tools $v.ToolBindings @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'REQUEST_TOOLS'
    $receipt=[IO.File]::ReadAllText((Join-Path $Root 'tcp-tuple-static-receipt.json'))|ConvertFrom-CFA1Json
    Assert-CFA1TcpTupleStaticReceipt $receipt $v
    Assert-CFA1TcpTupleRowsEqual $old.Sources $receipt.sources @('Name','Bytes','Sha256') 'REQUEST_SOURCES'
    $null=Assert-TcpTupleToolPreparation $old $Pins
    $queries=New-Object 'Collections.Generic.List[object]'
    Assert-TcpTupleToolAppIds $old.Tools $queries
    # All native compilation and actual-tool verification precede arming.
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
    $info.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $Root 'A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1')+'" -OperationPath "'+$operationPath+'" -ExpectedOperationSha256 '+$hash+' -ExecutionNonce '+$Request.Nonce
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
            Test-CFA1TcpTuplePreflight $Request $Root $Pins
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
            if($script:CFA1TcpTupleInvocationAttempted){throw 'TCP_TUPLE_NATIVE_ONCE_ONLY'}
            $script:CFA1TcpTupleInvocationAttempted=$true
            $v4=Invoke-TcpTupleDiagnosticGuest 'Execute' $script:CFA1ActiveRequest.TcpTupleV1.RequestRoot $script:CFA1ActiveRequest.TcpTupleV1.RequestSha256 $Held.Nonce $script:CFA1ActiveRequest.TcpTupleV1.ExeSha256 $script:CFA1ActiveRequest.TcpTupleV1.BuildResultSha256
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
       $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-TcpTuple-Audit-V1-'+$Nonce))){throw 'CFA1_FRESH_CANONICAL_GUEST_STAGE'}
    $null=Assert-CFA1GuestPath $Root
    $pins=New-Object 'Collections.Generic.List[object]';$result=$null
    try{
        $path=Join-Path $Root 'request.json';Add-CFA1GuestFilePin $path $RequestHash $pins 131072
        $request=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
        Assert-CFA1GuestRequest $request $Operation $Nonce
        $stagePins=@(
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1',$request.NativeLibrarySha256),
            @('A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1',$request.WatchdogSha256),
            @('A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1',$request.GuestScriptSha256),
            @('A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',$request.RunnerSha256),
            @('A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1',$request.TcpTupleV1.DriverSha256),
            @('A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1',$request.TcpTupleV1.ReaderSha256),
            @('tcp-tuple-static-receipt.json',$request.TcpTupleV1.StaticReceiptSha256))
        foreach($row in $stagePins){Add-CFA1GuestFilePin (Join-Path $Root $row[0]) $row[1] $pins}
        if($script:CFA1GuestScriptPath -cne (Join-Path $Root 'A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1')){throw 'CFA1_RUNNING_GUEST_SOURCE_PATH'}
        foreach($name in @('watchdog-operation.json','watchdog-prepared.json','enable.request.json','watchdog-enabled.json','stop.request.json','cancel.request.json','watchdog-finished.json','watchdog-mutation.json','coordinator-enabled.json','native-completion.json','rehearsal-exit.json','result.json')){
            if((Test-Path -LiteralPath (Join-Path $Root $name)) -or (Test-Path -LiteralPath (Join-Path $Root ($name+'.pending')))){throw 'CFA1_STAGE_ALREADY_USED'}
        }
        Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1') $request.NativeLibrarySha256
        Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1') $request.RunnerSha256
        $script:CFA1ActiveRequest=$request;$script:CFA1TcpTupleInvocationAttempted=$false;$script:CFA1NativeInvocationAttempted=$false;$script:CFA1LastRunner=$null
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
