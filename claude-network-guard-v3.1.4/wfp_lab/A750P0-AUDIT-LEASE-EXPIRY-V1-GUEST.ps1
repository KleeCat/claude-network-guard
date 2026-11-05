# Separate finite lease expiry coordinator; dot-source defines functions only.
[CmdletBinding()]
param([ValidateSet('','RestoreRehearsal','LeaseExpiryWhileAlive')][string]$Mode='',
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
    foreach($field in @('ConnectionGuid','PacketDropGuid','UserSid','CapturedUtc')){if($Snapshot.$field -isnot [string]){throw 'ALE1_SNAPSHOT_STRING_TYPE'}}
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
function Import-CFA1PinnedFunctions {
    param([string]$Path,[string]$Hash)
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-CFA1GuestSha256 $raw) -cne $Hash){throw 'CFA1_IMPORT_HASH'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($raw),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'CFA1_IMPORT_PARSE'}
    foreach($node in @($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})){
        $name=$node.Name
        $definition=$node.Extent.Text -creplace ('^function '+[regex]::Escape($node.Name)),('function script:'+$name)
        . ([scriptblock]::Create($definition))
    }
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
    if($Kind -cnotin @('PREPARED','MUTATION','ENABLED','FINISHED')){throw 'ALE1_RECEIPT_KIND'}
    $path=Join-Path $Held.StageRoot ('watchdog-'+$Kind.ToLowerInvariant()+'.json')
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){return $null}
    $raw=Read-CngAleRawJson $path
    Assert-CFA1CoordinatorReceiptBinding $raw.Value $Kind $Held
    if($Kind -ceq 'FINISHED'){$Held.FinishedSha256=$raw.Sha256}
    return $raw.Value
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
function Start-CFA1GuestWatchdog {
    param($Request,$Before,[int]$Lease,[string]$Root,$Pins)
    $parent=Get-CFA1CurrentProcessIdentity
    $operation=[ordered]@{Schema='CNG_CFA1_WATCHDOG_OPERATION_V1';Nonce=$Request.Nonce
        Mode='Rehearsal'
        ParentPid=$parent.Pid;ParentCreatedFileTime=[string]$parent.CreatedFileTime;ParentImagePath=$parent.ImagePath
        StageRoot=$Root;Before=$Before;LeaseSemantic=$Lease;LeaseMs=5000
        NativeLibrarySha256=$Request.NativeLibrarySha256;WatchdogSha256=$Request.WatchdogSha256
        GuestScriptSha256=$Request.GuestScriptSha256;RunnerSha256=$Request.RunnerSha256;ExpectedGuestSid=$Request.ExpectedGuestSid}
    $operationPath=Join-Path $Root 'watchdog-operation.json'
    $hash=Write-CFA1GuestNewJson $operationPath $operation
    Add-CFA1GuestFilePin $operationPath $hash $Pins 131072
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$parent.ImagePath;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.WorkingDirectory=$Root
    $info.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $Root 'A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1')+'" -OperationPath "'+$operationPath+'" -ExpectedOperationSha256 '+$hash+' -ExecutionNonce '+$Request.Nonce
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
        return [pscustomobject]@{StageRoot=$Root;Nonce=$Request.Nonce;OperationSha256=$hash;Identity=$identity;ParentIdentity=$parent;FinishedSha256=$null;ObservationSha256=$null;Handle=$handle;Process=$process}
    }catch{
        if($null -ne $handle){Close-CFA1ProcessIdentity -Held $handle}
        $process.Dispose();throw
    }
}
function Test-CngAleInteger {
    param($Value,[long]$Minimum=0,[long]$Maximum=[long]::MaxValue)
    return (($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) -and $Value -ge $Minimum -and $Value -le $Maximum)
}
function Assert-CngAleIdentity {
    param($Value,$Expected)
    Assert-CFA1GuestProperties $Value @('Pid','CreatedFileTime','ImagePath')
    if(-not (Test-CngAleInteger $Value.Pid 1 ([int]::MaxValue)) -or $Value.CreatedFileTime -isnot [string] -or $Value.CreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or $Value.ImagePath -isnot [string] -or $Value.ImagePath -cnotmatch '^C:\\[^\x00-\x1f]+\.exe$'){throw 'ALE1_PROCESS_IDENTITY'}
    if($null -ne $Expected){foreach($field in @('Pid','CreatedFileTime','ImagePath')){if($Value.$field -cne $Expected.$field){throw 'ALE1_PROCESS_IDENTITY_BINDING'}}}
}
function Assert-CFA1GuestRequest {
    param($Request,[string]$Operation,[string]$Nonce)
    Assert-CFA1GuestProperties $Request @('Schema','Nonce','Mode','ExpectedGuestSid','ExpectedBefore','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')
    foreach($name in @('Schema','Nonce','Mode','ExpectedGuestSid','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')){if($Request.$name -isnot [string]){throw 'ALE1_REQUEST_STRING'}}
    if($Request.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST' -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Request.Nonce -cne $Nonce -or $Operation -cnotin @('RestoreRehearsal','LeaseExpiryWhileAlive') -or $Request.Mode -cne $Operation){throw 'ALE1_REQUEST_BINDING'}
    Assert-CFA1GuestSnapshot $Request.ExpectedBefore
    if($Request.ExpectedGuestSid -cne 'S-1-5-21-3004590264-1843702673-2202981626-1001' -or $Request.ExpectedBefore.UserSid -cne $Request.ExpectedGuestSid -or $Request.ExpectedBefore.ConnectionSemantic -ne 0 -or $Request.ExpectedBefore.EffectiveSemantic -ne 0 -or $Request.ExpectedBefore.PacketDropSemantic -ne 0){throw 'ALE1_FIXED_BASELINE'}
    foreach($field in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')){if($Request.$field -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_SOURCE_PIN'}}
    if($Request.NativeLibrarySha256 -cne 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97' -or $Request.RunnerSha256 -cne '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'){throw 'ALE1_FROZEN_SOURCE_PIN'}
}
function Assert-CngAleReceiptShape {
    param($Value,[string]$Kind,$Held)
    $names=@('Schema','Nonce','OperationSha256','WatchdogIdentity')
    switch -CaseSensitive ($Kind){
        'PREPARED' {$names+=@('Prepared','Before','LeaseSemantic','LeaseMs')}
        'MUTATION' {$names+=@('MutationMayHaveHappened','LeaseSemantic')}
        'ENABLED' {$names+=@('Enabled','Changed','MutationMayHaveHappened','Snapshot')}
        default {throw 'ALE1_RECEIPT_KIND'}
    }
    Assert-CFA1GuestProperties $Value $names
    foreach($field in @('Schema','Nonce','OperationSha256')){if($Value.$field -isnot [string]){throw 'ALE1_RECEIPT_STRING'}}
    Assert-CFA1CoordinatorReceiptBinding $Value $Kind $Held
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    if($Kind -ceq 'PREPARED'){
        if($Value.Prepared -isnot [bool] -or -not $Value.Prepared -or -not (Test-CngAleInteger $Value.LeaseSemantic 2 2) -or -not (Test-CngAleInteger $Value.LeaseMs 5000 5000)){throw 'ALE1_PREPARED_FLAGS'}
        Assert-CFA1GuestSnapshot $Value.Before
    }
    if($Kind -ceq 'ENABLED'){
        foreach($field in @('Enabled','Changed','MutationMayHaveHappened')){if($Value.$field -isnot [bool] -or -not $Value.$field){throw 'ALE1_ENABLED_FLAGS'}}
        Assert-CFA1GuestSnapshot $Value.Snapshot
    }
    if($Kind -ceq 'MUTATION'){
        if($Value.MutationMayHaveHappened -isnot [bool] -or -not $Value.MutationMayHaveHappened -or -not (Test-CngAleInteger $Value.LeaseSemantic 2 2)){throw 'ALE1_MUTATION_FLAGS'}
    }
}
function Assert-CngAleFinished {
    param($Value,$Held,$Before)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','WatchdogIdentity','Success','PolicyRestored','PacketDropUnchanged','Reason','PrimaryError','CleanupErrors','FinalSnapshot','NativeCompletion','Prepared','Enabled','Changed','MutationMayHaveHappened','RehearsalRestorationVerified','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')
    foreach($field in @('Schema','Nonce','OperationSha256','Reason','PrimaryError','NativeCompletion')){if($Value.$field -isnot [string]){throw 'ALE1_FINISHED_STRING'}}
    Assert-CFA1CoordinatorReceiptBinding $Value 'FINISHED' $Held
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    foreach($name in @('Prepared','Enabled','Changed','MutationMayHaveHappened','PolicyRestored','PacketDropUnchanged')){if($Value.$name -isnot [bool] -or $Value.$name -ne $true){throw 'ALE1_FINISHED_TRUE_FLAGS'}}
    foreach($name in @('Success','RehearsalRestorationVerified','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')){if($Value.$name -isnot [bool] -or $Value.$name -ne $false){throw 'ALE1_FINISHED_FALSE_FLAGS'}}
    if($Value.Reason -cne 'LeaseExpired' -or $Value.PrimaryError -cne 'CFA1_LEASEEXPIRED' -or $Value.NativeCompletion -cne 'Unverified' -or $Value.CleanupErrors -isnot [Array] -or $Value.CleanupErrors.Count){throw 'ALE1_FINISHED_EXPECTED_EXPIRY'}
    Assert-CFA1GuestRestoredSnapshot $Value.FinalSnapshot $Before
}
function Assert-CngAleObservationPrefix {
    param([object[]]$Events,[long]$MutationOrdinal,[long]$EnabledOrdinal,[long]$ExpiryOrdinal,[long]$LeaseStart)
    # The observation wraps a source-locked core. Only its actual prepare,
    # enable and nonterminal polling grammar may precede the expiry suffix.
    $prefix=@('Identity:','OpenParent:','ParentAlive:','Query:','ReadControl:enable','ReadControl:stop','ReadControl:cancel','CoreNowMs:','ReceiptPersisted:prepared')
    $enable=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable','ParentAlive:','Query:','CoreNowMs:','ReceiptPersisted:mutation','SetBegin:','SetEnd:','Query:','ParentAlive:','ReceiptPersisted:enabled')
    $waiting=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable')
    $enabledPoll=@('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop')
    $enableIndex=$MutationOrdinal-9
    $pollIndex=$EnabledOrdinal
    $expiryIndex=$ExpiryOrdinal-1
    if($enableIndex -lt $prefix.Count -or (($enableIndex-$prefix.Count)%$waiting.Count) -ne 0 -or
        $EnabledOrdinal -ne ($enableIndex+$enable.Count) -or $expiryIndex -lt $pollIndex -or
        (($expiryIndex-$pollIndex)%$enabledPoll.Count) -ne 0){throw 'ALE1_EXPIRY_PREFIX'}
    for($i=0;$i -lt $prefix.Count;$i++){
        if(($Events[$i].Kind+':'+$Events[$i].Data.Name) -cne $prefix[$i]){throw 'ALE1_EXPIRY_PREFIX'}
    }
    foreach($i in @(4,5,6)){if($null -ne $Events[$i].Data.Value){throw 'ALE1_EXPIRY_PRECREATED_CONTROL'}}
    $preparedNow=[long]$Events[7].Data.Value
    for($cursor=$prefix.Count;$cursor -lt $enableIndex;$cursor+=$waiting.Count){
        for($i=0;$i -lt $waiting.Count;$i++){
            if(($Events[$cursor+$i].Kind+':'+$Events[$cursor+$i].Data.Name) -cne $waiting[$i]){throw 'ALE1_EXPIRY_PRE_ENABLE_LOOP'}
        }
        if(($Events[$cursor].Data.Value-$preparedNow) -ge 15000 -or $null -ne $Events[$cursor+4].Data.Value){throw 'ALE1_EXPIRY_PRE_ENABLE_LOOP'}
    }
    for($i=0;$i -lt $enable.Count;$i++){
        if(($Events[$enableIndex+$i].Kind+':'+$Events[$enableIndex+$i].Data.Name) -cne $enable[$i]){throw 'ALE1_EXPIRY_ENABLE_SEQUENCE'}
    }
    if(($Events[$enableIndex].Data.Value-$preparedNow) -ge 15000 -or $null -eq $Events[$enableIndex+4].Data.Value -or
        $Events[$enableIndex+7].Data.Value -cne $LeaseStart){throw 'ALE1_EXPIRY_ENABLE_SEQUENCE'}
    for($cursor=$pollIndex;$cursor -lt $expiryIndex;$cursor+=$enabledPoll.Count){
        for($i=0;$i -lt $enabledPoll.Count;$i++){
            if(($Events[$cursor+$i].Kind+':'+$Events[$cursor+$i].Data.Name) -cne $enabledPoll[$i]){throw 'ALE1_EXPIRY_ENABLED_LOOP'}
        }
        if(($Events[$cursor].Data.Value-$LeaseStart) -ge 5000){throw 'ALE1_EXPIRY_ENABLED_LOOP'}
    }
}
function Assert-CngAleObservation {
    param($Value,$Held,$Request,$Finished)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','CoreSha256','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','WatchdogIdentity','ParentIdentity','Clock','Frequency','ObservationComplete','Dropped','Truncated','Malformed','PrimaryError','CleanupErrors','LeaseStartCoreNowMs','Events')
    foreach($field in @('Schema','Nonce','OperationSha256','CoreSha256','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','Clock')){if($Value.$field -isnot [string]){throw 'ALE1_OBSERVATION_STRING'}}
    if($Value.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_WATCHDOG_OBSERVATION' -or $Value.Nonce -cne $Held.Nonce -or $Value.OperationSha256 -cne $Held.OperationSha256 -or $Value.CoreSha256 -cne '9DAB8719B51E907686B95AE507156528CFC3A26707345ACE2AB2F2E69A13FF00'){throw 'ALE1_OBSERVATION_BINDING'}
    foreach($name in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')){if($Value.$name -cne $Request.$name){throw 'ALE1_OBSERVATION_SOURCE'}}
    Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    Assert-CngAleIdentity $Value.ParentIdentity $Held.ParentIdentity
    if($Value.Clock -cne 'Stopwatch.GetTimestamp/Frequency' -or -not (Test-CngAleInteger $Value.Frequency 1) -or $Value.ObservationComplete -isnot [bool] -or -not $Value.ObservationComplete -or -not (Test-CngAleInteger $Value.Dropped) -or $Value.Dropped -ne 0 -or $Value.Truncated -isnot [bool] -or $Value.Truncated -or $Value.Malformed -isnot [bool] -or $Value.Malformed -or $null -ne $Value.PrimaryError -or $Value.CleanupErrors -isnot [Array] -or $Value.CleanupErrors.Count){throw 'ALE1_OBSERVATION_INCOMPLETE'}
    if(-not (Test-CngAleInteger $Value.LeaseStartCoreNowMs) -or $Value.Events -isnot [Array] -or $Value.Events.Count -lt 20 -or $Value.Events.Count -gt 2048 -or [Text.Encoding]::UTF8.GetByteCount(($Value|ConvertTo-Json -Depth 48 -Compress)) -gt 1048576){throw 'ALE1_OBSERVATION_BOUNDS'}
    $lastTicks=-1L;$lastCore=-1L;$ordinal=0L;$latestCore=$null;$mutation=$null;$cancel=$null;$enabled=$null;$finishedEvent=$null;$beforeClose=$null;$close=$null;$publication=$null;$lastQuery=$null;$sets=New-Object 'Collections.Generic.List[object]';$setEnds=0;$lastCoreOrdinal=0L;$expiryAlive=$false;$expiryCancelAbsent=$false;$parentEvents=0;$preparedCount=0;$identityCount=0;$openCount=0;$queryCount=0;$pendingSet=$false
    foreach($event in $Value.Events){
        Assert-CFA1GuestProperties $event @('Ordinal','Kind','Utc','Ticks','CoreNowMs','Data');Assert-CFA1GuestProperties $event.Data @('Name','Value','Error')
        $ordinal++
        if($event.Kind -isnot [string] -or -not (Test-CngAleInteger $event.Ordinal 1) -or $event.Ordinal -ne $ordinal -or -not (Test-CngAleInteger $event.Ticks) -or $event.Ticks -lt $lastTicks -or $event.Utc -isnot [string] -or $event.Utc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$' -or $event.Data.Name -isnot [string] -or $null -ne $event.Data.Error){throw 'ALE1_OBSERVATION_EVENT'}
        $utc=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse($event.Utc,[ref]$utc)){throw 'ALE1_OBSERVATION_TIME'}
        $lastTicks=$event.Ticks
        if($event.Kind -ceq 'CoreNowMs'){
            if(-not (Test-CngAleInteger $event.Data.Value) -or $event.Data.Value -lt $lastCore -or $event.CoreNowMs -cne $event.Data.Value){throw 'ALE1_CORE_CLOCK'}
            $lastCore=$event.Data.Value;$latestCore=$lastCore;$lastCoreOrdinal=$event.Ordinal;$expiryAlive=$false;$expiryCancelAbsent=$false
        }
        if(($null -eq $latestCore -and $null -ne $event.CoreNowMs) -or ($null -ne $latestCore -and $event.CoreNowMs -cne $latestCore)){throw 'ALE1_EVENT_CORE_CLOCK'}
        switch -CaseSensitive ($event.Kind){
            'Identity' {$identityCount++;Assert-CngAleIdentity $event.Data.Value $Held.Identity}
            'OpenParent' {$openCount++;Assert-CngAleIdentity $event.Data.Value $Held.ParentIdentity}
            'ParentAlive' {if($event.Data.Value -isnot [bool] -or -not $event.Data.Value){throw 'ALE1_PARENT_NOT_ALIVE'};$parentEvents++;if($event.Ordinal -gt $lastCoreOrdinal){$expiryAlive=$true}}
            'BeforeCloseParentAlive' {if($null -ne $beforeClose -or $event.Data.Value -isnot [bool] -or -not $event.Data.Value){throw 'ALE1_CLOSE_PARENT_NOT_ALIVE'};$beforeClose=$event.Ordinal}
            'CloseParent' {if($null -ne $close){throw 'ALE1_DUPLICATE_CLOSE'};$close=$event.Ordinal}
            'Query' {$queryCount++;Assert-CFA1GuestSnapshot $event.Data.Value;if($queryCount -le 2){Assert-CFA1SameGuestBefore $event.Data.Value $Request.ExpectedBefore};if($queryCount -eq 3){Assert-CFA1LeaseReadback $event.Data.Value $Request.ExpectedBefore 2};$lastQuery=$event}
            'SetBegin' {if($pendingSet -or -not (Test-CngAleInteger $event.Data.Value 0 3)) {throw 'ALE1_SET_SEMANTIC'};$pendingSet=$true;$sets.Add($event)}
            'SetEnd' {if(-not $pendingSet -or $null -ne $event.Data.Value){throw 'ALE1_SET_END'};$pendingSet=$false;$setEnds++}
            'ReadControl' {
                if($event.Data.Name -cnotin @('enable','stop','cancel')){throw 'ALE1_CONTROL_KIND'}
                if($null -ne $event.Data.Value){
                    Assert-CFA1GuestProperties $event.Data.Value @('Schema','Nonce','OperationSha256');foreach($field in @('Schema','Nonce','OperationSha256')){if($event.Data.Value.$field -isnot [string]){throw 'ALE1_CONTROL_STRING'}}
                    if($event.Data.Name -cne 'enable' -or $event.Data.Value.Schema -cne 'CNG_CFA1_ENABLE_REQUEST_V1' -or $event.Data.Value.Nonce -cne $Held.Nonce -or $event.Data.Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_UNEXPECTED_CONTROL'}
                }
                if($event.Data.Name -ceq 'cancel' -and $null -eq $event.Data.Value -and $event.Ordinal -gt $lastCoreOrdinal){$expiryCancelAbsent=$true}
            }
            'ReceiptPersisted' {
                switch -CaseSensitive ($event.Data.Name){
                    'prepared' {$preparedCount++;Assert-CngAleReceiptShape $event.Data.Value 'PREPARED' $Held;Assert-CFA1SameGuestBefore $event.Data.Value.Before $Request.ExpectedBefore}
                    'mutation' {if($null -ne $mutation -or $latestCore -cne $Value.LeaseStartCoreNowMs){throw 'ALE1_LEASE_START_MAPPING'};Assert-CngAleReceiptShape $event.Data.Value 'MUTATION' $Held;Assert-CFA1GuestMutationIntent $event.Data.Value $Held $Request.ExpectedBefore;$mutation=$event.Ordinal}
                    'enabled' {if($null -ne $enabled){throw 'ALE1_DUPLICATE_ENABLED'};Assert-CngAleReceiptShape $event.Data.Value 'ENABLED' $Held;Assert-CFA1LeaseReadback $event.Data.Value.Snapshot $Request.ExpectedBefore 2;$enabled=$event.Ordinal}
                    'cancel' {if($null -ne $cancel){throw 'ALE1_DUPLICATE_CANCEL'};Assert-CFA1GuestProperties $event.Data.Value @('Schema','Nonce','OperationSha256');foreach($field in @('Schema','Nonce','OperationSha256')){if($event.Data.Value.$field -isnot [string]){throw 'ALE1_CONTROL_STRING'}};if($event.Data.Value.Schema -cne 'CNG_CFA1_CANCEL_REQUEST_V1' -or $event.Data.Value.Nonce -cne $Held.Nonce -or $event.Data.Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_CANCEL_BINDING'};$cancel=$event.Ordinal}
                    'finished' {if($null -ne $finishedEvent -or ($event.Data.Value|ConvertTo-Json -Depth 32 -Compress) -cne ($Finished|ConvertTo-Json -Depth 32 -Compress)){throw 'ALE1_FINISHED_EVENT'};$finishedEvent=$event.Ordinal}
                    default {throw 'ALE1_RECEIPT_KIND'}
                }
            }
            'ObservationPublicationAttempt' {if($null -ne $publication){throw 'ALE1_DUPLICATE_PUBLICATION'};$publication=$event.Ordinal}
            'CoreNowMs' {}
            default {throw 'ALE1_UNKNOWN_EVENT'}
        }
        if($event.Kind -cnotin @('ReadControl','ReceiptPersisted') -and $event.Data.Name -cne ''){throw 'ALE1_EVENT_NAME'}
    }
    if($pendingSet -or $preparedCount -ne 1 -or $identityCount -ne 1 -or $openCount -ne 1 -or $queryCount -ne 5 -or $sets.Count -ne 2 -or $setEnds -ne 2 -or $sets[0].Data.Value -ne 2 -or $sets[1].Data.Value -ne 0 -or $null -eq $mutation -or $null -eq $enabled -or $null -eq $cancel -or $null -eq $beforeClose -or $null -eq $close -or $null -eq $finishedEvent -or $null -eq $publication -or $mutation -ge $sets[0].Ordinal -or $sets[0].Ordinal -ge $enabled -or $enabled -ge $lastCoreOrdinal -or $lastCoreOrdinal -ge $cancel -or $cancel -ge $sets[1].Ordinal -or $sets[1].Ordinal -ge $lastQuery.Ordinal -or $lastQuery.Ordinal -ge $beforeClose -or $beforeClose -ge $close -or $close -ge $finishedEvent -or $finishedEvent -ge $publication -or $publication -ne $ordinal -or -not $expiryAlive -or -not $expiryCancelAbsent -or $parentEvents -lt 3 -or ($lastCore-$Value.LeaseStartCoreNowMs) -lt 5000){throw 'ALE1_EXPIRY_CAUSAL_SEQUENCE'}
    Assert-CFA1GuestRestoredSnapshot $lastQuery.Data.Value $Request.ExpectedBefore
    Assert-CngAleObservationPrefix $Value.Events $mutation $enabled $lastCoreOrdinal $Value.LeaseStartCoreNowMs
    # Exact final core iteration and recovery order. These are source-locked
    # backend calls; a later observer liveness sample cannot replace the core's.
    $suffix=@('CoreNowMs','ReadControl','ParentAlive','ReadControl','ReceiptPersisted','Query','SetBegin','SetEnd','Query','BeforeCloseParentAlive','CloseParent','ReceiptPersisted','ObservationPublicationAttempt')
    if(($Value.Events.Count-$lastCoreOrdinal+1) -ne $suffix.Count){throw 'ALE1_EXPIRY_SUFFIX'}
    for($i=0;$i -lt $suffix.Count;$i++){if($Value.Events[$lastCoreOrdinal-1+$i].Kind -cne $suffix[$i]){throw 'ALE1_EXPIRY_SUFFIX'}}
    foreach($offset in @(1,3)){$control=$Value.Events[$lastCoreOrdinal-1+$offset];if($control.Data.Name -cne 'cancel' -or $null -ne $control.Data.Value){throw 'ALE1_EXPIRY_CANCEL_BEFORE_RESTORE'}}
    if($Value.Events[$lastCoreOrdinal+1].Data.Value -isnot [bool] -or -not $Value.Events[$lastCoreOrdinal+1].Data.Value){throw 'ALE1_EXPIRY_CORE_PARENT_ALIVE'}
    Assert-CFA1LeaseReadback $Value.Events[$lastCoreOrdinal+4].Data.Value $Request.ExpectedBefore 2
    foreach($offset in @(10,12)){if($null -ne $Value.Events[$lastCoreOrdinal-1+$offset].Data.Value){throw 'ALE1_OBSERVATION_NULL_VALUE'}}
}
function Assert-CngAleAfterWatchdog {
    param($Value,$Held,$Before)
    Assert-CFA1GuestProperties $Value @('Schema','Nonce','OperationSha256','CoordinatorIdentity','WatchdogIdentity','FinishedSha256','ObservationSha256','Snapshot','Utc','Ticks','Frequency','SelfAlive','NativeAttempted','StopSent','CancellationSent')
    foreach($field in @('Schema','Nonce','OperationSha256')){if($Value.$field -isnot [string]){throw 'ALE1_AFTER_STRING'}}
    if($Value.Schema -cne 'CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG' -or $Value.Nonce -cne $Held.Nonce -or $Value.OperationSha256 -cne $Held.OperationSha256){throw 'ALE1_AFTER_BINDING'}
    Assert-CngAleIdentity $Value.CoordinatorIdentity $Held.ParentIdentity;Assert-CngAleIdentity $Value.WatchdogIdentity $Held.Identity
    foreach($name in @('FinishedSha256','ObservationSha256')){if($Value.$name -isnot [string] -or $Value.$name -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_AFTER_PIN'}}
    if($Value.FinishedSha256 -cne $Held.FinishedSha256 -or $Value.ObservationSha256 -cne $Held.ObservationSha256){throw 'ALE1_AFTER_RAW_PIN_BINDING'}
    if($Value.Utc -isnot [string] -or $Value.Utc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$'){throw 'ALE1_AFTER_TIME'}
    $utc=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse($Value.Utc,[ref]$utc)){throw 'ALE1_AFTER_TIME'}
    if($Value.SelfAlive -isnot [bool] -or -not $Value.SelfAlive -or -not (Test-CngAleInteger $Value.Ticks) -or -not (Test-CngAleInteger $Value.Frequency 1)){throw 'ALE1_AFTER_SELF_ALIVE'}
    foreach($name in @('NativeAttempted','StopSent','CancellationSent')){if($Value.$name -isnot [bool] -or $Value.$name){throw 'ALE1_AFTER_UNEXPECTED_ACTION'}}
    Assert-CFA1GuestRestoredSnapshot $Value.Snapshot $Before
}
function Invoke-CFA1CoordinatorCore {
    param($Request,[Collections.IDictionary]$Backend,[string]$RequestSha256='')
    if($RequestSha256 -and $RequestSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_REQUEST_HASH_FORMAT'}
    Assert-CFA1GuestRequest $Request $Request.Mode $Request.Nonce
    foreach($name in @('Preflight','Query','StartWatchdog','WaitReceipt','WriteControl','PersistEnabled','AbruptExit','WaitObservation','SettleWatchdog','CaptureAfter','ReadMutationIntent','Restore','CloseWatchdog')){if(-not $Backend.Contains($name) -or $Backend[$name] -isnot [scriptblock]){throw 'ALE1_BACKEND_SHAPE'}}
    $cleanup=New-Object 'Collections.Generic.List[string]'
    $result=[ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT';Nonce=$Request.Nonce;Mode=$Request.Mode;Success=$false;SampleAccepted=$false;LeaseExpiryWhileAliveSampleAccepted=$false;Classification='NOT_STARTED';RequestSha256=$(if($RequestSha256){$RequestSha256}else{$null});OperationSha256=$null
        Before=$null;EnabledSnapshot=$null;FinalSnapshot=$null;WatchdogPrepared=$false;WatchdogEnabled=$false;WatchdogFinished=$null;WatchdogObservation=$null;CoordinatorAfterWatchdog=$null;WatchdogExitCode=$null;WatchdogCompletionVerified=$false
        PolicyObservedOriginal=$false;PolicyRestored=$false;PacketDropUnchanged=$false;AuditPolicyChangedByLease=$false;AuditPolicyMutationMayHaveHappened=$false;NativeAttempted=$false;NativeCompletion='Unverified';CancellationRequested=$false;FallbackRestore=$null;PrimaryError=$null;CleanupErrors=@();UniversalProcessSurvivalProven=$false;OsHardDeadlineProven=$false;ProductionReady=$false}
    $held=$null;$armed=$false;$accepted=$false;$settled=$false
    try{
        $null=& $Backend.Preflight $Request
        $result.Before=& $Backend.Query;Assert-CFA1SameGuestBefore $result.Before $Request.ExpectedBefore
        $lease=([int]$result.Before.ConnectionSemantic -bor 2)
        $held=& $Backend.StartWatchdog $Request $result.Before $lease;$result.OperationSha256=$held.OperationSha256
        $prepared=& $Backend.WaitReceipt 'PREPARED' $held
        Assert-CngAleReceiptShape $prepared 'PREPARED' $held;Assert-CFA1SameGuestBefore $prepared.Before $result.Before
        if($prepared.Prepared -isnot [bool] -or -not $prepared.Prepared -or $prepared.LeaseSemantic -ne 2 -or $prepared.LeaseMs -ne 5000){throw 'ALE1_NOT_PREPARED'}
        $result.WatchdogPrepared=$true;$armed=$true;$result.AuditPolicyMutationMayHaveHappened=$true;$result.AuditPolicyChangedByLease=$null
        $null=& $Backend.WriteControl 'ENABLE' $held
        $enabled=& $Backend.WaitReceipt 'ENABLED' $held;Assert-CngAleReceiptShape $enabled 'ENABLED' $held
        if($enabled.Enabled -isnot [bool] -or -not $enabled.Enabled -or $enabled.Changed -isnot [bool] -or -not $enabled.Changed){throw 'ALE1_NOT_ENABLED'}
        Assert-CFA1LeaseReadback $enabled.Snapshot $result.Before 2
        $result.WatchdogEnabled=$true;$result.AuditPolicyChangedByLease=$true
        $result.EnabledSnapshot=& $Backend.Query;Assert-CFA1LeaseReadback $result.EnabledSnapshot $result.Before 2
        $null=& $Backend.PersistEnabled $result.EnabledSnapshot $held
        if($Request.Mode -ceq 'RestoreRehearsal'){
            $result.Classification='REHEARSAL_INTENTIONAL_COORDINATOR_EXIT'
            $null=& $Backend.AbruptExit ([pscustomobject]$result) $held
            throw 'ALE1_REHEARSAL_EXIT_RETURNED'
        }
        # No control requests are sent during the original finite lease wait.
        # A watchdog-authored cancel is expected evidence, never a trigger for
        # coordinator cancellation or fallback before the watchdog settles.
        $result.WatchdogFinished=& $Backend.WaitReceipt 'FINISHED' $held
        Assert-CngAleFinished $result.WatchdogFinished $held $result.Before
        $result.WatchdogObservation=& $Backend.WaitObservation $held
        Assert-CngAleObservation $result.WatchdogObservation $held $Request $result.WatchdogFinished
        $completion=& $Backend.SettleWatchdog $held
        if($completion.Settled -isnot [bool] -or -not $completion.Settled){throw 'ALE1_WATCHDOG_MAY_STILL_WRITE'}
        $settled=$true;$result.WatchdogCompletionVerified=$true;$result.WatchdogExitCode=$completion.ExitCode
        if(-not (Test-CngAleInteger $completion.ExitCode 0 0)){throw 'ALE1_WATCHDOG_EXIT_CODE'}
        $result.CoordinatorAfterWatchdog=& $Backend.CaptureAfter $held
        Assert-CngAleAfterWatchdog $result.CoordinatorAfterWatchdog $held $result.Before
        if($result.CoordinatorAfterWatchdog.Frequency -ne $result.WatchdogObservation.Frequency -or $result.CoordinatorAfterWatchdog.Ticks -lt $result.WatchdogObservation.Events[-1].Ticks){throw 'ALE1_AFTER_MONOTONIC_ORDER'}
        $result.FinalSnapshot=$result.CoordinatorAfterWatchdog.Snapshot
        $result.PolicyObservedOriginal=$true;$result.PolicyRestored=$true;$result.PacketDropUnchanged=$true
        $accepted=$true;$result.SampleAccepted=$true;$result.LeaseExpiryWhileAliveSampleAccepted=$true;$result.Success=$true;$result.Classification='FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE_ACCEPTED'
    }catch{$result.PrimaryError=Limit-CFA1GuestError $_.Exception.Message;$result.Classification='FAILED_CLOSED'}
    finally{
        if($armed -and -not $accepted){
            try{$null=& $Backend.WriteControl 'CANCEL' $held;$result.CancellationRequested=$true}catch{$cleanup.Add('CANCEL:'+ (Limit-CFA1GuestError $_.Exception.Message))}
            try{
                $completion=& $Backend.SettleWatchdog $held
                $settled=($completion.Settled -is [bool] -and $completion.Settled)
                if($settled){$result.WatchdogCompletionVerified=$true;$result.WatchdogExitCode=$completion.ExitCode}
            }catch{$cleanup.Add('SETTLE:'+ (Limit-CFA1GuestError $_.Exception.Message));$settled=$false}
            # Exact held death is mandatory BEFORE any coordinator fallback Set.
            if($settled){
                $allowSet=$false
                try{$mutation=& $Backend.ReadMutationIntent $held;if($null -ne $mutation){Assert-CFA1GuestMutationIntent $mutation $held $result.Before;$allowSet=$true}}
                catch{$cleanup.Add('MUTATION:'+ (Limit-CFA1GuestError $_.Exception.Message))}
                try{
                    $result.FallbackRestore=& $Backend.Restore $result.Before 2 $allowSet
                    if($null -eq $result.FallbackRestore){throw 'ALE1_FALLBACK_MISSING'}
                    foreach($text in @($result.FallbackRestore.CleanupErrors)){$cleanup.Add('RESTORE:'+ (Limit-CFA1GuestError $text))}
                    if($null -ne $result.FallbackRestore.PrimaryError){$cleanup.Add('RESTORE_PRIMARY:'+ (Limit-CFA1GuestError $result.FallbackRestore.PrimaryError))}
                    $result.FinalSnapshot=& $Backend.Query;Assert-CFA1GuestRestoredSnapshot $result.FinalSnapshot $result.Before
                    $result.PolicyObservedOriginal=$true;$result.PacketDropUnchanged=$true
                    $result.PolicyRestored=($result.FallbackRestore.PolicyRestored -is [bool] -and $result.FallbackRestore.PolicyRestored -and $result.FallbackRestore.PacketDropUnchanged -is [bool] -and $result.FallbackRestore.PacketDropUnchanged)
                    if(-not $result.PolicyRestored){throw 'ALE1_FALLBACK_UNVERIFIED'}
                }catch{$cleanup.Add('RESTORE:'+ (Limit-CFA1GuestError $_.Exception.Message));$result.PolicyRestored=$false}
            }else{$cleanup.Add('ALE1_WATCHDOG_MAY_STILL_WRITE');$result.PolicyRestored=$false}
        }
        if($null -ne $held){try{$null=& $Backend.CloseWatchdog $held}catch{$cleanup.Add('CLOSE:'+ (Limit-CFA1GuestError $_.Exception.Message))}}
        $result.CleanupErrors=@($cleanup.ToArray())
        if($cleanup.Count -or $null -ne $result.PrimaryError){$result.Success=$false;$result.SampleAccepted=$false;$result.LeaseExpiryWhileAliveSampleAccepted=$false}
    }
    return [pscustomobject]$result
}
function Write-CFA1GuestControl {
    param([string]$Kind,$Held)
    if($Kind -cnotin @('ENABLE','CANCEL')){throw 'ALE1_CONTROL_KIND'}
    $path=Join-Path $Held.StageRoot ($Kind.ToLowerInvariant()+'.request.json')
    $value=[pscustomobject][ordered]@{Schema=('CNG_CFA1_'+$Kind+'_REQUEST_V1');Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256}
    try{$null=Write-CFA1GuestNewJson $path $value}catch{
        if($Kind -cne 'CANCEL'){throw}
        $publishError=$_;$clock=[Diagnostics.Stopwatch]::StartNew()
        while(-not (Test-Path -LiteralPath $path -PathType Leaf) -and $clock.ElapsedMilliseconds -lt 1000){Start-Sleep -Milliseconds 20}
        if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw $publishError}
        $null=Assert-CFA1GuestPath $path
        $prior=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json
        Assert-CFA1GuestProperties $prior @('Schema','Nonce','OperationSha256')
        foreach($key in @('Schema','Nonce','OperationSha256')){if($prior.$key -cne $value.$key){throw 'ALE1_CONCURRENT_CANCEL_BINDING'}}
    }
}
function Read-CngAleRawJson {
    param([string]$Path,[int]$Maximum=1048576)
    $null=Assert-CFA1GuestPath $Path
    $item=Get-Item -LiteralPath $Path -ErrorAction Stop
    if($item.PSIsContainer -or $item.Length -lt 2 -or $item.Length -gt $Maximum){throw 'ALE1_RAW_SIZE'}
    $bytes=[IO.File]::ReadAllBytes($Path)
    if($bytes.Length -lt 2 -or $bytes.Length -gt $Maximum){throw 'ALE1_RAW_SIZE'}
    return [pscustomobject]@{Bytes=$bytes;Sha256=(Get-CFA1GuestSha256 $bytes);Value=([Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-CFA1Json)}
}
function Wait-CngAleObservation {
    param($Held)
    $path=Join-Path $Held.StageRoot 'watchdog-observation.json';$clock=[Diagnostics.Stopwatch]::StartNew()
    do{
        if(Test-Path -LiteralPath $path -PathType Leaf){$raw=Read-CngAleRawJson $path;$Held.ObservationSha256=$raw.Sha256;return $raw.Value}
        if(-not (Test-CFA1ProcessIdentity -Held $Held.Handle)){throw 'ALE1_OBSERVATION_MISSING_AFTER_EXIT'}
        Start-Sleep -Milliseconds 25
    }while($clock.ElapsedMilliseconds -lt 20000)
    throw 'ALE1_OBSERVATION_TIMEOUT'
}
function Wait-CngAleWatchdogSettled {
    param($Held)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while(Test-CFA1ProcessIdentity -Held $Held.Handle){if($clock.ElapsedMilliseconds -ge 20000){return [pscustomobject]@{Settled=$false;ExitCode=$null}};Start-Sleep -Milliseconds 25}
    # Native held identity established death; managed process only supplies exit.
    $Held.Process.WaitForExit()
    return [pscustomobject]@{Settled=$true;ExitCode=[int]$Held.Process.ExitCode}
}
function New-CFA1GuestBackend {
    param([string]$Root,$Pins)
    return @{
        Preflight={param($Request)
            Assert-CFA1GuestGuard -ExpectedGuestSid $Request.ExpectedGuestSid
            Initialize-CFA1Native
            if((Test-CFA1RestoreCapability) -ne $true){throw 'ALE1_RESTORE_CAPABILITY'}
        }
        Query={Get-CFA1PolicySnapshot}
        StartWatchdog={param($Request,$Before,[int]$Lease) Start-CFA1GuestWatchdog $Request $Before $Lease $Root $Pins}.GetNewClosure()
        WaitReceipt={param($Kind,$Held) Wait-CFA1GuestReceipt $Kind $Held}
        WriteControl={param($Kind,$Held) Write-CFA1GuestControl $Kind $Held}
        ReadMutationIntent={param($Held) Read-CFA1GuestReceipt 'MUTATION' $Held}
        PersistEnabled={param($Snapshot,$Held)
            $null=Write-CFA1GuestNewJson (Join-Path $Root 'coordinator-enabled.json') ([pscustomobject][ordered]@{Schema='CNG_CFA1_COORDINATOR_ENABLED_V1';Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256;Snapshot=$Snapshot})
        }.GetNewClosure()
        AbruptExit={param($Result,$Held)
            $null=Write-CFA1GuestNewJson (Join-Path $Root 'rehearsal-exit.json') $Result
            [Environment]::Exit(73)
            throw 'ALE1_REHEARSAL_PROCESS_EXIT_RETURNED'
        }.GetNewClosure()
        WaitObservation={param($Held) Wait-CngAleObservation $Held}
        SettleWatchdog={param($Held) Wait-CngAleWatchdogSettled $Held}
        CaptureAfter={param($Held)
            $finished=Read-CngAleRawJson (Join-Path $Root 'watchdog-finished.json')
            $observation=Read-CngAleRawJson (Join-Path $Root 'watchdog-observation.json')
            if($finished.Sha256 -cne $Held.FinishedSha256 -or $observation.Sha256 -cne $Held.ObservationSha256){throw 'ALE1_AFTER_RAW_PIN_CHANGED'}
            $snapshot=Get-CFA1PolicySnapshot
            $identity=Get-CFA1CurrentProcessIdentity;$self=Open-CFA1ProcessIdentity -Identity $identity
            try{$alive=Test-CFA1ProcessIdentity -Held $self}finally{Close-CFA1ProcessIdentity -Held $self}
            $ack=[pscustomobject][ordered]@{Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG';Nonce=$Held.Nonce;OperationSha256=$Held.OperationSha256;CoordinatorIdentity=$identity;WatchdogIdentity=$Held.Identity
                FinishedSha256=$finished.Sha256;ObservationSha256=$observation.Sha256;Snapshot=$snapshot;Utc=[DateTime]::UtcNow.ToString('o');Ticks=[long][Diagnostics.Stopwatch]::GetTimestamp();Frequency=[long][Diagnostics.Stopwatch]::Frequency;SelfAlive=$alive;NativeAttempted=$false;StopSent=$false;CancellationSent=$false}
            $null=Write-CFA1GuestNewJson (Join-Path $Root 'coordinator-after-watchdog.json') $ack
            return $ack
        }.GetNewClosure()
        Restore={param($Before,[int]$Lease,[bool]$AllowSet) Restore-CFA1ConnectionPolicy -Before $Before -LeaseSemantic $Lease -AllowSet:$AllowSet}
        CloseWatchdog={param($Held) try{Close-CFA1ProcessIdentity -Held $Held.Handle}finally{$Held.Process.Dispose()}}
    }
}
function Invoke-CFA1Guest {
    param([string]$Operation,[string]$Root,[string]$RequestHash,[string]$Nonce)
    if($Operation -cnotin @('RestoreRehearsal','LeaseExpiryWhileAlive') -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or $RequestHash -cnotmatch '^[A-F0-9]{64}$'){throw 'ALE1_EXPLICIT_TYPED_ENTRY_REQUIRED'}
    if($env:LOCALAPPDATA -cne 'C:\Users\Kleecat\AppData\Local' -or $Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-Audit-Lease-Expiry-V1-'+$Nonce))){throw 'ALE1_FRESH_CANONICAL_STAGE'}
    $null=Assert-CFA1GuestPath $Root
    $pins=New-Object 'Collections.Generic.List[object]';$result=$null
    try{
        $path=Join-Path $Root 'request.json';Add-CFA1GuestFilePin $path $RequestHash $pins 131072
        $request=[IO.File]::ReadAllText($path)|ConvertFrom-CFA1Json;Assert-CFA1GuestRequest $request $Operation $Nonce
        $stagePins=@(@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1',$request.NativeLibrarySha256),@('A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1',$request.RunnerSha256),@('A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1',$request.WatchdogSha256),@('A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1',$request.GuestScriptSha256),@('A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1',$request.HostScriptSha256))
        $allowed=@('request.json')+@($stagePins|ForEach-Object {$_[0]})
        foreach($item in @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop)){if($item.PSIsContainer -or $allowed -cnotcontains $item.Name){throw 'ALE1_STAGE_UNEXPECTED_FILE'}}
        foreach($row in $stagePins){Add-CFA1GuestFilePin (Join-Path $Root $row[0]) $row[1] $pins}
        if($script:CFA1GuestScriptPath -cne (Join-Path $Root 'A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1')){throw 'ALE1_RUNNING_SOURCE_PATH'}
        foreach($name in @('watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json','coordinator-after-watchdog.json','rehearsal-exit.json','result.json','stop.request.json','native-completion.json')){if((Test-Path -LiteralPath (Join-Path $Root $name)) -or (Test-Path -LiteralPath (Join-Path $Root ($name+'.pending')))){throw 'ALE1_STAGE_ALREADY_USED'}}
        # RUNNER bytes are pinned as passive original operation/source slot only.
        Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1') $request.NativeLibrarySha256
        $result=Invoke-CFA1CoordinatorCore $request (New-CFA1GuestBackend $Root $pins) $RequestHash
        $result.RequestSha256=$RequestHash
        try{$null=Write-CFA1GuestNewJson (Join-Path $Root 'result.json') $result}catch{$result.Success=$false;$result.SampleAccepted=$false;$result.LeaseExpiryWhileAliveSampleAccepted=$false;$result.CleanupErrors+=@('RESULT_PERSIST:'+ (Limit-CFA1GuestError $_.Exception.Message))}
    }finally{foreach($pin in $pins){try{$pin.Dispose()}catch{if($null -ne $result){$result.Success=$false;$result.SampleAccepted=$false;$result.LeaseExpiryWhileAliveSampleAccepted=$false;$result.CleanupErrors+=@('PIN_DISPOSE:'+ (Limit-CFA1GuestError $_.Exception.Message))}else{throw}}}}
    return $result
}
if($MyInvocation.InvocationName -cne '.'){
    if($Mode -or $StageRoot -or $ExpectedRequestSha256 -or $ExecutionNonce){Invoke-CFA1Guest $Mode $StageRoot $ExpectedRequestSha256 $ExecutionNonce}
}
