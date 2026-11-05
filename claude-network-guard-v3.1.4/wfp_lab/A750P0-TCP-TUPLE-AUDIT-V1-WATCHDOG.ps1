# Versioned TCP tuple audit entry; policy/restore core is byte-identical CFA1.
# Independent Guest process. No action on import; production entry requires all
# three pinned arguments. The coordinator must keep this outside its native Job.
[CmdletBinding()]
param([string]$OperationPath='', [string]$ExpectedOperationSha256='', [string]$ExecutionNonce='')
Set-StrictMode -Version Latest
function ConvertFrom-CFA1Json {
    param([Parameter(Mandatory=$true,ValueFromPipeline=$true)][string]$InputObject)
    process {
        # The operation is decoded before importing the pinned native library.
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

function Get-CFA1Sha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') } finally { $sha.Dispose() }
}
function Assert-CFA1Properties {
    param($Value,[string[]]$Names,[string]$Label)
    if ($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count) { throw ('CFA1_SHAPE_'+$Label) }
    foreach ($name in $Names) { if (@($Value.PSObject.Properties.Name) -cnotcontains $name) { throw ('CFA1_SHAPE_'+$Label) } }
}
function Assert-CFA1LocalPath {
    param([string]$Path)
    if ($Path -cnotmatch '^C:\\' -or $Path.Contains('/') -or $Path.Substring(2).Contains(':') -or $Path -match '[%!^&|<>"\x00-\x1f\x7f]' -or $Path -match '\\(?:[ .]|[^\\]*[ .])(?:\\|$)') { throw 'CFA1_LOCAL_PATH' }
    $full=[IO.Path]::GetFullPath($Path)
    if ($full.TrimEnd('\') -cne $Path) { throw 'CFA1_NONCANONICAL_PATH' }
    $cursor=$full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            if (((Get-Item -LiteralPath $cursor -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'CFA1_REPARSE_PATH' }
        }
        $next=[IO.Path]::GetDirectoryName($cursor);if ($next -ceq $cursor) { break };$cursor=$next
    }
    return $full
}
function Assert-CFA1Operation {
    param($Operation,[string]$OperationSha256,[string]$Nonce)
    Assert-CFA1Properties $Operation @('Schema','Nonce','Mode','ParentPid','ParentCreatedFileTime','ParentImagePath','StageRoot','Before','LeaseSemantic','LeaseMs','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid') 'OPERATION'
    foreach ($name in @('Schema','Nonce','Mode','ParentCreatedFileTime','ParentImagePath','StageRoot','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')) { if ($Operation.$name -isnot [string]) { throw 'CFA1_OPERATION_STRING_TYPE' } }
    if ($Operation.Schema -cne 'CNG_CFA1_WATCHDOG_OPERATION_V1' -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Operation.Nonce -cne $Nonce -or $OperationSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Operation.Mode -cnotin @('Rehearsal','Traffic')) { throw 'CFA1_OPERATION_BINDING' }
    if ($Operation.ParentPid -isnot [ValueType] -or $Operation.ParentPid -is [bool] -or [decimal]$Operation.ParentPid -ne [Math]::Floor([decimal]$Operation.ParentPid) -or [decimal]$Operation.ParentPid -lt 1 -or [decimal]$Operation.ParentPid -gt [int]::MaxValue -or
        $Operation.ParentCreatedFileTime -isnot [string] -or $Operation.ParentCreatedFileTime -cnotmatch '^[1-9][0-9]{0,19}$' -or [string]$Operation.ParentImagePath -cnotmatch '^C:\\[^\x00-\x1f]+\.exe$') { throw 'CFA1_OPERATION_PARENT' }
    if ($Operation.StageRoot -cne ('C:\Users\Kleecat\AppData\Local\CNG-TcpTuple-Audit-V1-'+$Nonce)) { throw 'CFA1_OPERATION_STAGE' }
    foreach ($name in @('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')) { if ($Operation.$name -cnotmatch '^[A-F0-9]{64}$') { throw 'CFA1_OPERATION_SOURCE_PIN' } }
    Assert-CFA1Snapshot $Operation.Before
    if ($Operation.ExpectedGuestSid -cne $Operation.Before.UserSid -or $Operation.ExpectedGuestSid -cnotmatch '^S-1-5-[0-9-]+$') { throw 'CFA1_OPERATION_SID' }
    $expectedMs=240000;if ($Operation.Mode -ceq 'Rehearsal') { $expectedMs=5000 }
    if ($Operation.LeaseMs -isnot [ValueType] -or $Operation.LeaseMs -is [bool] -or [decimal]$Operation.LeaseMs -ne $expectedMs -or
        $Operation.LeaseSemantic -isnot [ValueType] -or $Operation.LeaseSemantic -is [bool] -or [decimal]$Operation.LeaseSemantic -ne (Get-CFA1LeaseSemantic $Operation.Before)) { throw 'CFA1_OPERATION_LEASE' }
}
function Assert-CFA1Control {
    param($Value,[string]$Kind,$Operation,[string]$OperationSha256)
    $names=@('Schema','Nonce','OperationSha256');if ($Kind -ceq 'stop') { $names+=@('NativeCompletion','NativeCompletionEvidenceHash') }
    Assert-CFA1Properties $Value $names 'CONTROL'
    foreach ($name in $names) { if ($Value.$name -isnot [string]) { throw 'CFA1_CONTROL_STRING_TYPE' } }
    $schema='CNG_CFA1_'+$Kind.ToUpperInvariant()+'_REQUEST_V1'
    if ($Value.Schema -cne $schema -or $Value.Nonce -cne $Operation.Nonce -or $Value.OperationSha256 -cne $OperationSha256) { throw 'CFA1_CONTROL_BINDING' }
    if ($Kind -ceq 'stop' -and ($Value.NativeCompletion -cne 'Verified' -or $Value.NativeCompletionEvidenceHash -cnotmatch '^[A-F0-9]{64}$')) { throw 'CFA1_CONTROL_NATIVE_COMPLETION' }
}
function Assert-CFA1SameBaseline {
    param($Current,$Before)
    Assert-CFA1Snapshot $Current;Assert-CFA1Snapshot $Before
    foreach ($name in @('ConnectionRaw','ConnectionSemantic','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid')) {
        if ($Current.$name -cne $Before.$name) { throw ('CFA1_BASELINE_CHANGED_'+$name) }
    }
}
function Assert-CFA1NativeCompletion {
    param($Value,$Operation,[string]$OperationSha256)
    Assert-CFA1Properties $Value @('Schema','Nonce','OperationSha256','NativeAttempted','NativeCompletion','ContainmentVerified','WatchdogOutsideJobBeforeResume','WatchdogOutsideJobAfterEmpty','RunnerResult','PrimaryError','CleanupErrors') 'NATIVE_COMPLETION'
    foreach ($name in @('Schema','Nonce','OperationSha256','NativeCompletion')) { if ($Value.$name -isnot [string]) { throw 'CFA1_NATIVE_COMPLETION_STRING_TYPE' } }
    if ($Value.Schema -cne 'CNG_CFA1_NATIVE_COMPLETION_V1' -or $Value.Nonce -cne $Operation.Nonce -or $Value.OperationSha256 -cne $OperationSha256 -or
        $Value.NativeAttempted -isnot [bool] -or $Value.NativeAttempted -ne $true -or $Value.NativeCompletion -cne 'Verified' -or
        $Value.ContainmentVerified -isnot [bool] -or $Value.ContainmentVerified -ne $true -or
        $Value.WatchdogOutsideJobBeforeResume -isnot [bool] -or $Value.WatchdogOutsideJobBeforeResume -ne $true -or
        $Value.WatchdogOutsideJobAfterEmpty -isnot [bool] -or $Value.WatchdogOutsideJobAfterEmpty -ne $true -or
        $null -eq $Value.RunnerResult -or $null -ne $Value.PrimaryError -or $Value.CleanupErrors -isnot [Array] -or @($Value.CleanupErrors).Count -ne 0) { throw 'CFA1_NATIVE_COMPLETION_UNVERIFIED' }
}
function New-CFA1Receipt {
    param([string]$Kind,$Operation,[string]$OperationSha256,$Identity,$Fields)
    $record=[ordered]@{Schema=('CNG_CFA1_WATCHDOG_'+$Kind.ToUpperInvariant()+'_V1');Nonce=$Operation.Nonce;OperationSha256=$OperationSha256;WatchdogIdentity=$Identity}
    foreach ($key in $Fields.Keys) { $record[$key]=$Fields[$key] }
    return [pscustomobject]$record
}
function Invoke-CFA1WatchdogCore {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Operation,[Parameter(Mandatory=$true)][string]$OperationSha256,
        [Parameter(Mandatory=$true)][string]$Nonce,[Parameter(Mandatory=$true)][Collections.IDictionary]$Backend)
    # Tests inject observations and effects here. Production constructs its own
    # fixed-file backend below and exposes no arbitrary command/control paths.
    Assert-CFA1Operation $Operation $OperationSha256 $Nonce
    foreach ($name in @('Query','Set','OpenParent','IsParentAlive','CloseParent','NowMs','Sleep','ReadControl','ReadCompletion','WriteReceipt','GuestGuard','PinCheck','Identity','RestoreCapability')) {
        if (-not $Backend.Contains($name) -or $Backend[$name] -isnot [scriptblock]) { throw 'CFA1_BACKEND_SHAPE' }
    }
    $primary=$null;$cleanup=New-Object 'Collections.Generic.List[string]';$parent=$null;$identity=$null;$prepared=$false;$enabled=$false
    $mutationMayHaveHappened=$false;$changed=$false;$reason='Error';$completion='Unverified';$restoration=$null;$lastNow=-1L
    try {
        & $Backend.GuestGuard $Operation.ExpectedGuestSid
        & $Backend.PinCheck
        $identity=& $Backend.Identity
        $parent=& $Backend.OpenParent ([pscustomobject]@{Pid=$Operation.ParentPid;CreatedFileTime=$Operation.ParentCreatedFileTime;ImagePath=$Operation.ParentImagePath})
        if (-not (& $Backend.IsParentAlive $parent)) { throw 'CFA1_PARENT_NOT_ALIVE' }
        if ((& $Backend.RestoreCapability) -ne $true) { throw 'CFA1_RESTORE_CAPABILITY_UNVERIFIED' }
        $fresh=& $Backend.Query;Assert-CFA1SameBaseline $fresh $Operation.Before
        # Reject pre-created requests: prepare is an explicit protocol barrier.
        foreach ($kind in @('enable','stop','cancel')) { if ($null -ne (& $Backend.ReadControl $kind)) { throw 'CFA1_CONTROL_BEFORE_PREPARED' } }
        $start=[long](& $Backend.NowMs);if ($start -lt 0) { throw 'CFA1_MONOTONIC_CLOCK' };$lastNow=$start
        & $Backend.WriteReceipt 'prepared' (New-CFA1Receipt 'PREPARED' $Operation $OperationSha256 $identity ([ordered]@{Prepared=$true;Before=$fresh;LeaseSemantic=$Operation.LeaseSemantic;LeaseMs=$Operation.LeaseMs}))
        $prepared=$true
        $leaseStart=$null;$polls=0
        while ($true) {
            $polls++;if ($polls -gt 11000) { throw 'CFA1_SOFTWARE_POLL_BUDGET_EXHAUSTED' }
            $now=[long](& $Backend.NowMs);if ($now -lt $lastNow) { throw 'CFA1_MONOTONIC_CLOCK' };$lastNow=$now
            $cancel=& $Backend.ReadControl 'cancel'
            if ($null -ne $cancel) { Assert-CFA1Control $cancel 'cancel' $Operation $OperationSha256;$reason='Cancelled';break }
            if (-not (& $Backend.IsParentAlive $parent)) { $reason='ParentExited';break }
            if ($null -ne $leaseStart -and ($now-$leaseStart) -ge [long]$Operation.LeaseMs) { $reason='LeaseExpired';break }
            if ($null -eq $leaseStart -and ($now-$start) -ge 15000) { $reason='EnableTimedOut';break }
            $stop=& $Backend.ReadControl 'stop'
            if ($null -ne $stop) {
                Assert-CFA1Control $stop 'stop' $Operation $OperationSha256
                if (-not $enabled -or $Operation.Mode -cne 'Traffic') { throw 'CFA1_STOP_BEFORE_TRAFFIC_ENABLED' }
                $native=& $Backend.ReadCompletion $stop.NativeCompletionEvidenceHash
                Assert-CFA1NativeCompletion $native $Operation $OperationSha256
                $completion='Verified';$reason='NormalStop';break
            }
            if (-not $enabled) {
                $enable=& $Backend.ReadControl 'enable'
                if ($null -ne $enable) {
                    Assert-CFA1Control $enable 'enable' $Operation $OperationSha256
                    & $Backend.PinCheck
                    & $Backend.GuestGuard $Operation.ExpectedGuestSid
                    if (-not (& $Backend.IsParentAlive $parent)) { throw 'CFA1_PARENT_EXITED_BEFORE_ENABLE' }
                    $fresh=& $Backend.Query;Assert-CFA1SameBaseline $fresh $Operation.Before
                    $leaseStart=[long](& $Backend.NowMs)
                    if ($leaseStart -lt $lastNow) { throw 'CFA1_MONOTONIC_CLOCK' };$lastNow=$leaseStart
                    $changeNeeded=($Operation.LeaseSemantic -ne $Operation.Before.ConnectionSemantic)
                    if ($changeNeeded) {
                        # Persisted before Set, including the FALSE-but-changed case.
                        & $Backend.WriteReceipt 'mutation' (New-CFA1Receipt 'MUTATION' $Operation $OperationSha256 $identity ([ordered]@{MutationMayHaveHappened=$true;LeaseSemantic=$Operation.LeaseSemantic}))
                        $mutationMayHaveHappened=$true
                        $changed=$null
                        $setResult=& $Backend.Set ([int]$Operation.LeaseSemantic)
                        if ($setResult -is [bool] -and -not $setResult) { throw 'CFA1_ENABLE_SET_RETURNED_FALSE' }
                    }
                    $readback=& $Backend.Query;Assert-CFA1Snapshot $readback
                    if ($readback.UserSid -cne $Operation.ExpectedGuestSid -or $readback.ConnectionSemantic -ne $Operation.LeaseSemantic -or
                        ($readback.EffectiveSemantic -band 2) -ne 2 -or ($readback.EffectiveSemantic -band 1) -ne ($Operation.Before.EffectiveSemantic -band 1) -or
                        $readback.PacketDropRaw -ne $Operation.Before.PacketDropRaw -or $readback.PacketDropSemantic -ne $Operation.Before.PacketDropSemantic) { throw 'CFA1_ENABLE_READBACK_FAILED' }
                    if (-not (& $Backend.IsParentAlive $parent)) { throw 'CFA1_PARENT_EXITED_DURING_ENABLE' }
                    $changed=$changeNeeded
                    & $Backend.WriteReceipt 'enabled' (New-CFA1Receipt 'ENABLED' $Operation $OperationSha256 $identity ([ordered]@{Enabled=$true;Changed=$changed;MutationMayHaveHappened=$mutationMayHaveHappened;Snapshot=$readback}))
                    $enabled=$true
                }
            }
            & $Backend.Sleep 25
        }
        if ($reason -cne 'NormalStop') { $primary='CFA1_'+$reason.ToUpperInvariant() }
    } catch { $primary=[string]$_.Exception.Message;$reason='Error' }
    finally {
        # Cancellation is published before any exceptional policy restore. Even
        # with an unresponsive native Job, restoration is best effort and the
        # receipt explicitly withholds native completion/traffic acceptance.
        if ($reason -cne 'NormalStop') {
            try {
                $cancel=& $Backend.ReadControl 'cancel'
                if ($null -eq $cancel) {
                    & $Backend.WriteReceipt 'cancel' ([pscustomobject][ordered]@{Schema='CNG_CFA1_CANCEL_REQUEST_V1';Nonce=$Operation.Nonce;OperationSha256=$OperationSha256})
                } else { Assert-CFA1Control $cancel 'cancel' $Operation $OperationSha256 }
            } catch { $cleanup.Add([string]$_.Exception.Message) }
        }
        try {
            $restoration=Restore-CFA1ConnectionPolicy -Before $Operation.Before -LeaseSemantic $Operation.LeaseSemantic -PrimaryError ([string]$primary) -AllowSet:$mutationMayHaveHappened -Query $Backend.Query -Set $Backend.Set
            foreach ($errorText in $restoration.CleanupErrors) { $cleanup.Add([string]$errorText) }
        } catch { $cleanup.Add([string]$_.Exception.Message) }
        if ($null -ne $parent) { try { & $Backend.CloseParent $parent } catch { $cleanup.Add([string]$_.Exception.Message) } }
    }
    $policyRestored=$false;$packetUnchanged=$false;$finalSnapshot=$null
    if ($null -ne $restoration) { $policyRestored=$restoration.PolicyRestored;$packetUnchanged=$restoration.PacketDropUnchanged;$finalSnapshot=$restoration.FinalSnapshot }
    $success=($reason -ceq 'NormalStop' -and $completion -ceq 'Verified' -and $null -eq $primary -and $cleanup.Count -eq 0 -and $policyRestored)
    $finished=New-CFA1Receipt 'FINISHED' $Operation $OperationSha256 $identity ([ordered]@{
        Success=$success;PolicyRestored=$policyRestored;PacketDropUnchanged=$packetUnchanged;Reason=$reason
        PrimaryError=$primary;CleanupErrors=@($cleanup.ToArray());FinalSnapshot=$finalSnapshot;NativeCompletion=$completion
        Prepared=$prepared;Enabled=$enabled;Changed=$changed;MutationMayHaveHappened=$mutationMayHaveHappened
        RehearsalRestorationVerified=($Operation.Mode -ceq 'Rehearsal' -and $reason -ceq 'ParentExited' -and $enabled -and $policyRestored -and $cleanup.Count -eq 0)
        UniversalProcessSurvivalProven=$false;OsHardDeadlineProven=$false;ProductionReady=$false
    })
    & $Backend.WriteReceipt 'finished' $finished
    return $finished
}
function Read-CFA1BoundedJson {
    param([string]$Path,[int]$Limit=65536)
    $null=Assert-CFA1LocalPath $Path
    $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Length -lt 2 -or $file.Length -gt $Limit) { throw 'CFA1_JSON_SIZE' }
    $raw=[IO.File]::ReadAllBytes($Path)
    if ($raw.Length -lt 2 -or $raw.Length -gt $Limit) { throw 'CFA1_JSON_SIZE' }
    return [pscustomobject]@{Bytes=$raw;Value=([Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-CFA1Json -ErrorAction Stop)}
}
function Write-CFA1AtomicJson {
    param([string]$Path,$Value)
    $null=Assert-CFA1LocalPath $Path
    $pending=$Path+'.pending';$null=Assert-CFA1LocalPath $pending
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($Value|ConvertTo-Json -Depth 32 -Compress)+"`n")
    if ($bytes.Length -gt 1048576) { throw 'CFA1_RECEIPT_SIZE' }
    $stream=[IO.File]::Open($pending,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
    [IO.File]::Move($pending,$Path)
}
function Import-CFA1WatchdogNativeLibrary {
    param([string]$Path,[string]$Hash)
    $raw=[IO.File]::ReadAllBytes($Path)
    if ((Get-CFA1Sha256 $raw) -cne $Hash) { throw 'CFA1_NATIVE_IMPORT_PIN' }
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString($raw),[ref]$tokens,[ref]$errors)
    if (@($errors).Count) { throw 'CFA1_NATIVE_IMPORT_PARSE' }
    # Script scope is required: callbacks created by GetNewClosure cannot see
    # function-local definitions. Import only pinned definitions, never a body.
    foreach ($node in @($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})) {
        $definition=$node.Extent.Text -creplace ('^function '+[regex]::Escape($node.Name)),('function script:'+$node.Name)
        . ([scriptblock]::Create($definition))
    }
}
function Invoke-CFA1WatchdogEntry {
    [CmdletBinding()]
    param([string]$Path,[string]$Hash,[string]$Nonce)
    if ($Hash -cnotmatch '^[A-F0-9]{64}$' -or $Nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'CFA1_WATCHDOG_ARGUMENTS' }
    $stage='C:\Users\Kleecat\AppData\Local\CNG-TcpTuple-Audit-V1-'+$Nonce
    if ($Path -cne (Join-Path $stage 'watchdog-operation.json') -or $PSScriptRoot -cne $stage) { throw 'CFA1_WATCHDOG_STAGE' }
    $null=Assert-CFA1LocalPath $stage
    $pins=New-Object 'Collections.Generic.List[object]'
    try {
        $pins.Add([IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $bound=Read-CFA1BoundedJson $Path
        if ((Get-CFA1Sha256 $bound.Bytes) -cne $Hash -or $bound.Value.Nonce -cne $Nonce) { throw 'CFA1_OPERATION_HASH' }
        $op=$bound.Value
        $sourceNames=@('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1','A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1')
        $pinNames=@('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256')
        for ($i=0;$i -lt $sourceNames.Count;$i++) {
            $source=Join-Path $stage $sourceNames[$i];$null=Assert-CFA1LocalPath $source
            $pins.Add([IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            if ($op.($pinNames[$i]) -cnotmatch '^[A-F0-9]{64}$' -or (Get-CFA1Sha256 ([IO.File]::ReadAllBytes($source))) -cne $op.($pinNames[$i])) { throw 'CFA1_WATCHDOG_SOURCE_HASH' }
        }
        Import-CFA1WatchdogNativeLibrary (Join-Path $stage $sourceNames[0]) $op.NativeLibrarySha256
        Assert-CFA1Operation $op $Hash $Nonce
        $files=@{enable='enable.request.json';stop='stop.request.json';cancel='cancel.request.json';prepared='watchdog-prepared.json';mutation='watchdog-mutation.json';enabled='watchdog-enabled.json';finished='watchdog-finished.json'}
        foreach ($name in @('prepared','mutation','enabled','finished')) { if (Test-Path -LiteralPath (Join-Path $stage $files[$name])) { throw 'CFA1_WATCHDOG_RECEIPT_ALREADY_EXISTS' } }
        $backend=@{
            Query={Get-CFA1PolicySnapshot};Set={param($value) Set-CFA1ConnectionPolicy -Semantic $value}
            OpenParent={param($value) Open-CFA1ProcessIdentity -Identity $value};IsParentAlive={param($value) Test-CFA1ProcessIdentity -Held $value};CloseParent={param($value) Close-CFA1ProcessIdentity -Held $value}
            NowMs={[long]([Diagnostics.Stopwatch]::GetTimestamp()*1000.0/[Diagnostics.Stopwatch]::Frequency)};Sleep={param($ms) Start-Sleep -Milliseconds $ms}
            GuestGuard={param($sid) Assert-CFA1GuestGuard -ExpectedGuestSid $sid};RestoreCapability={Test-CFA1RestoreCapability};Identity={Get-CFA1CurrentProcessIdentity}
            PinCheck={
                if ((Get-CFA1Sha256 ([IO.File]::ReadAllBytes($Path))) -cne $Hash) { throw 'CFA1_OPERATION_PIN_CHANGED' }
                for ($n=0;$n -lt $sourceNames.Count;$n++) {
                    $source=Join-Path $stage $sourceNames[$n];$null=Assert-CFA1LocalPath $source
                    if ((Get-CFA1Sha256 ([IO.File]::ReadAllBytes($source))) -cne $op.($pinNames[$n])) { throw 'CFA1_SOURCE_PIN_CHANGED' }
                }
            }.GetNewClosure()
            ReadControl={param($kind)
                if ($kind -cnotin @('enable','stop','cancel')) { throw 'CFA1_CONTROL_KIND' }
                $control=Join-Path $stage $files[$kind]
                if (-not (Test-Path -LiteralPath $control)) { return $null }
                return (Read-CFA1BoundedJson $control 4096).Value
            }.GetNewClosure()
            ReadCompletion={param($expectedHash)
                $value=Read-CFA1BoundedJson (Join-Path $stage 'native-completion.json') 1048576
                if ((Get-CFA1Sha256 $value.Bytes) -cne $expectedHash) { throw 'CFA1_NATIVE_COMPLETION_HASH' }
                return $value.Value
            }.GetNewClosure()
            WriteReceipt={param($kind,$value)
                if ($kind -cnotin @('prepared','mutation','enabled','finished','cancel')) { throw 'CFA1_RECEIPT_KIND' }
                $destination=Join-Path $stage $files[$kind]
                try { Write-CFA1AtomicJson $destination $value }
                catch {
                    $publishError=$_
                    if ($kind -cne 'cancel') { throw $publishError }
                    # Coordinator and watchdog can cancel concurrently. Only a
                    # fully published, strictly bound equivalent request wins.
                    $clock=[Diagnostics.Stopwatch]::StartNew()
                    while (-not (Test-Path -LiteralPath $destination) -and $clock.ElapsedMilliseconds -lt 1000) { Start-Sleep -Milliseconds 10 }
                    if (-not (Test-Path -LiteralPath $destination)) { throw $publishError }
                    Assert-CFA1Control (Read-CFA1BoundedJson $destination 4096).Value 'cancel' $op $Hash
                }
            }.GetNewClosure()
        }
        return Invoke-CFA1WatchdogCore -Operation $op -OperationSha256 $Hash -Nonce $Nonce -Backend $backend
    } finally { foreach ($pin in $pins) { $pin.Dispose() } }
}

if ($MyInvocation.InvocationName -ne '.' -and ($OperationPath -or $ExpectedOperationSha256 -or $ExecutionNonce)) {
    Invoke-CFA1WatchdogEntry -Path $OperationPath -Hash $ExpectedOperationSha256 -Nonce $ExecutionNonce
}
