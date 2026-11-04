# All checks use AST extraction, local inert fixtures and mocked cmdlets.
# This file never loads the HOST entrypoint, creates credentials, accesses a VM,
# builds a network tool, runs a diagnostic EXE or changes real execution policy.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$path=Join-Path $PSScriptRoot 'wfp_lab\A750P0-DIAGNOSTIC-HOST-BUILD.ps1'
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -ne 0) {throw ('HOST_DIAGNOSTIC_PARSE: '+($parseErrors.Message -join '|'))}
$script:cases=0
function Check {
    param([bool]$Condition,[string]$Message)
    if (-not $Condition) {throw $Message}
    $script:cases++
}
function Reject {
    param([scriptblock]$Body,[string]$Message)
    $rejected=$false
    try {& $Body | Out-Null} catch {$rejected=$true}
    Check $rejected $Message
}
foreach ($f in @($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})) {
    . ([scriptblock]::Create($f.Extent.Text))
}
$commands=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))
$forbidden=@('Start-VM','Stop-VM','Restart-VM','Restore-VMSnapshot','Set-VM','Add-VMNetworkAdapter',
    'Start-Process','Start-Job','Get-CredentialFromChat','Invoke-WebRequest','Invoke-RestMethod')
Check (@($commands | Where-Object {$_.GetCommandName() -cin $forbidden}).Count -eq 0) 'HOST_FORBIDDEN_EXECUTION_COMMAND'
Check (@($commands | Where-Object {$_.GetCommandName() -ceq 'New-PSSession'}).Count -eq 1) 'HOST_SINGLE_DIRECT_SESSION'
Check (@($commands | Where-Object {$_.GetCommandName() -ceq 'Get-Credential'}).Count -eq 1) 'HOST_LOCAL_DIALOG_ONLY_CREDENTIAL'
Check (@($commands | Where-Object {$_.GetCommandName() -ceq 'Wait-Job' -and $_.Extent.Text -match '-Timeout 300\b'}).Count -eq 1) 'HOST_EXACT_300_SECOND_DEADLINE'
Check (@($commands | Where-Object {$_.GetCommandName() -ceq 'Get-A750DiagnosticGuestInvocation'}).Count -eq 1) 'HOST_SINGLE_BUILD_INVOCATION'
Check ($ast.Extent.Text -notmatch 'A750P0-V3-GUEST-RUNTIME-REVIEW\.ps1|RuntimeAuthorization|RUNTIME_NOT_GRANTED') 'HOST_MUST_NOT_INVOKE_LEGACY_WRITER_OR_REOPEN_GATE'
$nonce='b'*32;$packageHash='013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17';$driverHash='A'*64
Assert-A750DiagnosticNonce $nonce
foreach ($bad in @('',('B'*32),('b'*31),('b'*33),'../escape')) {Reject {Assert-A750DiagnosticNonce $bad} 'HOST_NONCE_BYPASS'}
Assert-A750DiagnosticLocalPath 'C:\Users\fixture\AppData\Local'
foreach ($bad in @('\\server\share','C:relative','C:\a\..\b','C:\x:stream','C:\x%USER%','C:\x&y','C:\x.','C:\x ')) {
    Reject {Assert-A750DiagnosticLocalPath $bad} 'HOST_LOCAL_PATH_BYPASS'
}
$payload=@(Get-A750DiagnosticPayloadNames);$artifacts=@(Get-A750DiagnosticArtifactNames)
Check ($payload.Count -eq 11 -and @($payload | Sort-Object -Unique).Count -eq 11) 'HOST_FIXED_11_PAYLOAD'
Check (@($payload | Where-Object {$_ -match '\.(exe|obj|dll|pdb)$'}).Count -eq 0) 'HOST_BINARY_IN_UPLOAD_PAYLOAD'
Check ($artifacts.Count -eq 10 -and @($artifacts | Where-Object {$_ -match '\.exe$'}).Count -eq 3 -and
    @($artifacts | Where-Object {$_ -match '\.obj$'}).Count -eq 3) 'HOST_FIXED_3_EXE_3_OBJ_AND_TEXT'
$paths=Get-A750DiagnosticGuestPaths 'C:\Users\fixture\AppData\Local' $nonce
Check ($paths.Package -ceq ('C:\Users\fixture\AppData\Local\CNG-A750P0-Diagnostic-Package-'+$nonce)) 'HOST_GUEST_PACKAGE_DERIVATION'
Check ((Split-Path -Parent $paths.Driver) -ceq 'C:\Users\fixture\AppData\Local') 'HOST_DRIVER_MUST_NOT_ALTER_11_FILE_PACKAGE'
Check ($paths.Build -ceq ($paths.Evidence+'\build')) 'HOST_ARTIFACT_DIRECTORY_DERIVATION'

# Hyper-V-shaped fixtures. These mock names shadow every real cmdlet used by
# the extracted isolation guard; all defects are injected in plain data.
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$script:guard=@{Defect=''}
function Get-VM {
    param([guid]$Id,[string]$Name,[object]$ErrorAction)
    if ($Name -ceq 'CNG-WFP-Lab') {
        return [pscustomobject]@{Name=$Name;State=$(if($script:guard.Defect -ceq 'old-running'){'Running'}else{'Off'})}
    }
    [pscustomobject]@{Id=$(if($script:guard.Defect -ceq 'id'){[guid]::Empty}else{$Id})
        Name=$(if($script:guard.Defect -ceq 'name'){'other'}else{'CNG-A7-Disposable-Offline-20261028'})
        State=$(if($script:guard.Defect -ceq 'off'){'Off'}else{'Running'})}
}
function Get-VMHardDiskDrive {
    param([object]$VM,[object]$ErrorAction)
    $entry=[pscustomobject]@{Path=$(if($script:guard.Defect -ceq 'disk'){'D:\other.avhdx'}else{$disk})}
    if($script:guard.Defect -ceq 'extra-disk'){return @($entry,$entry)}
    $entry
}
function Get-VMDvdDrive {
    param([object]$VM,[object]$ErrorAction)
    if($script:guard.Defect -ceq 'dvd-missing'){return}
    [pscustomobject]@{Path=$(if($script:guard.Defect -ceq 'dvd-mounted'){'D:\bad.iso'}else{''})}
}
function Get-VMSnapshot {
    param([object]$VM,[object]$ErrorAction)
    if($VM.Name -ceq 'CNG-WFP-Lab') {
        return [pscustomobject]@{Id=$(if($script:guard.Defect -ceq 'old-checkpoint'){'bad'}else{'ab477f2d-9128-49e1-925b-4986a78e5d5b'})}
    }
    $entry=[pscustomobject]@{Id=$(if($script:guard.Defect -ceq 'checkpoint'){'bad'}else{'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'})
        Name=$(if($script:guard.Defect -ceq 'checkpoint-name'){'bad'}else{'A7-Clean-Win11-Offline-Baseline'})}
    if($script:guard.Defect -ceq 'extra-checkpoint'){return @($entry,$entry)}
    $entry
}
function Get-VMNetworkAdapter {
    param([object]$VM,[object]$ErrorAction)
    if(($VM.Name -ceq 'CNG-WFP-Lab' -and $script:guard.Defect -ceq 'old-connected') -or
       ($VM.Name -cne 'CNG-WFP-Lab' -and $script:guard.Defect -ceq 'adapter')) {
        [pscustomobject]@{SwitchName='fabricated-switch'}
    }
}
# Preserve the real Test-Path for later local fixtures.
function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath,[string]$PathType)
    if($LiteralPath -ceq $disk){return ($script:guard.Defect -cne 'disk-missing')}
    if($PSBoundParameters.ContainsKey('PathType')) {return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType}
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
$guardRecord=Assert-A750DiagnosticHostGuard
Check ($guardRecord.State -ceq 'Running' -and $guardRecord.VmAdapters -eq 0) 'HOST_GUARD_VALID_FIXTURE'
foreach($defect in @('id','name','off','adapter','disk','extra-disk','disk-missing','dvd-missing','dvd-mounted',
    'checkpoint','checkpoint-name','extra-checkpoint','old-running','old-checkpoint','old-connected')) {
    $script:guard.Defect=$defect
    Reject {Assert-A750DiagnosticHostGuard} ('HOST_GUARD_ACCEPTED_'+$defect)
}
$script:guard.Defect=''

# Fixed-field remote-job diagnostics retain reasons without credentials,
# command arguments, invocation information or unrelated output.
$fakeError=[pscustomobject]@{Exception=(New-Object InvalidOperationException('fixture native failure'))
    FullyQualifiedErrorId='fixture';CategoryInfo=[pscustomobject]@{Category='OperationStopped'}
    TargetObject='SECRET_TARGET';InvocationInfo='SECRET_INVOCATION'}
$child=[pscustomobject]@{State='Failed';Error=@($fakeError);JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException('fixture child'))}}
$fakeJob=[pscustomobject]@{Id=1;State='Failed';Error=@();ChildJobs=@($child)
    JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException('fixture parent'))};Credential='SECRET_CREDENTIAL';Arguments='SECRET_ARGUMENTS'}
$diag=Get-A750DiagnosticJobDiagnostic $fakeJob $nonce 'guest-build'
Check ($diag.Children[0].Errors[0].Exception.Message.Text -ceq 'fixture native failure') 'HOST_DIAGNOSTIC_CHILD_ERROR_LOST'
Check (($diag|ConvertTo-Json -Depth 16) -notmatch 'SECRET_') 'HOST_DIAGNOSTIC_SECRET_SERIALIZATION'
Reject {Get-A750DiagnosticJobDiagnostic $fakeJob $nonce 'arbitrary-role'} 'HOST_DIAGNOSTIC_ROLE_BYPASS'
$inner=New-Object InvalidOperationException(('i'*1500))
foreach($index in 1..5){$inner=New-Object InvalidOperationException(('level'+$index),$inner)}
$hostError=New-Object Management.Automation.ErrorRecord($inner,'DIRECT_OPEN_FIXTURE',[Management.Automation.ErrorCategory]::OpenError,'SECRET_TARGET_OBJECT')
$hostError.Exception.Data['PRIVATE_ARGUMENTS']='SECRET_EXCEPTION_DATA'
$hostFailure=Get-A750DiagnosticHostFailure $hostError $nonce 'SESSION_OPEN'
Check ($hostFailure.Stage -ceq 'SESSION_OPEN' -and $hostFailure.ExceptionChain.Count -eq 4 -and $hostFailure.ExceptionChainTruncated) 'HOST_PRESESSION_FAILURE_CHAIN_BOUND'
Check ($hostFailure.Failure.Errors[0].FullyQualifiedErrorId.Text -ceq 'DIRECT_OPEN_FIXTURE' -and
    $hostFailure.Failure.Errors[0].Category.Text -ceq 'OpenError') 'HOST_PRESESSION_FAILURE_IDENTITY'
Check (($hostFailure|ConvertTo-Json -Depth 20) -notmatch 'SECRET_') 'HOST_PRESESSION_FAILURE_SECRET_PROJECTION'
$longError=New-Object Management.Automation.ErrorRecord((New-Object InvalidOperationException(('m'*5000))),'LONG',[Management.Automation.ErrorCategory]::NotSpecified,$null)
$longFailure=Get-A750DiagnosticHostFailure $longError $nonce 'GUEST_PREFLIGHT'
Check ($longFailure.ExceptionChain[0].Message.Length -eq 1024 -and $longFailure.ExceptionChain[0].MessageTruncated -and
    $longFailure.ExceptionChain[0].HResult -is [int]) 'HOST_PRESESSION_FAILURE_MESSAGE_BOUND'
Reject {Get-A750DiagnosticHostFailure $hostError $nonce 'arbitrary stage'} 'HOST_PRESESSION_FAILURE_STAGE_SHAPE'
$wide=[pscustomobject]@{State=('s'*1000);Error=@($fakeError)*9
    JobStateInfo=[pscustomobject]@{Reason=(New-Object InvalidOperationException(('r'*5000)))};ChildJobs=@($child)*9}
$diag=Get-A750DiagnosticJobDiagnostic $wide $nonce 'guest-build'
Check ($diag.Children.Count -eq 8 -and $diag.ChildJobsTruncated -and $diag.Job.Errors.Count -eq 8 -and
    $diag.Job.ErrorsTruncated -and $diag.Job.State.Text.Length -eq 64 -and
    $diag.Job.Reason.Message.Text.Length -eq 2048) 'HOST_DIAGNOSTIC_BOUNDS'

# SHA/Base64-only artifact envelope checks do not contact Guest or execute data.
$bytes=[Text.Encoding]::UTF8.GetBytes('inert diagnostic artifact bytes')
$sha=[Security.Cryptography.SHA256]::Create()
try {$hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')} finally {$sha.Dispose()}
$artifact=[pscustomobject]@{Name=$artifacts[0];Bytes=[long]$bytes.Length;Sha256=$hash;ContentBase64=[Convert]::ToBase64String($bytes)}
$decoded=ConvertFrom-A750DiagnosticArtifact $artifact $artifacts[0]
Check ([Convert]::ToBase64String($decoded) -ceq $artifact.ContentBase64) 'HOST_ARTIFACT_BYTES_LOST'
foreach($defect in @('name','hash','bytes','base64','too-large')) {
    $copy=$artifact|ConvertTo-Json|ConvertFrom-Json
    switch($defect){'name'{$copy.Name='../bad'}'hash'{$copy.Sha256='0'*64}'bytes'{$copy.Bytes++}
        'base64'{$copy.ContentBase64='%%%'}'too-large'{$copy.Bytes=2097153}}
    Reject {ConvertFrom-A750DiagnosticArtifact $copy $artifacts[0]} ('HOST_ARTIFACT_ACCEPTED_'+$defect)
}
Reject {ConvertFrom-A750DiagnosticArtifact $artifact 'CNG-A750P0-Candidate-V3.exe'} 'HOST_WRITER_EXPORT_BYPASS'

# Local files are inert text fixtures. CreateNew must leave an existing file
# unchanged; policy commands below are mocked and only the inert script runs.
$temp=Join-Path ([IO.Path]::GetTempPath()) ('cng-diagnostic-host-pure-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temp)|Out-Null
try {
    $file=Join-Path $temp 'create-new.bin'
    Write-A750DiagnosticNewBytes $file $bytes
    Reject {Write-A750DiagnosticNewBytes $file ([byte[]]@(1,2,3))} 'HOST_CREATENEW_OVERWROTE_EXISTING_FILE'
    Check ([IO.File]::ReadAllText($file) -ceq 'inert diagnostic artifact bytes') 'HOST_CREATENEW_CHANGED_ORIGINAL'
    $root=Join-Path $temp ('CNG-A750P0-Diagnostic-Package-'+$nonce)
    [IO.Directory]::CreateDirectory($root)|Out-Null
    $driver=Join-Path $temp ('CNG-A750P0-Diagnostic-GuestBuild-'+$nonce+'.ps1')
    $callFile=Join-Path $root 'inert-calls.txt'
    $source=@'
param([string]$PackageRoot,[string]$RunNonce,[string]$ApprovalReference,[string]$ExpectedPackageSha256,[string]$OperationKind)
$callFile=Join-Path $PackageRoot 'inert-calls.txt'
[IO.File]::WriteAllText($callFile,([string]([int]([IO.File]::ReadAllText($callFile))+1)))
[pscustomobject]@{RunNonce=$RunNonce;OperationKind=$OperationKind;Marker='INERT_TEXT_ONLY'}
'@
    $invocation=Get-A750DiagnosticGuestInvocation
    foreach($case in @('success','managed-machine','managed-user','ineffective','set-partial-failure','driver-failure','restore-failure','primary-and-restore-failure','hash-mismatch')) {
        function Get-ExecutionPolicy {
            param([string]$Scope='',[object]$ErrorAction)
            if($Scope -ceq ''){return $policy.Effective}
            $policy[$Scope]
        }
        function Set-ExecutionPolicy {
            param([string]$Scope,[string]$ExecutionPolicy,[switch]$Force,[object]$ErrorAction)
            if($Scope -cne 'Process'){throw 'FIXTURE_PERSISTENT_POLICY_MUTATION'}
            $policy.Calls.Add($ExecutionPolicy)
            if($ExecutionPolicy -ceq 'Bypass') {
                if($case -cne 'ineffective'){$policy.Process='Bypass';$policy.Effective='Bypass'}
                if($case -ceq 'set-partial-failure'){throw 'FIXTURE_SET_PARTIAL_FAILURE'}
            } else {
                if($case -in @('restore-failure','primary-and-restore-failure')){throw 'FIXTURE_RESTORE_FAILURE'}
                $policy.Process=$ExecutionPolicy;$policy.Effective=$ExecutionPolicy
            }
        }
        $policy=@{Process='Restricted';Effective='Restricted';MachinePolicy='Undefined';UserPolicy='Undefined'
            Calls=(New-Object 'System.Collections.Generic.List[string]')}
        if($case -ceq 'managed-machine'){$policy.MachinePolicy='Restricted'}
        if($case -ceq 'managed-user'){$policy.UserPolicy='Bypass'}
        $inertSource=$source
        if($case -in @('driver-failure','primary-and-restore-failure')){$inertSource+="`nthrow 'FIXTURE_GUEST_PRIMARY'`n"}
        [IO.File]::WriteAllText($driver,$inertSource)
        [IO.File]::WriteAllText($callFile,'0')
        $pin=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash.ToUpperInvariant()
        if($case -ceq 'hash-mismatch'){$pin='0'*64}
        $errorText=$null;$captured=New-Object 'System.Collections.Generic.List[object]'
        try {& $invocation $driver $root $nonce 'fixture approval' $packageHash $pin | ForEach-Object {$captured.Add($_)}} catch {$errorText=$_.Exception.Message}
        $values=@($captured.ToArray())
        $called=[int]([IO.File]::ReadAllText($callFile))
        if($case -ceq 'success') {
            Check ($null -eq $errorText -and $values.Count -eq 1 -and $called -eq 1 -and
                $values[0].OperationKind -ceq 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION' -and $policy.Process -ceq 'Restricted') 'HOST_WRAPPER_SUCCESS_OR_RESTORATION'
        } else {
            Check ($null -ne $errorText) ('HOST_WRAPPER_DID_NOT_REJECT_'+$case)
            if($case -in @('managed-machine','managed-user','ineffective','set-partial-failure','hash-mismatch')) {
                Check ($called -eq 0) ('HOST_WRAPPER_INVOKED_AFTER_REJECTION_'+$case)
            } else {Check ($called -eq 1) ('HOST_WRAPPER_RETRIED_'+$case)}
            if($case -ceq 'primary-and-restore-failure') {
                Check ($errorText.Contains('FIXTURE_GUEST_PRIMARY') -and $errorText.Contains('FIXTURE_RESTORE_FAILURE')) 'HOST_WRAPPER_LOST_PRIMARY_OR_CLEANUP'
            }
            if($case -in @('driver-failure','restore-failure','primary-and-restore-failure')) {
                Check ($values.Count -eq 1 -and $values[0].Marker -ceq 'INERT_TEXT_ONLY') ('HOST_WRAPPER_LOST_RETURNED_EVIDENCE_'+$case)
            } else {
                Check ($values.Count -eq 0) ('HOST_WRAPPER_FABRICATED_OUTPUT_'+$case)
            }
        }
        Check (@($policy.Calls|Where-Object {$_ -ceq 'Bypass'}).Count -le 1) 'HOST_WRAPPER_POLICY_RETRY'
    }
} finally {
    Remove-Item Function:\Get-ExecutionPolicy -ErrorAction SilentlyContinue
    Remove-Item Function:\Set-ExecutionPolicy -ErrorAction SilentlyContinue
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $temp -Recurse -Force
}

# Bound result fixtures may clear containment even when a compiler fails;
# only a successful result with the exact ten artifacts passes full validation.
$result=@{Schema='CNG_A750P0_DIAGNOSTIC_GUEST_BUILD_RESULT_V1';RunNonce=$nonce;ApprovalReference='fixture approval'
    PackageSha256=$packageHash;SourceReviewSha256='94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A'
    PackageRoot=$paths.Package;EvidenceDirectory=$paths.Evidence;Success=$true;BuildStarted=$true;BuildTimedOut=$false
    ContainmentUnverified=$false;PrimaryError=$null;CleanupErrors=@();ToolExecutionCount=0;EndpointQueryCount=0;WfpChangeCount=0
    Artifacts=@($artifacts|ForEach-Object {[pscustomobject]@{Path=(Join-Path $paths.Build $_);Bytes=100;Sha256=('A'*64)}})}
Assert-A750DiagnosticGuestResult $result $nonce 'fixture approval' $packageHash $paths
Check $true 'HOST_RESULT_VALID_FIXTURE'
$remoted=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($result))
Assert-A750DiagnosticGuestResult $remoted $nonce 'fixture approval' $packageHash $paths
Check $true 'HOST_DESERIALIZED_HASHTABLE_RESULT_FIXTURE'
foreach($field in @('RunNonce','ApprovalReference','PackageSha256','SourceReviewSha256','PackageRoot','EvidenceDirectory')) {
    $copy=$result.Clone();$copy[$field]='bad'
    Reject {Assert-A750DiagnosticGuestResultBinding $copy $nonce 'fixture approval' $packageHash $paths} ('HOST_RESULT_BINDING_'+$field)
}
foreach($field in @('Success','BuildStarted','BuildTimedOut','ContainmentUnverified')) {
    $copy=$result.Clone();$copy[$field]='false'
    Reject {Assert-A750DiagnosticGuestResultBinding $copy $nonce 'fixture approval' $packageHash $paths} ('HOST_RESULT_BOOLEAN_'+$field)
}
foreach($field in @('ToolExecutionCount','EndpointQueryCount','WfpChangeCount')) {
    $copy=$result.Clone();$copy[$field]=1
    Reject {Assert-A750DiagnosticGuestResultBinding $copy $nonce 'fixture approval' $packageHash $paths} ('HOST_RESULT_FORBIDDEN_COUNT_'+$field)
}
$copy=$result.Clone();$copy.Success=$false;$copy.PrimaryError='fixture compiler failure';$copy.Artifacts=@()
Assert-A750DiagnosticGuestResultBinding $copy $nonce 'fixture approval' $packageHash $paths
Check (-not $copy.ContainmentUnverified) 'HOST_FAILED_BUILD_CONTAINMENT_MUST_REMAIN_OBSERVABLE'
Reject {Assert-A750DiagnosticGuestResult $copy $nonce 'fixture approval' $packageHash $paths} 'HOST_FAILED_BUILD_REPORTED_SUCCESS'
$copy=$result.Clone();$copy.Artifacts=@($result.Artifacts[0])
Reject {Assert-A750DiagnosticGuestResult $copy $nonce 'fixture approval' $packageHash $paths} 'HOST_ARTIFACT_SET_NOT_EXACT'

$temp=Join-Path ([IO.Path]::GetTempPath()) ('cng-diagnostic-host-evidence-pure-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temp)|Out-Null
try {
    # Rebuild the exact index from copied local text. No prepared operational
    # package, Guest state or real toolchain is required by this fixture.
    $fixturePackage=Join-Path $temp 'package'
    [IO.Directory]::CreateDirectory((Join-Path $fixturePackage 'wfp_lab'))|Out-Null
    [string[]]$indexed=@($payload|Where-Object {$_ -cne 'package.json'})
    [Array]::Sort($indexed,[StringComparer]::Ordinal)
    $lines=New-Object 'Collections.Generic.List[string]'
    $lines.Add('{');$lines.Add('  "contains_executables": false,');$lines.Add('  "files": {')
    for($i=0;$i -lt $indexed.Count;$i++) {
        $relative=$indexed[$i]
        $fixtureFile=Join-Path $fixturePackage $relative.Replace('/','\')
        [IO.File]::Copy((Join-Path $PSScriptRoot $relative.Replace('/','\')),$fixtureFile,$false)
        $lines.Add('    "'+$relative+'": {')
        $lines.Add('      "bytes": '+([IO.FileInfo]$fixtureFile).Length+',')
        $lines.Add('      "sha256": "'+(Get-A750DiagnosticHash $fixtureFile)+'"')
        $lines.Add('    }'+$(if($i -lt $indexed.Count-1){','}else{''}))
    }
    $lines.Add('  },');$lines.Add('  "guest_authorized": false,')
    $lines.Add('  "schema": "CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1",')
    $lines.Add('  "tool_execution_authorized": false');$lines.Add('}')
    [IO.File]::WriteAllText((Join-Path $fixturePackage 'package.json'),($lines -join "`n")+"`n",(New-Object Text.UTF8Encoding($false)))
    $checked=Assert-A750DiagnosticInputPackage $fixturePackage $packageHash
    Check ($checked.Files.Count -eq 11) 'HOST_PACKAGE_VALID_EXACT_SOURCE_FIXTURE'
    Reject {Assert-A750DiagnosticInputPackage $fixturePackage ('0'*64)} 'HOST_PACKAGE_WRONG_REQUESTED_PIN'
    $extra=Join-Path $fixturePackage 'extra.txt';[IO.File]::WriteAllText($extra,'inert')
    Reject {Assert-A750DiagnosticInputPackage $fixturePackage $packageHash} 'HOST_PACKAGE_EXTRA_TEXT_ACCEPTED'
    [IO.File]::Delete($extra)
    $extra=Join-Path $fixturePackage 'extra-empty-directory';[IO.Directory]::CreateDirectory($extra)|Out-Null
    Reject {Assert-A750DiagnosticInputPackage $fixturePackage $packageHash} 'HOST_PACKAGE_EXTRA_DIRECTORY_ACCEPTED'
    [IO.Directory]::Delete($extra)
    $tamper=Join-Path $fixturePackage $indexed[0].Replace('/','\');$original=[IO.File]::ReadAllBytes($tamper)
    [IO.File]::AppendAllText($tamper,'tampered')
    Reject {Assert-A750DiagnosticInputPackage $fixturePackage $packageHash} 'HOST_PACKAGE_SOURCE_TAMPERING_ACCEPTED'
    [IO.File]::WriteAllBytes($tamper,$original)
    $fixtureDriver=Join-Path $temp 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
    [IO.File]::WriteAllText($fixtureDriver,'# inert text fixture, never invoked')
    Assert-A750DiagnosticGuestDriver $fixtureDriver (Get-A750DiagnosticHash $fixtureDriver)
    Check $true 'HOST_DRIVER_VALID_HASH_FIXTURE'
    Reject {Assert-A750DiagnosticGuestDriver $fixtureDriver ('0'*64)} 'HOST_DRIVER_HASH_CHANGED_ACCEPTED'
    Reject {New-A750DiagnosticHostStage 'C:\CDKTemp\wrong-directory' $nonce 'fixture approval' $packageHash $driverHash $null} 'HOST_OWNER_DIRECTORY_NAME_BYPASS'

    $rawNames=@('build-target.stdout.txt','build-target.stderr.txt','build-nontarget.stdout.txt','build-nontarget.stderr.txt',
        'build-endpoint.stdout.txt','build-endpoint.stderr.txt','target-imports.txt','nontarget-imports.txt','endpoint-imports.txt','winsock-exports.txt')
    $rawFiles=@($rawNames|ForEach-Object {@{Name=$_;State='Captured';ObservedBytes=[long]$bytes.Length;CapturedBytes=$bytes.Length
        CapturedSha256=$hash;ContentBase64=[Convert]::ToBase64String($bytes);Truncated=$false;Error=$null}})
    $raw=@{Schema='CNG_A750P0_DIAGNOSTIC_INLINE_TEXT_EVIDENCE_V1';RunNonce=$nonce;ApprovalReference='fixture approval';PackageSha256=$packageHash
        PerFileLimitBytes=262144;TotalLimitBytes=2621440;TotalCapturedBytes=($bytes.Length*10);Complete=$true;Files=$rawFiles}
    function New-RawFixtureStage {
        param([string]$Name)
        $operation=Join-Path (Join-Path $temp $Name) ('CNG-Diagnostic-Operation-'+$nonce)
        $stage=Join-Path $operation 'host-evidence'
        [IO.Directory]::CreateDirectory($stage)|Out-Null
        Write-A750DiagnosticNewJson (Join-Path $stage 'approval-receipt.json') @{RunNonce=$nonce;ApprovalReference='fixture approval';PackageSha256=$packageHash}
        $stage
    }
    $stage=New-RawFixtureStage 'raw-valid'
    $rawExport=Export-A750DiagnosticRawText ([Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($raw))) $stage $nonce 'fixture approval' $packageHash
    Check ($rawExport.Exported -and $rawExport.Complete -and
        @(Get-ChildItem -LiteralPath $rawExport.Directory -File).Count -eq 11) 'HOST_RAW_HASHTABLE_EXACT_CAPTURE'
    Check ([IO.File]::ReadAllText((Join-Path $rawExport.Directory $rawNames[0])) -ceq 'inert diagnostic artifact bytes') 'HOST_RAW_BYTES_LOST'
    Reject {Export-A750DiagnosticRawText $raw $stage $nonce 'fixture approval' $packageHash} 'HOST_RAW_EXPORT_OVERWROTE_PRIOR_OUTPUT'
    foreach($defect in @('nonce','reference','pin','extra-field','file-count','file-name','hash','base64','total','per-file','complete','observed')) {
        # JSON creates independent PSCustomObject fixtures, exercising both
        # hashtables returned by Guest and plain deserialized object records.
        $copy=$raw|ConvertTo-Json -Depth 12|ConvertFrom-Json
        switch($defect) {
            'nonce'{$copy.RunNonce='bad'}'reference'{$copy.ApprovalReference='bad'}'pin'{$copy.PackageSha256='0'*64}
            'extra-field'{$copy|Add-Member NoteProperty Extra 'bad'}'file-count'{$copy.Files=@($copy.Files[0])}
            'file-name'{$copy.Files[0].Name='../bad'}'hash'{$copy.Files[0].CapturedSha256='0'*64}
            'base64'{$copy.Files[0].ContentBase64='%%%'}'total'{$copy.TotalCapturedBytes++}
            'per-file'{$copy.PerFileLimitBytes=262145}'complete'{$copy.Complete=$false}'observed'{$copy.Files[0].ObservedBytes++}
        }
        $stage=New-RawFixtureStage ('raw-invalid-'+$defect)
        Reject {Export-A750DiagnosticRawText $copy $stage $nonce 'fixture approval' $packageHash} ('HOST_RAW_ACCEPTED_'+$defect)
        Check (-not (Test-Path -LiteralPath (Join-Path $stage 'guest-raw-text'))) ('HOST_RAW_WROTE_BEFORE_VALIDATION_'+$defect)
    }
    $copy=$raw|ConvertTo-Json -Depth 12|ConvertFrom-Json
    $copy.Files[0].Error='fixture stream dispose failed';$copy.Complete=$false
    $stage=New-RawFixtureStage 'raw-dispose-error'
    $partial=Export-A750DiagnosticRawText $copy $stage $nonce 'fixture approval' $packageHash
    Check ($partial.Exported -and -not $partial.Complete -and
        [IO.File]::ReadAllText((Join-Path $partial.Directory $rawNames[0])) -ceq 'inert diagnostic artifact bytes') 'HOST_RAW_CAPTURE_DISPOSE_FAILURE_LOST_BYTES'

    # A fake remote cmdlet returns only inert payloads. Static exports must
    # request all ten fixed names and bind their path/size/hash to the result.
    function Invoke-Command {
        param([object]$Session,[object[]]$ArgumentList,[scriptblock]$ScriptBlock,[object]$ErrorAction)
        $script:requested.Add([string]$ArgumentList[1])
        [pscustomobject]@{Name=$ArgumentList[1];Bytes=[long]$bytes.Length;Sha256=$hash;ContentBase64=[Convert]::ToBase64String($bytes)}
    }
    $script:requested=New-Object 'Collections.Generic.List[string]'
    $reported=@($artifacts|ForEach-Object {[pscustomobject]@{Path=(Join-Path $paths.Build $_);Bytes=[long]$bytes.Length;Sha256=$hash}})
    $exportParent=Join-Path $temp 'static-export';[IO.Directory]::CreateDirectory($exportParent)|Out-Null
    $export=Export-A750DiagnosticArtifacts 'MOCK_SESSION' $exportParent $nonce $paths $reported
    Check ($export.Files.Count -eq 10 -and $export.TotalBytes -eq ($bytes.Length*10) -and
        ($script:requested -join '|') -ceq ($artifacts -join '|')) 'HOST_STATIC_EXPORT_FIXED_SET_OR_IDENTITY'
    Reject {Export-A750DiagnosticArtifacts 'MOCK_SESSION' $exportParent $nonce $paths $reported} 'HOST_STATIC_EXPORT_OVERWROTE_EXISTING_OUTPUT'
    $reported[0].Path='C:\untrusted-returned-path\old-writer.exe'
    $exportParent=Join-Path $temp 'static-reject';[IO.Directory]::CreateDirectory($exportParent)|Out-Null
    Reject {Export-A750DiagnosticArtifacts 'MOCK_SESSION' $exportParent $nonce $paths $reported} 'HOST_STATIC_EXPORT_TRUSTED_ARBITRARY_GUEST_PATH'
    Remove-Item Function:\Invoke-Command

    # Self-contained remote bodies run only against this process's temporary
    # LOCALAPPDATA fixture. Their file payloads are inert and never invoked.
    $savedLocal=$env:LOCALAPPDATA
    try {
        $env:LOCALAPPDATA=Join-Path $temp 'guest-local-fixture'
        [IO.Directory]::CreateDirectory($env:LOCALAPPDATA)|Out-Null
        $stageBody=Get-A750DiagnosticGuestStage
        & $stageBody $nonce 'fixture approval' $packageHash $driverHash
        Reject {& $stageBody $nonce 'fixture approval' $packageHash $driverHash} 'HOST_REMOTE_STAGE_NONCE_REUSE'
        $upload=Get-A750DiagnosticGuestUpload
        $uploaded=& $upload $nonce $payload[0] ([Convert]::ToBase64String($bytes)) $hash ([long]$bytes.Length) $false
        Check ($uploaded.Name -ceq $payload[0] -and $uploaded.Sha256 -ceq $hash) 'HOST_REMOTE_CREATENEW_UPLOAD'
        Reject {& $upload $nonce $payload[0] ([Convert]::ToBase64String($bytes)) $hash ([long]$bytes.Length) $false} 'HOST_REMOTE_UPLOAD_OVERWROTE_EXISTING_FILE'
        Reject {& $upload $nonce '../escape' ([Convert]::ToBase64String($bytes)) $hash ([long]$bytes.Length) $false} 'HOST_REMOTE_UPLOAD_PATH_ESCAPE'
        $uploaded=& $upload $nonce 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1' ([Convert]::ToBase64String($bytes)) $hash ([long]$bytes.Length) $true
        Check ($uploaded.Sha256 -ceq $hash) 'HOST_REMOTE_SEPARATE_DRIVER_UPLOAD'
        $fixturePaths=Get-A750DiagnosticGuestPaths $env:LOCALAPPDATA $nonce
        [IO.Directory]::CreateDirectory($fixturePaths.Build)|Out-Null
        [IO.File]::WriteAllBytes((Join-Path $fixturePaths.Build $artifacts[0]),$bytes)
        $reader=Get-A750DiagnosticGuestArtifactReader
        $record=& $reader $nonce $artifacts[0] 8388608
        $captured=ConvertFrom-A750DiagnosticArtifact $record $artifacts[0]
        Check ($captured.Length -eq $bytes.Length) 'HOST_REMOTE_PINNED_READER'
        Reject {& $reader $nonce '..\old-writer.exe' 8388608} 'HOST_REMOTE_READER_ARBITRARY_PATH'
        Reject {& $reader $nonce $artifacts[0] $bytes.Length} 'HOST_REMOTE_READER_STRICT_REMAINING_BUDGET'
    } finally {$env:LOCALAPPDATA=$savedLocal}
} finally {
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $temp -Recurse -Force
}

$copy=$result.Clone();$copy.Artifacts=@($artifacts|ForEach-Object {[pscustomobject]@{Path=(Join-Path $paths.Build $_);Bytes=1048576;Sha256=('A'*64)}})
Reject {Assert-A750DiagnosticGuestResult $copy $nonce 'fixture approval' $packageHash $paths} 'HOST_ARTIFACT_AGGREGATE_EXCEEDED_8MIB'
$saveCalls=@($commands|Where-Object {$_.GetCommandName() -ceq 'Save-A750DiagnosticJobDiagnostic'})
Check ($saveCalls.Count -eq 2) 'HOST_DIAGNOSTIC_FAILURE_AND_FINALLY_COVERAGE'
$sourceText=$ast.Extent.Text
Check ($sourceText.IndexOf("'guest-result.json'") -lt $sourceText.IndexOf('Assert-A750DiagnosticGuestResult $result')) 'HOST_RESULT_MUST_BE_SAVED_BEFORE_OUTCOME_VALIDATION'
Check ($sourceText.IndexOf("'returned-raw-text-evidence.json'") -lt $sourceText.IndexOf('Assert-A750DiagnosticGuestResult $result')) 'HOST_RAW_ENVELOPE_MUST_PRECEDE_OUTCOME_VALIDATION'
Check ($sourceText.Contains('if ($null -ne $job -and -not $treeUnverified)') -and
    $sourceText.Contains('if ($null -ne $session -and -not $treeUnverified)')) 'HOST_UNVERIFIED_TREE_MUST_RETURN_TO_OUTER_CONTAINMENT'


& {
    $cleanup=New-Object 'Collections.Generic.List[string]'
    function Write-A750DiagnosticNewJson {param([string]$Path,[object]$Record) throw 'FIXTURE_PERSISTENCE_FAILURE'}
    $primary='FIXTURE_FIRST_ERROR'
    Save-A750DiagnosticJobDiagnostic $fakeJob 'C:\fixture-only' $nonce 'guest-build' $cleanup
    Check ($cleanup.Count -eq 1 -and $cleanup[0].Contains('FIXTURE_PERSISTENCE_FAILURE') -and $primary -ceq 'FIXTURE_FIRST_ERROR') 'HOST_JOB_PERSISTENCE_MUST_RETAIN_PRIMARY_AND_CLEANUP'
}
Write-Host ('A750P0_DIAGNOSTIC_HOST_PURE_CASES='+$script:cases)
