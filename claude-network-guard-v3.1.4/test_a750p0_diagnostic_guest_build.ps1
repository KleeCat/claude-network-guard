# Pure local fixtures only. Extract function ASTs; do not run the entry body,
# launch native supervision, compile Windows tools, or contact a VM. The native
# type is compiled solely to exercise its managed bounded process-list decoder.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$driver=Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
$source=[IO.File]::ReadAllText($driver,[Text.Encoding]::UTF8)
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if (@($errors).Count -ne 0) { throw 'DIAGNOSTIC_GUEST_PARSE_FAILED' }
$definitions=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
if ($definitions.Count -ne 22) { throw 'DIAGNOSTIC_GUEST_FUNCTION_SET_CHANGED' }
foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
$cases=0
function Assert-Equal { param($Actual,$Expected); if ($Actual -cne $Expected) { throw ('DIAGNOSTIC_TEST_MISMATCH:'+[string]$Actual+':'+[string]$Expected) }; $script:cases++ }
function Assert-True { param([bool]$Value); if (-not $Value) { throw 'DIAGNOSTIC_TEST_ASSERTION' }; $script:cases++ }
function Assert-Reject {
    param([scriptblock]$Action,[string]$Expected)
    try { & $Action; throw 'DIAGNOSTIC_TEST_UNEXPECTED_ACCEPTANCE' }
    catch { if ([string]$_.Exception.Message -cne $Expected) { throw } }
    $script:cases++
}
function Get-TestFacts {
    return @{ Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG'
        Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time';Sid='S-1-5-21-1-2-3-1001' }
}
$nonce='a'*32; $reference='EXPLICIT_BUILD_APPROVAL/2026-11-04'; $hash='B'*64
Assert-DiagnosticArguments $nonce $reference $hash 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'
$cases++
foreach ($row in @(@(('A'*32),$reference,$hash,'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'),
    @($nonce,"ref`nforged",$hash,'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'),
    @($nonce,$reference,('b'*64),'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'),
    @($nonce,$reference,$hash,''),@($nonce,$reference,$hash,'RUN_TOOLS'))) {
    Assert-Reject { Assert-DiagnosticArguments $row[0] $row[1] $row[2] $row[3] } 'DIAGNOSTIC_BUILD_ARGUMENTS_INVALID'
}
Assert-Equal (Get-DiagnosticSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
Assert-Equal (Limit-DiagnosticError ('x'*700)).Length 512
$facts=Get-TestFacts; Assert-DiagnosticGuestFacts $facts; $cases++
foreach ($change in @(@('Manufacturer','Other'),@('Model','HOST'),@('ComputerName','Other'),@('Build','26200'),
    @('PhysicalNICs',1),@('IsAdministrator',$false),@('TimeZone','UTC'))) {
    $invalid=$facts.Clone(); $invalid[$change[0]]=$change[1]
    Assert-Reject { Assert-DiagnosticGuestFacts $invalid } 'DIAGNOSTIC_BUILD_NOT_EXACT_OFFLINE_GUEST'
}
# Invalid approval/path cannot query the OS or touch any VM.
$invalidResult=& {
    function Get-CimInstance { throw 'UNEXPECTED_OS_QUERY' }
    function Get-NetAdapter { throw 'UNEXPECTED_ADAPTER_QUERY' }
    function Get-DiagnosticGuestFacts { throw 'UNEXPECTED_GUEST_QUERY' }
    Invoke-DiagnosticGuestBuild '\\uncontacted-server\never-contact' 'invalid' '' '' ''
}
Assert-Equal $invalidResult.PrimaryError 'DIAGNOSTIC_BUILD_ARGUMENTS_INVALID'
Assert-True (-not $invalidResult.BuildStarted -and -not $invalidResult.Success -and $invalidResult.ToolExecutionCount -eq 0)
Assert-Equal $invalidResult.RawTextEvidence.Files.Count 10
Assert-Equal (@($invalidResult.RawTextEvidence.Files | Where-Object { $_.State -cne 'NotObserved' })).Count 0
foreach ($bad in @('\\uncontacted-server\never-contact','\\?\C:\temp','C:\temp\file:stream',
    'C:\temp\bad%name','C:\temp\bad&name','C:\temp\bad!name',"C:\temp\bad`nname",'C:\temp\trailing.\file','C:\temp\trailing \file')) {
    Assert-Reject { Assert-DiagnosticLocalPath $bad } 'DIAGNOSTIC_BUILD_LOCAL_PATH_INVALID'
}
Assert-Reject { Assert-DiagnosticLocalPath 'C:\temp\..\other' } 'DIAGNOSTIC_BUILD_LOCAL_PATH_INVALID'
Assert-Reject { Assert-DiagnosticLocalPath 'C:\temp/file' } 'DIAGNOSTIC_BUILD_PATH_NOT_CANONICAL'

$toolchain=@{ Paths=@{ VsDevCmd='C:\Tools\VsDevCmd.bat';Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe';Cmd='C:\Windows\System32\cmd.exe' } }
$plans=@(Get-DiagnosticBuildPlans 'C:\Owned\source' 'C:\Owned\build' $toolchain 'C:\Windows\System32\ws2_32.dll')
Assert-Equal $plans.Count 3
Assert-Equal ($plans.Role -join ',') 'Target,NonTarget,Endpoint'
Assert-True (($plans[0].Lines -join "`n").Contains('/DCNG_DIAGNOSTIC_TARGET'))
Assert-True (($plans[1].Lines -join "`n").Contains('/DCNG_DIAGNOSTIC_NONTARGET'))
foreach ($plan in $plans) {
    $text=$plan.Lines -join "`n"
    foreach ($flag in @('/W4 /WX /O2 /MD /EHsc /std:c++17','/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT',
        '-vcvars_ver=14.44.35207 -winsdk=10.0.26100.0','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')) {
        Assert-True $text.Contains($flag)
    }
    # An EXE appears only as a linker output or dumpbin input, never as a command.
    $commands=@($plan.Lines | Where-Object { $_.StartsWith('"') })
    Assert-Equal $commands.Count $(if ($plan.Role -ceq 'Endpoint') { 4 } else { 3 })
    Assert-True (@($commands | Where-Object { $_ -cnotmatch '^"C:\\Tools\\(?:cl|link|dumpbin)[.]exe" ' }).Count -eq 0)
}
$beforeEnvironment=@{}
foreach ($name in @('CL','_CL_','LINK','_LINK_','PATH','INCLUDE','LIB')) { $beforeEnvironment[$name]=[Environment]::GetEnvironmentVariable($name,'Process') }
$block=New-DiagnosticChildEnvironment
foreach ($name in @('CL','_CL_','LINK','_LINK_','INCLUDE','LIB','CNG_VM_LAB')) {
    Assert-True (-not (@($block.Split([char]0)) -cmatch ('^'+[regex]::Escape($name)+'=')))
}
Assert-True $block.EndsWith(([string][char]0)+([char]0))
foreach ($name in $beforeEnvironment.Keys) { Assert-Equal ([Environment]::GetEnvironmentVariable($name,'Process')) $beforeEnvironment[$name] }
# Static supervision checks inspect source only; no native methods are called.
foreach ($marker in @('0x0008040C','AssignProcessToJobObject(job,pi.Process)','ResumeThread(pi.Thread)',
    'limit.Basic.Flags=0x2000','TerminateJobObject(job,124)','0x20002','new IntPtr(IntPtr.Size*3)',
    'CreateFileW(path,access,1,ref sa,disposition','180000-[int]$clock.ElapsedMilliseconds')) {
    Assert-True $source.Contains($marker)
}
Assert-True ($source.IndexOf('AssignProcessToJobObject(job,pi.Process)') -lt $source.IndexOf('ResumeThread(pi.Thread)'))
Assert-True (-not $source.Contains('0x08080404'))
foreach ($marker in @('byte[] buffer=new byte[8+64*IntPtr.Size]','QueryInformationJobObject(job,3,buffer',
    'OpenProcess(0x1000,false,(uint)process.ProcessId)','IsProcessInJob(handle,job,out owned)',
    'if(!owned) { process.State="NoLongerOwned"; continue; }','GetProcessTimes(handle,out creation',
    'StringBuilder image=new StringBuilder(1024)','QueryFullProcessImageNameW(handle,0,image,ref length)',
    'ExitedBeforeOpen','OwnershipQueryFailed','r.ResidualProcesses=CaptureResidualProcesses(job,',
    'r.PrimaryError=Bound(e.Message)')) { Assert-True $source.Contains($marker) }
Assert-True ($source.IndexOf('r.PrimaryError=Bound(e.Message)') -lt $source.IndexOf('r.ResidualProcesses=CaptureResidualProcesses(job,'))
Assert-True ($source.IndexOf('r.ResidualProcesses=CaptureResidualProcesses(job,') -lt $source.IndexOf('TerminateJobObject(job,124)'))
Assert-True ($source.IndexOf('IsProcessInJob(handle,job,out owned)') -lt $source.IndexOf('GetProcessTimes(handle,out creation'))
Assert-True ($source.IndexOf('if(!owned) { process.State="NoLongerOwned"; continue; }') -lt $source.IndexOf('QueryFullProcessImageNameW(handle,0,image,ref length)'))
Assert-True (-not $source.Contains('TerminateProcess(handle'))
Assert-True (-not $source.Contains('Process.GetProcesses'))

# Compile the managed type, then call only the pure decoder using reflection.
# Its buffer is synthesized; these cases never query/open an OS process or job.
Initialize-DiagnosticNativeJob
$decoder=[Cng.DiagnosticPreparation.NativeJob].GetMethod('DecodeProcessIdList',([Reflection.BindingFlags]::Static -bor [Reflection.BindingFlags]::NonPublic))
function New-TestProcessList {
    param([int]$PointerSize,[uint32]$Assigned,[uint32]$Listed,[uint64[]]$Ids)
    $buffer=New-Object byte[] (8+64*$PointerSize)
    [Array]::Copy([BitConverter]::GetBytes($Assigned),0,$buffer,0,4)
    [Array]::Copy([BitConverter]::GetBytes($Listed),0,$buffer,4,4)
    for ($i=0;$i -lt $Ids.Count;$i++) {
        $bytes=$(if ($PointerSize -eq 8) { [BitConverter]::GetBytes([uint64]$Ids[$i]) } else { [BitConverter]::GetBytes([uint32]$Ids[$i]) })
        [Array]::Copy($bytes,0,$buffer,(8+$i*$PointerSize),$PointerSize)
    }
    return ,$buffer
}
function Decode-TestProcessList {
    param([byte[]]$Buffer,[int]$PointerSize,[bool]$Succeeded=$true,[int]$ErrorCode=0)
    return $decoder.Invoke($null,[object[]]@($Buffer,$PointerSize,$Succeeded,$ErrorCode))
}
foreach ($width in @(4,8)) {
    $decoded=Decode-TestProcessList (New-TestProcessList $width 0 0 @()) $width
    Assert-Equal $decoded.CapturedProcessCount 0
    Assert-True (-not $decoded.Truncated -and $null -eq $decoded.Error)
    $decoded=Decode-TestProcessList (New-TestProcessList $width 2 2 @(310,311)) $width
    Assert-Equal $decoded.NumberOfAssignedProcesses 2
    Assert-Equal $decoded.NumberOfProcessIdsInList 2
    Assert-Equal $decoded.CapturedProcessCount 2
    Assert-Equal ($decoded.Processes.ProcessId -join ',') '310,311'
    Assert-Equal $decoded.Processes[0].State 'Listed'
    Assert-True ($null -eq $decoded.Processes[0].ImagePath -and $null -eq $decoded.Processes[0].IsInOwnedJob)
    Assert-Equal $decoded.ProcessLimit 64
    Assert-Equal $decoded.ImagePathLimitChars 1024
    foreach ($queryOk in @($true,$false)) {
        $decoded=Decode-TestProcessList (New-TestProcessList $width 70 64 ([uint64[]](1000..1063))) $width $queryOk 234
        Assert-True $decoded.Truncated
        Assert-Equal $decoded.CapturedProcessCount 64
        Assert-Equal $decoded.Processes[63].ProcessId 1063
        Assert-Equal $decoded.QueryWin32Error $(if ($queryOk) { $null } else { 234 })
        Assert-True ($null -eq $decoded.Error)
    }
    $decoded=Decode-TestProcessList (New-TestProcessList $width 3 1 @(800)) $width
    Assert-True $decoded.Truncated
    Assert-Equal $decoded.CapturedProcessCount 1
    foreach ($counts in @(@(65,65),@(1,2))) {
        $decoded=Decode-TestProcessList (New-TestProcessList $width $counts[0] $counts[1] @()) $width
        Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_COUNTS_INVALID'
        Assert-Equal $decoded.CapturedProcessCount 0
        Assert-Equal $decoded.Processes.Count 0
    }
    foreach ($ids in @(@(0),@(731,731))) {
        $decoded=Decode-TestProcessList (New-TestProcessList $width $ids.Count $ids.Count $ids) $width
        Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_PID_INVALID'
        Assert-Equal $decoded.CapturedProcessCount 0
        Assert-Equal $decoded.Processes.Count 0
    }
    $decoded=Decode-TestProcessList (New-TestProcessList $width 2 2 @(111,222)) $width $false 5
    Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_QUERY_FAILED:5'
    Assert-Equal $decoded.QueryWin32Error 5
    Assert-Equal $decoded.Processes.Count 0
    Assert-True ($null -eq $decoded.NumberOfAssignedProcesses)
    $decoded=Decode-TestProcessList (New-Object byte[] (9+64*$width)) $width
    Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_BUFFER_INVALID'
    $decoded=Decode-TestProcessList (New-Object byte[] 7) $width
    Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_BUFFER_INVALID'
}
$decoded=Decode-TestProcessList (New-TestProcessList 8 1 1 @([uint64]4294967296)) 8
Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_PID_INVALID'
Assert-Equal $decoded.Processes.Count 0
$decoded=Decode-TestProcessList $null 8
Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_BUFFER_INVALID'
$decoded=Decode-TestProcessList (New-Object byte[] 392) 6
Assert-Equal $decoded.Error 'OWNED_JOB_PROCESS_LIST_BUFFER_INVALID'
Assert-True ($null -eq (ConvertTo-DiagnosticResidualRecord $null))
$commandNames=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object { $_.GetCommandName() })
foreach ($forbidden in @('Start-VM','Stop-VM','Get-VM','Invoke-Command','Enter-PSSession','Start-Process','Invoke-Expression','netsh','Get-NetTCPConnection','Get-NetUDPEndpoint')) {
    Assert-True ($commandNames -cnotcontains $forbidden)
}
Assert-True (-not $source.Contains('$RuntimeAuthorization'))

# Exercise command supervision through fake process results; preserve original
# errors and separate cleanup errors, stop after the first failed child, no retry.
$supervision=& {
    $script:fakeCount=0
    function Invoke-DiagnosticChildJob {
        param($Plan,$Cmd,$EnvironmentBlock,$BudgetMs)
        $script:fakeCount++
        return @{ Started=$true;ProcessId=410+$script:fakeCount;CreationFileTime=123L;ExitCode=0
            TimedOut=$false;ContainmentVerified=$true;PrimaryError=$null;CleanupErrors=@();ResidualProcesses=$null }
    }
    $records=New-Object 'Collections.Generic.List[object]'; $cleanup=New-Object 'Collections.Generic.List[string]'
    Invoke-DiagnosticBuildCommands $plans $toolchain.Paths.Cmd 'INERT_ENVIRONMENT' $records $cleanup
    @{ Calls=$script:fakeCount;Records=@($records.ToArray());Cleanup=@($cleanup.ToArray()) }
}
Assert-Equal $supervision.Calls 3
Assert-Equal $supervision.Records.Count 3
Assert-Equal $supervision.Cleanup.Count 0
Assert-True (@($supervision.Records | Where-Object { $_.BudgetMs -lt 1 -or $_.BudgetMs -gt 180000 }).Count -eq 0)
$failedSupervision=& {
    $script:fakeCount=0
    function Invoke-DiagnosticChildJob {
        param($Plan,$Cmd,$EnvironmentBlock,$BudgetMs)
        $script:fakeCount++
        return @{ Started=$true;ProcessId=500;CreationFileTime=124L;ExitCode=$null
            TimedOut=$true;ContainmentVerified=$false;PrimaryError='INERT_FIRST_TIMEOUT';CleanupErrors=@('INERT_JOB_CLEANUP_FAILURE');ResidualProcesses=$null }
    }
    $records=New-Object 'Collections.Generic.List[object]'; $cleanup=New-Object 'Collections.Generic.List[string]';$failure=$null
    try { Invoke-DiagnosticBuildCommands $plans $toolchain.Paths.Cmd 'INERT_ENVIRONMENT' $records $cleanup } catch { $failure=[string]$_.Exception.Message }
    @{ Calls=$script:fakeCount;Records=@($records.ToArray());Cleanup=@($cleanup.ToArray());Failure=$failure }
}
Assert-Equal $failedSupervision.Calls 1
Assert-Equal $failedSupervision.Failure 'INERT_FIRST_TIMEOUT'
Assert-Equal $failedSupervision.Cleanup[0] 'BUILD_CHILD:INERT_JOB_CLEANUP_FAILURE'
$exitFailure=& {
    $script:fakeCount=0
    function Invoke-DiagnosticChildJob {
        $script:fakeCount++
        return @{ Started=$true;ProcessId=500;CreationFileTime=124L;ExitCode=71
            TimedOut=$false;ContainmentVerified=$true;PrimaryError=$null;CleanupErrors=@();ResidualProcesses=$null }
    }
    $records=New-Object 'Collections.Generic.List[object]'; $cleanup=New-Object 'Collections.Generic.List[string]';$failure=$null
    try { Invoke-DiagnosticBuildCommands $plans $toolchain.Paths.Cmd 'INERT_ENVIRONMENT' $records $cleanup } catch { $failure=[string]$_.Exception.Message }
    @{ Calls=$script:fakeCount;Failure=$failure }
}
Assert-Equal $exitFailure.Calls 1
Assert-Equal $exitFailure.Failure 'DIAGNOSTIC_BUILD_FAILED_NO_RETRY:Target:71'

# A root command can exit zero while descendants remain. Its bounded identities
# must survive exact-job cleanup and JSON transport without promoting success.
$residualFixture=@{ Reason='FailureBeforeTermination';CapturedUtc='2026-11-04T00:00:00.0000000Z'
    ProcessLimit=64;ImagePathLimitChars=1024;NumberOfAssignedProcesses=70;NumberOfProcessIdsInList=64
    CapturedProcessCount=64;Truncated=$true;QueryWin32Error=234;Error=$null;Processes=@() }
$residualFixture.Processes=@(1..64 | ForEach-Object {
    @{ ProcessId=900+$_;State='OwnedIdentityCaptured';IsInOwnedJob=$true;CreationFileTime=123456789L
        ImagePath=('C:\Owned\'+('x'*1000));Error=$null }
})
$residualFixture.Processes[1].State='ExitedBeforeOpen';$residualFixture.Processes[1].ImagePath=$null
$residualFixture.Processes[1].IsInOwnedJob=$null;$residualFixture.Processes[1].CreationFileTime=$null
$residualFixture.Processes[1].Error='OpenOwnedProcess:87'
$residualFixture.Processes[2].State='NoLongerOwned';$residualFixture.Processes[2].ImagePath=$null
$residualFixture.Processes[2].IsInOwnedJob=$false;$residualFixture.Processes[2].CreationFileTime=$null
$residualFixture.Processes[3].State='OwnershipQueryFailed';$residualFixture.Processes[3].ImagePath=$null
$residualFixture.Processes[3].IsInOwnedJob=$null;$residualFixture.Processes[3].CreationFileTime=$null
$residualFixture.Processes[3].Error='IsProcessInOwnedJob:5'
$residualSupervision=& {
    $script:fakeCount=0
    function Invoke-DiagnosticChildJob {
        $script:fakeCount++
        return @{ Started=$true;ProcessId=500;CreationFileTime=124L;ExitCode=0
            TimedOut=$false;ContainmentVerified=$true;PrimaryError='DIAGNOSTIC_BUILD_DESCENDANTS_REMAIN'
            CleanupErrors=@('INERT_SEPARATE_CLEANUP');ResidualProcesses=$residualFixture }
    }
    $records=New-Object 'Collections.Generic.List[object]';$cleanup=New-Object 'Collections.Generic.List[string]';$failure=$null
    try { Invoke-DiagnosticBuildCommands $plans $toolchain.Paths.Cmd 'INERT_ENVIRONMENT' $records $cleanup } catch { $failure=[string]$_.Exception.Message }
    @{ Calls=$script:fakeCount;Failure=$failure;Records=@($records.ToArray());Cleanup=@($cleanup.ToArray()) }
}
Assert-Equal $residualSupervision.Calls 1
Assert-Equal $residualSupervision.Failure 'DIAGNOSTIC_BUILD_DESCENDANTS_REMAIN'
Assert-Equal $residualSupervision.Cleanup[0] 'BUILD_CHILD:INERT_SEPARATE_CLEANUP'
Assert-Equal $residualSupervision.Records.Count 1
Assert-Equal $residualSupervision.Records[0].ExitCode 0
Assert-True $residualSupervision.Records[0].ContainmentVerified
$transported=($residualSupervision.Records[0] | ConvertTo-Json -Depth 24) | ConvertFrom-Json
Assert-Equal $transported.PrimaryError 'DIAGNOSTIC_BUILD_DESCENDANTS_REMAIN'
Assert-Equal $transported.ResidualProcesses.Processes.Count 64
Assert-Equal $transported.ResidualProcesses.NumberOfAssignedProcesses 70
Assert-Equal $transported.ResidualProcesses.NumberOfProcessIdsInList 64
Assert-True $transported.ResidualProcesses.Truncated
Assert-Equal $transported.ResidualProcesses.QueryWin32Error 234
Assert-Equal $transported.ResidualProcesses.Processes[0].ImagePath $residualFixture.Processes[0].ImagePath
Assert-Equal $transported.ResidualProcesses.Processes[0].CreationFileTime 123456789L
Assert-Equal $transported.ResidualProcesses.Processes[1].State 'ExitedBeforeOpen'
Assert-True ($null -eq $transported.ResidualProcesses.Processes[1].ImagePath)
Assert-Equal $transported.ResidualProcesses.Processes[1].Error 'OpenOwnedProcess:87'
Assert-Equal $transported.ResidualProcesses.Processes[2].State 'NoLongerOwned'
Assert-True (-not $transported.ResidualProcesses.Processes[2].IsInOwnedJob)
Assert-Equal $transported.ResidualProcesses.Processes[3].Error 'IsProcessInOwnedJob:5'


$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('CNG-diagnostic-guest-pure-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($testRoot) | Out-Null
$testPackage=Join-Path $testRoot 'package'; [IO.Directory]::CreateDirectory((Join-Path $testPackage 'wfp_lab')) | Out-Null
$rawNonce='c'*32; $rawReference='INERT_RAW_TEST'; $rawHash='D'*64
$testRun=Join-Path $testRoot ('CNG-A750P0-Diagnostic-Preparation-'+$rawNonce)
[IO.Directory]::CreateDirectory((Join-Path $testRun 'build')) | Out-Null
$junction=$null
function Set-TestOwner {
    [IO.File]::WriteAllText((Join-Path $testRun 'owner.json'),(@{ RunNonce=$rawNonce;ApprovalReference=$rawReference;PackageSha256=$rawHash;OperationKind='ONE_BUILD_ONLY_NO_TOOL_EXECUTION' } | ConvertTo-Json))
}
function Reset-TestRaw {
    Set-TestOwner
    foreach ($name in @(Get-DiagnosticRawTextNames)) {
        $path=Join-Path (Join-Path $testRun 'build') $name
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
        [IO.File]::WriteAllBytes($path,[byte[]]@(0,255,128,10,13,65,0))
    }
}
function Get-TestRaw { return Get-DiagnosticRawTextEvidence $testRun $rawNonce $rawReference $rawHash $true }
function Set-TestPackageIndex {
    param([string]$Root)
    $files=@{}
    foreach ($name in @('a750p0_diagnostic_source_review.json')+@(Get-DiagnosticSourceNames)) {
        $bytes=[IO.File]::ReadAllBytes((Join-Path $Root $name.Replace('/','\')))
        $files[$name]=@{ bytes=$bytes.Length;sha256=Get-DiagnosticSha256 $bytes }
    }
    [IO.File]::WriteAllText((Join-Path $Root 'package.json'),(@{ schema='CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1';contains_executables=$false;guest_authorized=$false;tool_execution_authorized=$false;files=$files } | ConvertTo-Json -Depth 8))
    return (Get-DiagnosticFileIdentity (Join-Path $Root 'package.json')).Sha256
}
$oldLocal=$env:LOCALAPPDATA; $oldSystem=$env:SystemRoot
try {
    $sourcePins=@{}
    foreach ($name in @(Get-DiagnosticSourceNames)) {
        $bytes=[Text.Encoding]::UTF8.GetBytes('INERT SOURCE '+$name)
        [IO.File]::WriteAllBytes((Join-Path $testPackage $name.Replace('/','\')),$bytes)
        $sourcePins[$name]=@{ bytes=$bytes.Length;sha256=Get-DiagnosticSha256 $bytes }
    }
    $reviewPath=Join-Path $testPackage 'a750p0_diagnostic_source_review.json'
    [IO.File]::WriteAllText($reviewPath,(@{ schema='CNG_A750P0_DIAGNOSTIC_SOURCE_REVIEW_V1';sources=$sourcePins } | ConvertTo-Json -Depth 8))
    $reviewHash=(Get-DiagnosticFileIdentity $reviewPath).Sha256
    $packageHash=Set-TestPackageIndex $testPackage
    $records=@(Assert-DiagnosticPackage $testPackage $packageHash $reviewHash)
    Assert-Equal $records.Count 9
    Assert-Reject { Assert-DiagnosticPackage $testPackage ('F'*64) $reviewHash } 'DIAGNOSTIC_BUILD_PACKAGE_INDEX_CHANGED'
    Assert-Reject { Assert-DiagnosticPackage $testPackage $packageHash ('F'*64) } 'DIAGNOSTIC_BUILD_SOURCE_REVIEW_CHANGED'
    $extra=Join-Path $testPackage 'extra.txt'; [IO.File]::WriteAllText($extra,'INERT')
    Assert-Reject { Assert-DiagnosticPackage $testPackage $packageHash $reviewHash } 'DIAGNOSTIC_BUILD_PACKAGE_FILE_SET'
    [IO.File]::Delete($extra)
    $extraDir=Join-Path $testPackage 'empty-extra'; [IO.Directory]::CreateDirectory($extraDir) | Out-Null
    Assert-Reject { Assert-DiagnosticPackage $testPackage $packageHash $reviewHash } 'DIAGNOSTIC_BUILD_PACKAGE_FILE_SET'
    [IO.Directory]::Delete($extraDir)
    $changedPath=Join-Path $testPackage 'a750p0_endpoint_snapshot_v1.hpp'
    $saved=[IO.File]::ReadAllBytes($changedPath); [IO.File]::WriteAllText($changedPath,'TAMPERED')
    Assert-Reject { Assert-DiagnosticPackage $testPackage $packageHash $reviewHash } 'DIAGNOSTIC_BUILD_PACKAGE_SOURCE_CHANGED:a750p0_endpoint_snapshot_v1.hpp'
    [IO.File]::WriteAllBytes($changedPath,$saved)
    Assert-Equal (@(Assert-DiagnosticPackage $testPackage $packageHash $reviewHash)).Count 9
    $junction=Join-Path $testRoot 'junction-package'
    New-Item -ItemType Junction -Path $junction -Target $testPackage | Out-Null
    Assert-Reject { Assert-DiagnosticPackage $junction $packageHash $reviewHash } 'DIAGNOSTIC_BUILD_REPARSE_PATH_REJECTED'
    [IO.Directory]::Delete($junction); $junction=$null

    Reset-TestRaw
    $raw=Get-TestRaw
    Assert-True $raw.Complete
    Assert-Equal $raw.Files.Count 10
    Assert-Equal $raw.TotalCapturedBytes 70
    Assert-Equal $raw.ApprovalReference $rawReference
    Assert-Equal $raw.PackageSha256 $rawHash
    foreach ($record in $raw.Files) {
        Assert-Equal $record.ContentBase64 ([Convert]::ToBase64String([byte[]]@(0,255,128,10,13,65,0)))
        Assert-Equal $record.CapturedSha256 (Get-DiagnosticSha256 ([Convert]::FromBase64String($record.ContentBase64)))
    }
    [IO.File]::WriteAllBytes((Join-Path (Join-Path $testRun 'build') 'build-target.stderr.txt'),[byte[]]@())
    $raw=Get-TestRaw; Assert-True $raw.Complete
    Assert-Equal $raw.Files[1].CapturedBytes 0
    Assert-Equal $raw.Files[1].ContentBase64 ''
    [IO.File]::Delete((Join-Path (Join-Path $testRun 'build') 'build-target.stderr.txt'))
    $raw=Get-TestRaw; Assert-True (-not $raw.Complete); Assert-Equal $raw.Files[1].State 'Missing'
    Reset-TestRaw
    $large=New-Object byte[] 262181
    for ($i=0;$i -lt $large.Length;$i++) { $large[$i]=[byte]($i%251) }
    foreach ($name in @(Get-DiagnosticRawTextNames)) { [IO.File]::WriteAllBytes((Join-Path (Join-Path $testRun 'build') $name),$large) }
    $raw=Get-TestRaw
    Assert-True (-not $raw.Complete)
    Assert-Equal $raw.TotalCapturedBytes 2621440
    Assert-Equal (@($raw.Files | Where-Object { $_.State -ceq 'Truncated' -and $_.CapturedBytes -eq 262144 })).Count 10
    $prefix=New-Object byte[] 262144; [Array]::Copy($large,$prefix,262144)
    Assert-Equal $raw.Files[0].ContentBase64 ([Convert]::ToBase64String($prefix))
    Reset-TestRaw
    [IO.File]::WriteAllText((Join-Path $testRun 'owner.json'),('{}'))
    $raw=Get-TestRaw
    Assert-True (-not $raw.Complete)
    Assert-Equal $raw.TotalCapturedBytes 0
    Assert-Equal (@($raw.Files | Where-Object { $_.State -ceq 'Error' -and $null -eq $_.ContentBase64 })).Count 10
    Reset-TestRaw
    $locked=[IO.File]::Open((Join-Path (Join-Path $testRun 'build') 'build-target.stdout.txt'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try { $raw=Get-TestRaw } finally { $locked.Dispose() }
    Assert-Equal $raw.Files[0].State 'Error'
    Assert-Equal $raw.TotalCapturedBytes 63
    Reset-TestRaw
    $raw=& {
        function Get-DiagnosticSha256 { throw ('INERT_HASH_FAILURE_'+('x'*2000)) }
        Get-TestRaw
    }
    Assert-Equal $raw.TotalCapturedBytes 0
    foreach ($record in $raw.Files) { Assert-Equal $record.State 'Error';Assert-Equal $record.Error.Length 512;Assert-True ($null -eq $record.ContentBase64) }

    # Full orchestration uses the real pinned nine-source review from this repo
    # and fake file-only compiler children. No diagnostic or compiler is run.
    $local=Join-Path $testRoot 'local'; [IO.Directory]::CreateDirectory($local) | Out-Null
    $fullNonce='e'*32; $fullPackage=Join-Path $local ('CNG-A750P0-Diagnostic-Package-'+$fullNonce)
    [IO.Directory]::CreateDirectory((Join-Path $fullPackage 'wfp_lab')) | Out-Null
    foreach ($name in @('a750p0_diagnostic_source_review.json')+@(Get-DiagnosticSourceNames)) {
        [IO.File]::Copy((Join-Path $root $name.Replace('/','\')),(Join-Path $fullPackage $name.Replace('/','\')))
    }
    $fullHash=Set-TestPackageIndex $fullPackage
    $system=Join-Path $testRoot 'fake-system'; [IO.Directory]::CreateDirectory((Join-Path $system 'System32')) | Out-Null
    [IO.File]::WriteAllText((Join-Path $system 'System32\ws2_32.dll'),'INERT DLL FIXTURE')
    $toolPath=Join-Path $testRoot 'fake-toolchain.txt';[IO.File]::WriteAllText($toolPath,'INERT TOOLCHAIN FIXTURE')
    $env:LOCALAPPDATA=$local; $env:SystemRoot=$system
    $full=& {
        $script:fakeFullCalls=0
        function Get-DiagnosticGuestFacts { return Get-TestFacts }
        function Get-DiagnosticToolchain {
            return @{ Paths=$toolchain.Paths;Identities=@((Get-DiagnosticFileIdentity $toolPath 'Compiler' 'Toolchain'));Msvc='14.44.35207';WindowsSdk='10.0.26100.0' }
        }
        function New-DiagnosticOwnedDirectory {
            param($Path,$Nonce,$Reference,$PackageHash,$Sid)
            if (Test-Path -LiteralPath $Path) { throw 'DIAGNOSTIC_BUILD_RUN_EXISTS_NO_RETRY' }
            [IO.Directory]::CreateDirectory($Path) | Out-Null
            Write-DiagnosticNewJson (Join-Path $Path 'owner.json') @{ RunNonce=$Nonce;ApprovalReference=$Reference;PackageSha256=$PackageHash;OperationKind='ONE_BUILD_ONLY_NO_TOOL_EXECUTION' }
        }
        function Invoke-DiagnosticChildJob {
            param($Plan,$Cmd,$EnvironmentBlock,$BudgetMs)
            $script:fakeFullCalls++
            foreach ($path in @($Plan.StdoutPath,$Plan.StderrPath,$Plan.ImportsPath)) { [IO.File]::WriteAllBytes($path,[byte[]]@(255,0,65,10)) }
            # Inert bytes with EXE/OBJ fixture filenames; never invoked.
            foreach ($path in @($Plan.ExePath,$Plan.ObjectPath)) { [IO.File]::WriteAllBytes($path,[byte[]]@(1,2,3,4)) }
            if ($Plan.Role -ceq 'Endpoint') { [IO.File]::WriteAllText((Join-Path ([IO.Path]::GetDirectoryName($Plan.CmdPath)) 'winsock-exports.txt'),'INERT EXPORTS') }
            return @{ Started=$true;ProcessId=700+$script:fakeFullCalls;CreationFileTime=125L;ExitCode=0
                TimedOut=$false;ContainmentVerified=$true;PrimaryError=$null;CleanupErrors=@();ResidualProcesses=$null }
        }
        $result=Invoke-DiagnosticGuestBuild $fullPackage $fullNonce $reference $fullHash 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'
        $retry=Invoke-DiagnosticGuestBuild $fullPackage $fullNonce $reference $fullHash 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION'
        @{ Result=$result;Retry=$retry;Calls=$script:fakeFullCalls }
    }
    if (-not $full.Result.Success) { throw ('DIAGNOSTIC_FAKE_ORCHESTRATION_FAILED:'+$full.Result.PrimaryError+':'+($full.Result.CleanupErrors -join ',')) }
    Assert-True $full.Result.Success
    Assert-Equal $full.Calls 3
    Assert-Equal $full.Result.Sources.Count 9
    Assert-Equal $full.Result.Artifacts.Count 10
    Assert-Equal $full.Result.Commands.Count 3
    Assert-True $full.Result.RawTextEvidence.Complete
    Assert-Equal $full.Result.ToolExecutionCount 0
    Assert-Equal $full.Result.EndpointQueryCount 0
    Assert-Equal $full.Result.WfpChangeCount 0
    Assert-Equal $full.Result.WinsockBefore.Sha256 $full.Result.WinsockAfter.Sha256
    Assert-Equal $full.Retry.PrimaryError 'DIAGNOSTIC_BUILD_RUN_EXISTS_NO_RETRY'
    Assert-True (-not $full.Retry.BuildStarted)
    foreach ($artifact in $full.Result.Artifacts) { Assert-True ([IO.File]::Exists($artifact.Path)) }
} finally {
    $env:LOCALAPPDATA=$oldLocal; $env:SystemRoot=$oldSystem
    if ($null -ne $junction -and [IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction) }
    if ([IO.Directory]::Exists($testRoot)) { [IO.Directory]::Delete($testRoot,$true) }
}
Write-Host ('A750P0_DIAGNOSTIC_GUEST_PURE_CASES='+$cases)
Write-Host 'A750P0_DIAGNOSTIC_GUEST_REAL_VM_CONTACTED=False'
Write-Host 'A750P0_DIAGNOSTIC_GUEST_REAL_TOOL_EXECUTION=False'
Write-Host 'A750P0_DIAGNOSTIC_GUEST_PURE_REVIEW_PASSED=True'
