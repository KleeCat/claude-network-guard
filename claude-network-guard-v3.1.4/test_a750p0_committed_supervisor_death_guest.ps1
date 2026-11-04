# Extract definitions only; no real VM, compiler, NativeJob or diagnostic tool.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$driver=Join-Path $root 'wfp_lab\A750P0-COMMITTED-SUPERVISOR-DEATH-V1-GUEST.ps1'
$raw=[IO.File]::ReadAllText($driver,[Text.Encoding]::UTF8)
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tokens,[ref]$errors)
if(@($errors).Count){throw 'CSDV1_TEST_PARSE'}
$definitions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
foreach($definition in $definitions){. ([scriptblock]::Create($definition.Extent.Text))}
$cases=0
function Check {param([bool]$Value);if(-not $Value){throw 'CSDV1_TEST_ASSERT'};$script:cases++}
function Equal {param($Actual,$Expected);if($Actual -cne $Expected){throw ('CSDV1_TEST_MISMATCH:'+[string]$Actual+':'+[string]$Expected)};$script:cases++}
function Reject {param([scriptblock]$Action,[string]$Expected);try{& $Action;throw 'CSDV1_TEST_ACCEPTED'}catch{if($_.Exception.Message -cne $Expected){throw}};$script:cases++}
function Clone($Value){return ($Value|ConvertTo-Json -Depth 20|ConvertFrom-Json)}
function Make-Request {
    $toolRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+('b'*32)+'\build')
    $rows=@();$i=0
    foreach($role in @('Target','NonTarget','Endpoint')){
        $name='CNG-LabProbe-Diagnostic-V2-'+$role+'.exe';if($role -ceq 'Endpoint'){$name='CNG-EndpointSnapshot-Diagnostic-V1.exe'}
        $row=@{Role=$role;Path=Join-Path $toolRoot $name;Bytes=4096;Sha256=([string][char](65+$i))*64}
        if($i -lt 2){$row.AppIdBytes=128;$row.AppIdSha256=([string][char](68+$i))*64};$rows+=@($row);$i++
    }
    return Clone @{Schema='CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_REQUEST_V1';BuildNonce='a'*32;ApprovalReference='codex:continuing-user-approval';Sources=@(Get-CSDV1SourcePins);Bindings=@{Bytes=4096;Sha256='F'*64};Tools=$rows}
}
Equal (Get-CSDV1Sha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
Equal (Limit-CSDV1Error ('a'*600)).Length 512
Assert-CSDV1Arguments 'BuildOnly' ('A'*64) '' '' ''; $cases++
Assert-CSDV1Arguments 'Execute' ('A'*64) ('a'*32) ('B'*64) ('C'*64);$cases++
foreach($mode in @('','buildonly','Run','Both')) {Reject {Assert-CSDV1Arguments $mode ('A'*64) '' '' ''} 'CSDV1_OPERATION_ARGUMENTS'}
Reject {Assert-CSDV1Arguments 'BuildOnly' ('A'*64) ('a'*32) '' ''} 'CSDV1_BUILD_CANNOT_EXECUTE'
Reject {Assert-CSDV1Arguments 'BuildOnly' ('A'*64) '' ('B'*64) ''} 'CSDV1_BUILD_CANNOT_EXECUTE'
foreach($nonce in @(('A'*32),('a'*31),'../path',"a`nb")){Reject {Assert-CSDV1Arguments 'Execute' ('A'*64) $nonce ('B'*64) ('C'*64)} 'CSDV1_EXECUTION_ARGUMENTS'}
foreach($hash in @(('a'*64),('G'*64),('A'*63),'')){Reject {Assert-CSDV1Arguments 'BuildOnly' $hash '' '' ''} 'CSDV1_OPERATION_ARGUMENTS'}
foreach($path in @('\\never-contacted-server\share','D:\temp','C:\temp/file','C:\temp\x:stream','C:\temp\x%var','C:\temp\x&y',"C:\temp\line`nname",'C:\temp\trailing.\x','C:\temp\trailing \x')) {Reject {Assert-CSDV1Path $path} 'CSDV1_LOCAL_PATH'}
Reject {Assert-CSDV1Path 'C:\temp\..\other'} 'CSDV1_LOCAL_PATH'
$sourcePins=@(Get-CSDV1SourcePins)
Equal $sourcePins.Count 18
Check ($sourcePins.Name -cnotcontains 'wfp_lab/CNG-WfpLab-A750P0-Committed-Worker-Exit-V1.cpp')
Check ($sourcePins.Name -ccontains 'a750p0_committed_worker_exit_v1.hpp')
Equal $sourcePins[15].Name 'a750p0_committed_supervisor_death_v1.hpp'
Equal $sourcePins[16].Name 'a750p0_committed_supervisor_death_v1_windows.hpp'
Equal $sourcePins[17].Name 'wfp_lab/CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp'
foreach($pin in $sourcePins) {
    $actual=[IO.File]::ReadAllBytes((Join-Path $root $pin.Name.Replace('/','\')))
    Equal $actual.Length $pin.Bytes;Equal (Get-CSDV1Sha256 $actual) $pin.Sha256
    Check (-not $pin.Name.Contains('_test.'))
}
$valid=Make-Request;Assert-CSDV1RequestValue $valid;$cases++
foreach($change in @(@('Schema','INVALID'),@('BuildNonce',('A'*32)),@('ApprovalReference',"ref`nsecret"))){$v=Clone $valid;$v.($change[0])=$change[1];Reject {Assert-CSDV1RequestValue $v} 'CSDV1_REQUEST_BINDING'}
$v=Clone $valid;$v|Add-Member Extra 'x';Reject {Assert-CSDV1RequestValue $v} 'CSDV1_SHAPE_REQUEST'
$v=Clone $valid;$v.Sources=@($v.Sources|Select-Object -Skip 1);Reject {Assert-CSDV1RequestValue $v} 'CSDV1_SOURCE_SET'
for($i=0;$i -lt @(Get-CSDV1SourcePins).Count;$i++){$v=Clone $valid;$v.Sources[$i].Sha256='0'*64;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_SOURCE_PIN'}
$v=Clone $valid;$v.Sources[0].Bytes=$true;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_SOURCE_PIN'
foreach($bytes in @($true,0,-1,16385,2.5)){$v=Clone $valid;$v.Bindings.Bytes=$bytes;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_BINDINGS_PIN'}
$v=Clone $valid;$v.Bindings.Sha256='a'*64;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_BINDINGS_PIN'
$v=Clone $valid;$v.Tools=@($v.Tools|Select-Object -First 2);Reject {Assert-CSDV1RequestValue $v} 'CSDV1_TOOL_SET'
for($i=0;$i -lt 3;$i++){
    $v=Clone $valid;$v.Tools[$i].Role='Wrong';Reject {Assert-CSDV1RequestValue $v} 'CSDV1_TOOL_PIN'
    foreach($bytes in @($true,0,2097153,2.5)){$v=Clone $valid;$v.Tools[$i].Bytes=$bytes;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_TOOL_PIN'}
    $v=Clone $valid;$v.Tools[$i].Path='C:\Other\file.exe';Reject {Assert-CSDV1RequestValue $v} 'CSDV1_TOOL_PATH'
}
for($i=0;$i -lt 2;$i++){
    foreach($bytes in @($true,0,8194,3,2.5)){$v=Clone $valid;$v.Tools[$i].AppIdBytes=$bytes;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_APPID_PIN'}
    $v=Clone $valid;$v.Tools[$i].AppIdSha256='a'*64;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_APPID_PIN'
}
$v=Clone $valid;$v.Tools[1].Sha256=$v.Tools[0].Sha256;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_DISTINCT_PROBE_IDENTITIES'
$v=Clone $valid;$v.Tools[1].AppIdSha256=$v.Tools[0].AppIdSha256;Reject {Assert-CSDV1RequestValue $v} 'CSDV1_DISTINCT_PROBE_IDENTITIES'
# Failed arguments never query the OS, touch a VM or initialize native code.
$invalid=& {
    function Get-DiagnosticGuestFacts {throw 'UNEXPECTED_OS_QUERY'}
    function Get-CimInstance {throw 'UNEXPECTED_OS_QUERY'}
    function Import-CSDV1BuildLibrary {throw 'UNEXPECTED_LIBRARY'}
    Invoke-CommittedSupervisorDeathV1Guest '' '\\never-contacted-server\share' '' '' '' ''
}
Equal $invalid.PrimaryError 'CSDV1_OPERATION_ARGUMENTS'
Equal $invalid.Classification 'NOT_STARTED'
Check (-not $invalid.ExecutionCommandStarted -and -not $invalid.RequiresExactVmEmergencyOff)
Equal $invalid.RawTextEvidence.Files.Count 4
Check (-not $invalid.RawTextEvidence.Complete)
$toolchain=@{Paths=@{VsDevCmd='C:\Tools\VsDevCmd.bat';Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe'}}
$plan=New-CSDV1BuildPlan 'C:\Owned' $toolchain;$lines=$plan.Lines-join "`n"
foreach($needle in @('/W4 /WX /O2 /MD /EHsc /std:c++17','/DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD /DCNG_ACK_DIAGNOSTIC_V4_BINDINGS','vcvars_ver=14.44.35207','winsdk=10.0.26100.0','/HIGHENTROPYVA /NXCOMPAT','Ws2_32.lib Uuid.lib','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')){Check $lines.Contains($needle)}
Check (-not $lines.Contains('--lab-apply'))
Equal $plan.ExePath 'C:\Owned\build\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe'
# Fabricated PE32+ header rejects malformed format and missing mitigation/entry.
$pe=New-Object byte[] 1024;$pe[0]=77;$pe[1]=90
function Put16([byte[]]$Bytes,[int]$Offset,[uint16]$Value){[BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset)}
function Put32([byte[]]$Bytes,[int]$Offset,[uint32]$Value){[BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset)}
Put32 $pe 60 128;Put32 $pe 128 17744;Put16 $pe 132 34404;Put16 $pe 134 1;Put16 $pe 148 240;Put16 $pe 150 2
Put16 $pe 152 523;Put32 $pe 168 4096;Put16 $pe 220 3;Put16 $pe 222 352
Put32 $pe 400 4096;Put32 $pe 404 4096;Put32 $pe 408 512;Put32 $pe 428 536870912
Assert-CSDV1Pe $pe;$cases++
foreach($mutation in @(@(0,0,'CSDV1_PE_DOS'),@(132,0,'CSDV1_PE_AMD64'),@(222,0,'CSDV1_PE_MITIGATIONS'),@(431,0,'CSDV1_PE_EXECUTABLE_ENTRY'))){$v=$pe.Clone();$v[$mutation[0]]=[byte]$mutation[1];Reject {Assert-CSDV1Pe $v} $mutation[2]}
# Classifications never turn exit 2/3 into production success or hide cleanup.
$base=@{Started=$true;ContainmentVerified=$true;TimedOut=$false;PrimaryError=$null;CleanupErrors=@();ExitCode=3}
Equal (Get-CSDV1ExecutionDisposition $base) 'EXPECTED_SUPERVISOR_DEATH_CLEANUP_SAMPLE'
$v=$base.Clone();$v.ExitCode=2;Equal (Get-CSDV1ExecutionDisposition $v) 'SUPERVISOR_DEATH_CLEANUP_NOT_ESTABLISHED'
$v=$base.Clone();$v.ExitCode=0;Equal (Get-CSDV1ExecutionDisposition $v) 'UNEXPECTED_EXIT_CONTAINED'
$v=$base.Clone();$v.ContainmentVerified=$false;Equal (Get-CSDV1ExecutionDisposition $v) 'CONTAINMENT_UNVERIFIED'
$v=$base.Clone();$v.TimedOut=$true;Equal (Get-CSDV1ExecutionDisposition $v) 'TIMED_OUT_CONTAINED'
$v=$base.Clone();$v.PrimaryError='residual';Equal (Get-CSDV1ExecutionDisposition $v) 'PROCESS_FAILURE_CONTAINED'
$v=$base.Clone();$v.CleanupErrors=@('close failure');Equal (Get-CSDV1ExecutionDisposition $v) 'PROCESS_FAILURE_CONTAINED'
foreach($property in @('Started','TimedOut','ContainmentVerified')) {
    foreach($value in @('false',0,1)) {
        $v=$base.Clone();$v[$property]=$value
        Equal (Get-CSDV1ExecutionDisposition $v) 'CONTAINMENT_UNVERIFIED'
        Reject {ConvertTo-CSDV1CommandResult $v} 'CSDV1_NATIVE_COMMAND_BOOLEAN'
    }
}
Equal (Get-CSDV1ExecutionDisposition $null) 'CONTAINMENT_UNVERIFIED'
# Raw capture keeps exact bytes; Execute independently allows 2MiB per fixed file.
$stage=Join-Path 'C:\CDKTemp' ('CNG-CSDV1-Pure-Fixture-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stage)|Out-Null
try {
    $bytes=New-Object byte[] 400000;for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[byte]($i%256)}
    Write-CSDV1NewBytes (Join-Path $stage 'candidate.stdout.txt') $bytes
    Write-CSDV1NewBytes (Join-Path $stage 'candidate.stderr.txt') (New-Object byte[] 0)
    $captured=Get-CSDV1RawEvidence $stage @('candidate.stdout.txt','candidate.stderr.txt') 1048576 ('A'*64) ('a'*32) $true
    Check $captured.Complete;Equal $captured.TotalCapturedBytes 400000;Equal $captured.TotalLimitBytes 2097152
    Equal $captured.Files[0].CapturedSha256 (Get-CSDV1Sha256 $bytes)
    Equal ([Convert]::FromBase64String($captured.Files[0].ContentBase64)).Length 400000
    Equal $captured.Files[1].CapturedSha256 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
    $truncated=Get-CSDV1RawEvidence $stage @('candidate.stdout.txt') 262144 ('A'*64) ('a'*32) $true
    Check (-not $truncated.Complete);Equal $truncated.Files[0].State 'Truncated';Equal $truncated.Files[0].ObservedBytes 400000
    Equal $truncated.Files[0].CapturedBytes 262144;Check $truncated.Files[0].Truncated
    $large=New-Object byte[] 1200000
    Write-CSDV1NewBytes (Join-Path $stage 'drain.stdout.txt') $large
    $full=Get-CSDV1RawEvidence $stage @('drain.stdout.txt') 2097152 ('A'*64) ('a'*32) $true
    Check $full.Complete;Equal $full.TotalCapturedBytes 1200000
    Equal $full.Files[0].CapturedSha256 (Get-CSDV1Sha256 $large)
    $oldLimit=Get-CSDV1RawEvidence $stage @('drain.stdout.txt') 1048576 ('A'*64) ('a'*32) $true
    Check (-not $oldLimit.Complete);Check $oldLimit.Files[0].Truncated
    $missing=Get-CSDV1RawEvidence $stage @('missing.txt') 1048576 ('A'*64) ('a'*32) $true
    Equal $missing.Files[0].State 'Missing';Check (-not $missing.Complete)
    $notOwned=Get-CSDV1RawEvidence '\\never-contacted-server\share' @('candidate.stdout.txt') 1048576 ('A'*64) ('a'*32) $false
    Equal $notOwned.Files[0].State 'NotObserved'
    try{Write-CSDV1NewBytes (Join-Path $stage 'candidate.stdout.txt') ([byte[]]@(1));throw 'CSDV1_TEST_OVERWRITE_ALLOWED'}catch{if($_.Exception.Message -ceq 'CSDV1_TEST_OVERWRITE_ALLOWED'){throw};$cases++}
} finally {Remove-Item -LiteralPath $stage -Recurse -Force}


# Pure fake streams retain the prefix and independent metadata on short reads,
# growth and I/O errors; no timing-dependent filesystem race is needed.
function Fake-Stream([string]$Kind) {
    $stream=[pscustomobject]@{Kind=$Kind;Position=0;ReadCount=0}
    $stream|Add-Member ScriptProperty Length {if($this.Kind -ceq 'Grow' -and $this.ReadCount -gt 0){return 8L};return 6L}
    $stream|Add-Member ScriptMethod Read {
        param([byte[]]$Buffer,[int]$Offset,[int]$Count)
        if($this.Kind -ceq 'IoError' -and $this.ReadCount -gt 0){throw 'SYNTHETIC_READ_IO_FAILURE'}
        $this.ReadCount++
        if($this.Kind -ceq 'Short' -and $this.ReadCount -gt 1){return 0}
        $amount=[Math]::Min($Count,3)
        for($i=0;$i -lt $amount;$i++){$Buffer[$Offset+$i]=[byte](65+$this.Position+$i)}
        $this.Position+=$amount;return $amount
    }
    return $stream
}
$short=Read-CSDV1BoundedStream (Fake-Stream 'Short') 1048576
Equal $short.Bytes.Length 3;Equal ([Text.Encoding]::ASCII.GetString($short.Bytes)) 'ABC'
Check $short.Partial;Equal $short.Error 'CSDV1_RAW_SHORT_READ';Equal $short.ObservedBytes 6;Equal $short.ObservedBytesAfter 6
$growth=Read-CSDV1BoundedStream (Fake-Stream 'Grow') 1048576
Equal $growth.Bytes.Length 6;Equal ([Text.Encoding]::ASCII.GetString($growth.Bytes)) 'ABCDEF'
Check $growth.Partial;Equal $growth.Error 'CSDV1_RAW_LENGTH_CHANGED';Equal $growth.ObservedBytes 6;Equal $growth.ObservedBytesAfter 8
$io=Read-CSDV1BoundedStream (Fake-Stream 'IoError') 1048576
Equal $io.Bytes.Length 3;Equal ([Text.Encoding]::ASCII.GetString($io.Bytes)) 'ABC';Check $io.Partial;Check $io.Error.Contains('SYNTHETIC_READ_IO_FAILURE')
Reject {Read-CSDV1BoundedStream (Fake-Stream 'Normal') 0} 'CSDV1_RAW_LIMIT'
Reject {Read-CSDV1BoundedStream (Fake-Stream 'Normal') 2097153} 'CSDV1_RAW_LIMIT'

# Run whole operation flows against fabricated files and a fake NativeJob. AST
# extraction cannot execute the imported library's entry body or native type.
$library=Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
$libraryTokens=$null;$libraryErrors=$null
$libraryAst=[Management.Automation.Language.Parser]::ParseFile($library,[ref]$libraryTokens,[ref]$libraryErrors)
if(@($libraryErrors).Count){throw 'CSDV1_TEST_LIBRARY_PARSE'}
foreach($definition in @($libraryAst.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))){. ([scriptblock]::Create($definition.Extent.Text))}
$flowStage=Join-Path 'C:\CDKTemp' ('CNG-CSDV1-Flow-Fixture-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($flowStage)|Out-Null
$savedLocal=$env:LOCALAPPDATA
try {
    $env:LOCALAPPDATA=$flowStage
    $fixtureRequest=Make-Request
    $fixtureRoot=Join-Path $flowStage ('CNG-A750P0-Committed-Supervisor-Death-V1-Package-'+$fixtureRequest.BuildNonce)
    [IO.Directory]::CreateDirectory((Join-Path $fixtureRoot 'wfp_lab'))|Out-Null
    foreach($row in $fixtureRequest.Sources) {
        [IO.File]::Copy((Join-Path $root $row.Name.Replace('/','\')),(Join-Path $fixtureRoot $row.Name.Replace('/','\')))
    }
    $binding=[Text.Encoding]::ASCII.GetBytes('// PURE FIXTURE ONLY')
    $fixtureRequest.Bindings.Bytes=$binding.Length;$fixtureRequest.Bindings.Sha256=Get-CSDV1Sha256 $binding
    Write-CSDV1NewBytes (Join-Path $fixtureRoot 'a750p0_diagnostic_guest_bindings.hpp') $binding
    [IO.File]::Copy($library,(Join-Path $fixtureRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'))
    $wasNativeInitialized=($null -ne ('Cng.DiagnosticPreparation.NativeJob' -as [type]))
    Import-CSDV1BuildLibrary (Join-Path $fixtureRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')
    Equal ($null -ne ('Cng.DiagnosticPreparation.NativeJob' -as [type])) $wasNativeInitialized
    Equal (Get-DiagnosticFileIdentity (Join-Path $fixtureRoot 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')).Sha256 '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568'
    $wrongLibrary=Join-Path $fixtureRoot 'wrong-library.ps1'
    Write-CSDV1NewBytes $wrongLibrary ([Text.Encoding]::ASCII.GetBytes("throw 'NEVER_EXECUTE_THIS'"))
    Reject {Import-CSDV1BuildLibrary $wrongLibrary} 'CSDV1_BUILD_LIBRARY_PIN'
    foreach($row in $fixtureRequest.Tools) {
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($row.Path))|Out-Null
        $content=[Text.Encoding]::ASCII.GetBytes('SYNTHETIC-NONEXECUTABLE-'+$row.Role)
        Write-CSDV1NewBytes $row.Path $content;$row.Bytes=$content.Length;$row.Sha256=Get-CSDV1Sha256 $content
    }
    Assert-CSDV1RequestValue $fixtureRequest;$cases++
    $requestBytes=[Text.Encoding]::UTF8.GetBytes(($fixtureRequest|ConvertTo-Json -Depth 20));$requestHash=Get-CSDV1Sha256 $requestBytes
    Write-CSDV1NewBytes (Join-Path $fixtureRoot 'request.json') $requestBytes
    $fixtureState=@{Mode='Build';Calls=0;Pe=$pe;Raw=([Text.Encoding]::UTF8.GetBytes('diagnostic raw failure evidence'));Exit=2;Contained=$true;Primary=$null;Cleanup=@();Command=$null;MalformedProperty='';MalformedValue=$null;ReturnKind='Normal'}
    $flow=& {
        function Import-CSDV1BuildLibrary {param([string]$Path);if(-not(Test-Path -LiteralPath $Path)){throw 'CSDV1_TEST_LIBRARY_MISSING'}}
        function Get-DiagnosticGuestFacts {
            return @{Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time';Sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}
        }
        function Initialize-DiagnosticNativeJob {throw 'CSDV1_TEST_NATIVE_CALL_FORBIDDEN'}
        function Get-DiagnosticToolchain {
            return @{Identities=@();Paths=@{VsDevCmd='C:\Tools\VsDevCmd.bat';Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe';Cmd='C:\Windows\System32\cmd.exe'}}
        }
        function Invoke-DiagnosticChildJob {
            param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
            $fixtureState.Calls++
            if($BudgetMs -ne 180000){throw 'CSDV1_TEST_BUDGET_CHANGED'}
            if($fixtureState.Mode -ceq 'Build') {
                Write-CSDV1NewBytes $Plan.StdoutPath ([Text.Encoding]::ASCII.GetBytes('synthetic build output'))
                Write-CSDV1NewBytes $Plan.StderrPath (New-Object byte[] 0)
                Write-CSDV1NewBytes $Plan.ExePath $fixtureState.Pe
                Write-CSDV1NewBytes $Plan.ObjectPath ([Text.Encoding]::ASCII.GetBytes('synthetic object only'))
                Write-CSDV1NewBytes $Plan.ImportsPath ([Text.Encoding]::ASCII.GetBytes('synthetic dump only'))
                Write-CSDV1NewBytes $Plan.ExportsPath ([Text.Encoding]::ASCII.GetBytes('synthetic exports only'))
                return @{Started=$true;ProcessId=123;CreationFileTime=456L;ExitCode=0;TimedOut=$false;ContainmentVerified=$true;PrimaryError=$null;CleanupErrors=@();ResidualProcesses=$null}
            }
            $command=[IO.File]::ReadAllText($Plan.CmdPath);$fixtureState.Command=$command
            if(-not $command.Contains('set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"') -or -not $command.Contains('--lab-apply --run-nonce ')){throw 'CSDV1_TEST_CONFIRMATION_COMMAND'}
            if([IO.File]::ReadAllText((Join-Path ([IO.Path]::GetDirectoryName($Plan.CmdPath)) 'confirmation.txt')) -cne "A750 P0 COMMITTED SUPERVISOR DEATH V1 - ISOLATED VM ONLY`r`n"){throw 'CSDV1_TEST_CONFIRMATION_BYTES'}
            Write-CSDV1NewBytes $Plan.StdoutPath $fixtureState.Raw
            Write-CSDV1NewBytes $Plan.StderrPath (New-Object byte[] 0)
            $returned=@{Started=$true;ProcessId=789;CreationFileTime=101112L;ExitCode=$fixtureState.Exit;TimedOut=$false;ContainmentVerified=$fixtureState.Contained;PrimaryError=$fixtureState.Primary;CleanupErrors=$fixtureState.Cleanup;ResidualProcesses=$null}
            if($fixtureState.MalformedProperty){$returned[$fixtureState.MalformedProperty]=$fixtureState.MalformedValue}
            if($fixtureState.ReturnKind -ceq 'Null'){return $null}
            if($fixtureState.ReturnKind -ceq 'Throw'){throw 'CSDV1_SYNTHETIC_NATIVE_RETURN_FAILURE'}
            if($fixtureState.ReturnKind -ceq 'Array'){return @($returned,$returned.Clone())}
            return $returned
        }
        $built=Invoke-CommittedSupervisorDeathV1Guest 'BuildOnly' $fixtureRoot $requestHash '' '' ''
        if($null -ne $built.PrimaryError -or @($built.CleanupErrors).Count){throw ('CSDV1_TEST_BUILD_FLOW:'+($built|ConvertTo-Json -Depth 8))}
        # Inspect the real security descriptor in both supported runtimes.
        $directoryAcl=Get-Acl -LiteralPath $built.EvidenceDirectory
        Check $directoryAcl.AreAccessRulesProtected
        $currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Equal ($directoryAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value) $currentSid
        $rules=@($directoryAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        Equal $rules.Count 2
        foreach($rule in $rules){Check (-not $rule.IsInherited -and $rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -cin @($currentSid,'S-1-5-18') -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl)}
        Equal $fixtureState.Calls 1
        Check $built.BuildOnlyCompleted;Check $built.RawTextEvidence.Complete;Check $built.PostGuestGuardPassed
        Check (-not $built.ExecutionCommandStarted -and -not $built.RequiresExactVmEmergencyOff)
        Equal $built.Classification 'BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW';Equal $built.Artifacts.Count 4
        $buildHash=Get-CSDV1Sha256 ([IO.File]::ReadAllBytes((Join-Path $built.EvidenceDirectory 'result.json')))
        Equal $built.ResultFileIdentity.Sha256 $buildHash
        Equal $built.ResultFileIdentity.Path (Join-Path $built.EvidenceDirectory 'result.json')
        $fileBody=[IO.File]::ReadAllText($built.ResultFileIdentity.Path)|ConvertFrom-Json
        Equal $fileBody.ResultFileIdentity $null
        $exeHash=(@($built.Artifacts|Where-Object {$_.Role -ceq 'Exe'}))[0].Sha256
        $fixtureState.Mode='Execute'
        $executed=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('c'*32) $exeHash $buildHash
        Equal $fixtureState.Calls 2
        Equal $executed.Schema 'CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_OPERATION_RESULT_V1'
        Equal $executed.Mode 'Execute';Equal $executed.BuildNonce $fixtureRequest.BuildNonce;Equal $executed.ExecutionNonce ('c'*32)
        Equal $executed.Classification 'SUPERVISOR_DEATH_CLEANUP_NOT_ESTABLISHED'
        Check $fixtureState.Command.Contains(('set "CNG_COMMITTED_EXIT_EXE_SHA256={0}"' -f $exeHash))
        Check $fixtureState.Command.Contains(('--lab-apply --run-nonce '+('c'*32)))
        Check $fixtureState.Command.Contains(('"{0}" --lab-apply' -f ((Join-Path $built.EvidenceDirectory 'build\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe'))))
        Equal $executed.ExpectedSelfImageSha256 $exeHash
        Equal $executed.RawTextEvidence.PerFileLimitBytes 2097152;Equal $executed.RawTextEvidence.TotalLimitBytes 4194304
        Equal $executed.RawTextEvidence.OperationNonce ('c'*32);Equal $executed.RawTextEvidence.RequestSha256 $requestHash
        foreach($field in @('ProductionAuthorized','WfpAttributionProved','HardDeadlineProved','PersistentNetworkFailClosedProved','ProcessIdentityProved','NormalRunSuccessProved')){Equal $executed[$field] $false}
        Check $executed.ExecutionCommandStarted;Check $executed.RawTextEvidence.Complete
        Check (-not $executed.RequiresExactVmEmergencyOff -and -not $executed.ProductionAuthorized -and -not $executed.AuditPolicyChanged)
        Equal $executed.RawTextEvidence.Files[0].CapturedSha256 (Get-CSDV1Sha256 $fixtureState.Raw)
        Check (Test-Path -LiteralPath (Join-Path $executed.EvidenceDirectory 'result.json'))
        $persisted=[IO.File]::ReadAllText((Join-Path $executed.EvidenceDirectory 'result.json'))|ConvertFrom-Json
        Equal $persisted.RawTextEvidence.Files[0].CapturedSha256 $executed.RawTextEvidence.Files[0].CapturedSha256
        $fixtureState.Exit=3
        $matched=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('d'*32) $exeHash $buildHash
        Equal $matched.Classification 'EXPECTED_SUPERVISOR_DEATH_CLEANUP_SAMPLE';Check (-not $matched.ProductionAuthorized)
        $fixtureState.Contained=$false;$fixtureState.Primary='owned tree exit unverified';$fixtureState.Cleanup=@('native cleanup detail')
        $unverified=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('e'*32) $exeHash $buildHash
        Equal $unverified.PrimaryError 'owned tree exit unverified';Check $unverified.RequiresExactVmEmergencyOff
        Equal $unverified.Classification 'CONTAINMENT_UNVERIFIED';Check $unverified.RawTextEvidence.Complete
        Equal $unverified.CleanupErrors[0] 'NATIVE_JOB:native cleanup detail'
        $fixtureState.Contained=$true;$fixtureState.Primary=$null;$fixtureState.Cleanup=@()
        $testNonce=0
        foreach($property in @('Started','TimedOut','ContainmentVerified')) {
            foreach($value in @('false',0)) {
                $testNonce++;$fixtureState.MalformedProperty=$property;$fixtureState.MalformedValue=$value
                $malformed=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ($testNonce.ToString('x32')) $exeHash $buildHash
                Equal $malformed.PrimaryError 'CSDV1_NATIVE_COMMAND_BOOLEAN';Check $malformed.RequiresExactVmEmergencyOff
                Equal $malformed.Classification 'CONTAINMENT_UNVERIFIED';Equal $malformed.Command $null
                Check $malformed.RawTextEvidence.Complete
                Equal $malformed.RawTextEvidence.Files[0].CapturedSha256 (Get-CSDV1Sha256 $fixtureState.Raw)
            }
        }
        $fixtureState.MalformedProperty='';$fixtureState.MalformedValue=$null
        foreach($kind in @('Null','Throw','Array')) {
            $testNonce++;$fixtureState.ReturnKind=$kind
            $unknown=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ($testNonce.ToString('x32')) $exeHash $buildHash
            Check $unknown.RequiresExactVmEmergencyOff;Equal $unknown.Classification 'CONTAINMENT_UNVERIFIED'
            Check ($null -ne $unknown.PrimaryError -and $unknown.RawTextEvidence.Complete)
            Equal $unknown.RawTextEvidence.Files[0].CapturedSha256 (Get-CSDV1Sha256 $fixtureState.Raw)
        }
        $fixtureState.ReturnKind='Normal'
        $priorCalls=$fixtureState.Calls
        $badBuild=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('f'*32) $exeHash ('0'*64)
        Equal $badBuild.PrimaryError 'CSDV1_BUILD_RESULT_HASH';Equal $fixtureState.Calls $priorCalls
        Check (-not $badBuild.ExecutionCommandStarted -and -not $badBuild.RequiresExactVmEmergencyOff)
        $badExe=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('f'*32) ('0'*64) $buildHash
        Equal $badExe.PrimaryError 'CSDV1_EXECUTABLE_PIN';Equal $fixtureState.Calls $priorCalls
        $repeatBuild=Invoke-CommittedSupervisorDeathV1Guest 'BuildOnly' $fixtureRoot $requestHash '' '' ''
        Check ($null -ne $repeatBuild.PrimaryError);Equal $fixtureState.Calls $priorCalls
        $damaged=Join-Path $built.EvidenceDirectory 'source\a750p0_matrix.hpp'
        [IO.File]::AppendAllText($damaged,'// changed fixture')
        $changedSource=Invoke-CommittedSupervisorDeathV1Guest 'Execute' $fixtureRoot $requestHash ('f'*32) $exeHash $buildHash
        Equal $changedSource.PrimaryError 'CSDV1_COMPILED_SOURCE_CHANGED';Equal $fixtureState.Calls $priorCalls
    }
} finally {$env:LOCALAPPDATA=$savedLocal;Remove-Item -LiteralPath $flowStage -Recurse -Force}

Write-Output ('A750P0_DIAGNOSTIC_CSDV1_GUEST_PURE_CHECKS='+$cases)
Write-Output 'A750P0_DIAGNOSTIC_CSDV1_GUEST_PURE_NO_NATIVE_OR_VM=True'
