# Definitions and constructed files only. No VM, compiler, tool, network or WFP call.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$originalLocal=$env:LOCALAPPDATA
$env:LOCALAPPDATA='C:\Users\TcpTuplePureFixture\AppData\Local'
$driver=Join-Path $root 'wfp_lab\A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($driver,[ref]$tokens,[ref]$errors)
if(@($errors).Count){throw 'TCP_TUPLE_TEST_PARSE'}
foreach($definition in @($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))){. ([scriptblock]::Create($definition.Extent.Text))}
$cases=0
function Check {param([bool]$Value);if(-not $Value){throw ('TCP_TUPLE_TEST_ASSERT:'+((Get-PSCallStack)[1].ScriptLineNumber))};$script:cases++}
function Equal {param($Actual,$Expected);if($Actual -cne $Expected){throw ('TCP_TUPLE_TEST_MISMATCH:'+((Get-PSCallStack)[1].ScriptLineNumber)+':'+[string]$Actual+':'+[string]$Expected)};$script:cases++}
function Reject {param([scriptblock]$Action,[string]$Expected);try{& $Action;throw 'TCP_TUPLE_TEST_ACCEPTED'}catch{if($_.Exception.Message -cne $Expected){throw}};$script:cases++}
function Clone($Value){return ($Value|ConvertTo-Json -Depth 24|ConvertFrom-Json)}
function Source-Rows {
    $rows=@();foreach($name in @(Get-TcpTupleSourceNames)){$bytes=[Text.Encoding]::ASCII.GetBytes('// fabricated '+$name);$rows+=@(@{Name=$name;Bytes=$bytes.Length;Sha256=(Get-TcpTupleSha256 $bytes)})};return $rows
}
function Make-Request {
    param([string]$Operation='BuildOnly')
    $tools=@();$bindings=$null
    if($Operation -cne 'ToolsBuildOnly'){
        $toolRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+('b'*32)+'\build')
        $i=0;foreach($role in @('Target','NonTarget')){
            $tools+=@(@{Role=$role;Path=(Join-Path $toolRoot ('CNG-TcpTupleProbe-Diagnostic-V1-'+$role+'.exe'));Bytes=4096;Sha256=([string][char](65+$i))*64;AppIdBytes=128;AppIdSha256=([string][char](68+$i))*64});$i++
        }
        $header=New-TcpTupleBindingBytes $tools;$bindings=@{Bytes=$header.Length;Sha256=(Get-TcpTupleSha256 $header)}
    }
    return Clone @{Schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_REQUEST_V1';BuildNonce='a'*32;ApprovalReference='codex:continuing-user-approval';Sources=@(Source-Rows);Bindings=$bindings;Tools=$tools}
}
Equal (Get-TcpTupleSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
Equal (Limit-TcpTupleError ('a'*600)).Length 512
foreach($operation in @('ToolsBuildOnly','BuildOnly')){Assert-TcpTupleArguments $operation ('A'*64) '' '' '';$cases++}
Assert-TcpTupleArguments 'Execute' ('A'*64) ('a'*32) ('B'*64) ('C'*64);$cases++
foreach($mode in @('','toolsbuildonly','buildonly','Run','Both')){Reject {Assert-TcpTupleArguments $mode ('A'*64) '' '' ''} 'TcpTuple_OPERATION_ARGUMENTS'}
foreach($mode in @('ToolsBuildOnly','BuildOnly')){
    foreach($position in 0..2){$modeValues=@('','','');$modeValues[$position]='a'*32;Reject {Assert-TcpTupleArguments $mode ('A'*64) $modeValues[0] $modeValues[1] $modeValues[2]} 'TcpTuple_BUILD_CANNOT_EXECUTE'}
}
foreach($nonce in @(('A'*32),('a'*31),'../path',"a`nb")){Reject {Assert-TcpTupleArguments 'Execute' ('A'*64) $nonce ('B'*64) ('C'*64)} 'TcpTuple_EXECUTION_ARGUMENTS'}
foreach($hash in @(('a'*64),('G'*64),('A'*63),'')){Reject {Assert-TcpTupleArguments 'BuildOnly' $hash '' '' ''} 'TcpTuple_OPERATION_ARGUMENTS'}
foreach($path in @('\\never-contacted-server\share','D:\temp','C:\temp/file','C:\temp\x:stream','C:\temp\x%var','C:\temp\x&y',"C:\temp\line`nname",'C:\temp\trailing.\x','C:\temp\trailing \x')){Reject {Assert-TcpTuplePath $path} 'TcpTuple_LOCAL_PATH'}
$valid=Make-Request;Assert-TcpTupleRequestValue $valid 'BuildOnly';$cases++
$toolRequest=Make-Request 'ToolsBuildOnly';Assert-TcpTupleRequestValue $toolRequest 'ToolsBuildOnly';$cases++
Equal @(Get-TcpTupleSourceNames).Count 19
Check (@(Get-TcpTupleSourceNames) -ccontains 'a750p0_tcp_tuple_listener_windows_v1.hpp')
Check (@(Get-TcpTupleSourceNames) -ccontains 'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp')
foreach($change in @(@('Schema','INVALID'),@('BuildNonce',('A'*32)),@('ApprovalReference',"ref`nsecret"))){$v=Clone $valid;$v.($change[0])=$change[1];Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_REQUEST_BINDING'}
foreach($property in @('Schema','BuildNonce','ApprovalReference')){$v=Clone $valid;$v.$property=@($v.$property);Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_REQUEST_BINDING'}
$v=Clone $valid;$v|Add-Member Extra 'x';Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SHAPE_REQUEST'
$v=Clone $valid;$v.Sources=@($v.Sources|Select-Object -Skip 1);Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SOURCE_SET'
for($i=0;$i -lt @(Get-TcpTupleSourceNames).Count;$i++){
    $v=Clone $valid;$v.Sources[$i].Name='../unexpected';Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SOURCE_PIN'
    $v=Clone $valid;$v.Sources[$i].Sha256='g'*64;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SOURCE_PIN'
    $v=Clone $valid;$v.Sources[$i].Bytes=$true;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SOURCE_PIN'
}
foreach($bytes in @($true,0,-1,16385,2.5)){$v=Clone $valid;$v.Bindings.Bytes=$bytes;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_BINDINGS_PIN'}
$v=Clone $valid;$v.Bindings.Sha256='a'*64;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_BINDINGS_PIN'
$v=Clone $valid;$v.Bindings.Sha256='0'*64;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_BINDINGS_CONTENT'
$v=Clone $valid;$v.Tools=@($v.Tools|Select-Object -First 1);Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_TOOL_SET'
for($i=0;$i -lt 2;$i++){
    $v=Clone $valid;$v.Tools[$i].Role='Wrong';Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_TOOL_PIN'
    foreach($bytes in @($true,0,511,2097153,2.5)){$v=Clone $valid;$v.Tools[$i].Bytes=$bytes;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_TOOL_PIN'}
    $v=Clone $valid;$v.Tools[$i].Path='C:\Other\file.exe';Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_TOOL_PATH'
    foreach($bytes in @($true,0,8194,3,2.5)){$v=Clone $valid;$v.Tools[$i].AppIdBytes=$bytes;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_APPID_PIN'}
    $v=Clone $valid;$v.Tools[$i].AppIdSha256='a'*64;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_APPID_PIN'
    $v=Clone $valid;$v.Tools[$i]|Add-Member Extra 'x';Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_SHAPE_TOOL'
}
$v=Clone $valid;$v.Tools[1].Sha256=$v.Tools[0].Sha256;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_DISTINCT_PROBE_IDENTITIES'
$v=Clone $valid;$v.Tools[1].AppIdSha256=$v.Tools[0].AppIdSha256;Reject {Assert-TcpTupleRequestValue $v 'BuildOnly'} 'TcpTuple_DISTINCT_PROBE_IDENTITIES'
$v=Clone $toolRequest;$v.Bindings=$valid.Bindings;Reject {Assert-TcpTupleRequestValue $v 'ToolsBuildOnly'} 'TcpTuple_TOOLS_BUILD_CANNOT_BIND_WRITER'
$v=Clone $toolRequest;$v.Tools=$valid.Tools;Reject {Assert-TcpTupleRequestValue $v 'ToolsBuildOnly'} 'TcpTuple_TOOLS_BUILD_CANNOT_BIND_WRITER'
$invalid=& {
    function Get-DiagnosticGuestFacts {throw 'UNEXPECTED_OS_QUERY'}
    function Import-TcpTupleBuildLibrary {throw 'UNEXPECTED_LIBRARY'}
    Invoke-TcpTupleDiagnosticGuest '' '\\never-contacted-server\share' '' '' '' ''
}
Equal $invalid.PrimaryError 'TcpTuple_OPERATION_ARGUMENTS';Equal $invalid.Classification 'NOT_STARTED'
Check (-not $invalid.ExecutionCommandStarted -and -not $invalid.RequiresExactVmEmergencyOff)
Check (-not $invalid.RawTextEvidence.Complete);Equal $invalid.ToolExecutionCount 0
$unicodeTools=Clone $valid.Tools;$unicodeTools[0].Path=$unicodeTools[0].Path.Replace('TcpTuplePureFixture',([string][char]0x732b));Reject {New-TcpTupleBindingBytes $unicodeTools} 'TcpTuple_BINDINGS_NONASCII'
$toolchain=@{Paths=@{VsDevCmd='C:\Tools\VsDevCmd.bat';Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe'}}
$toolPlan=New-TcpTupleBuildPlan 'C:\Owned' $toolchain 'ToolsBuildOnly';$toolLines=$toolPlan.Lines -join "`n"
$writerPlan=New-TcpTupleBuildPlan 'C:\Owned' $toolchain 'BuildOnly';$writerLines=$writerPlan.Lines -join "`n"
foreach($needle in @('/W4 /WX /O2 /MD /EHsc /permissive- /std:c++17','vcvars_ver=14.44.35207','winsdk=10.0.26100.0','/HIGHENTROPYVA /NXCOMPAT','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')){Check $toolLines.Contains($needle);Check $writerLines.Contains($needle)}
Check $toolLines.Contains('/DCNG_TCP_TUPLE_DIAGNOSTIC_NONTARGET');Check (-not $toolLines.Contains('CNG_ENABLE_LAB_APPLY'))
Check $writerLines.Contains('/DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD /DCNG_ACK_DIAGNOSTIC_V4_BINDINGS')
Check (-not $toolLines.Contains('--lab-apply'));Check (-not $writerLines.Contains('--lab-apply'))
Equal $toolPlan.Artifacts.Count 7;Equal $writerPlan.Artifacts.Count 4
Equal $toolPlan.Artifacts[0].Path 'C:\Owned\build\CNG-TcpTupleProbe-Diagnostic-V1-Target.exe'
Equal $toolPlan.Artifacts[3].Path 'C:\Owned\build\CNG-TcpTupleProbe-Diagnostic-V1-NonTarget.exe'
Equal $writerPlan.Artifacts[0].Path 'C:\Owned\build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe'
# Fabricated PE32+ bytes exercise local shape checks only.
function Put16([byte[]]$Bytes,[int]$Offset,[uint16]$Value){[BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset)}
function Put32([byte[]]$Bytes,[int]$Offset,[uint32]$Value){[BitConverter]::GetBytes($Value).CopyTo($Bytes,$Offset)}
function Fake-Pe([byte]$Marker=1){
    $pe=New-Object byte[] 1024;$pe[0]=77;$pe[1]=90
    Put32 $pe 60 128;Put32 $pe 128 17744;Put16 $pe 132 34404;Put16 $pe 134 1;Put16 $pe 148 240;Put16 $pe 150 2
    Put16 $pe 152 523;Put32 $pe 168 4096;Put16 $pe 220 3;Put16 $pe 222 352
    Put32 $pe 400 4096;Put32 $pe 404 4096;Put32 $pe 408 512;Put32 $pe 428 536870912;$pe[500]=$Marker
    return $pe
}
$pe=Fake-Pe;Assert-TcpTuplePe $pe;$cases++
foreach($mutation in @(@(0,0,'TcpTuple_PE_DOS'),@(132,0,'TcpTuple_PE_AMD64'),@(222,0,'TcpTuple_PE_MITIGATIONS'),@(431,0,'TcpTuple_PE_EXECUTABLE_ENTRY'))){$v=$pe.Clone();$v[$mutation[0]]=[byte]$mutation[1];Reject {Assert-TcpTuplePe $v} $mutation[2]}
$base=@{Started=$true;ContainmentVerified=$true;TimedOut=$false;PrimaryError=$null;CleanupErrors=@();ExitCode=3}
Equal (Get-TcpTupleExecutionDisposition $base) 'BEHAVIOR_MATCHED_INCONCLUSIVE'
foreach($row in @(@('ExitCode',2,'DIAGNOSTIC_FAILED_CONTAINED'),@('ExitCode',0,'UNEXPECTED_EXIT_CONTAINED'),@('ContainmentVerified',$false,'CONTAINMENT_UNVERIFIED'),@('TimedOut',$true,'TIMED_OUT_CONTAINED'),@('PrimaryError','residual','PROCESS_FAILURE_CONTAINED'),@('CleanupErrors',@('close'),'PROCESS_FAILURE_CONTAINED'))){$v=$base.Clone();$v[$row[0]]=$row[1];Equal (Get-TcpTupleExecutionDisposition $v) $row[2]}
$stage=Join-Path 'C:\CDKTemp' ('CNG-TcpTuple-Guest-Pure-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stage)|Out-Null
$savedLocal=$originalLocal
try {
    $bytes=New-Object byte[] 1200000;for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[byte]($i%256)}
    Write-TcpTupleNewBytes (Join-Path $stage 'candidate.stdout.txt') $bytes
    Write-TcpTupleNewBytes (Join-Path $stage 'candidate.stderr.txt') (New-Object byte[] 0)
    $captured=Get-TcpTupleRawEvidence $stage @('candidate.stdout.txt','candidate.stderr.txt') 2097152 ('A'*64) ('a'*32) $true
    Check $captured.Complete;Equal $captured.TotalLimitBytes 4194304;Equal $captured.TotalCapturedBytes 1200000
    Equal $captured.Files[0].CapturedSha256 (Get-TcpTupleSha256 $bytes);Equal ([Convert]::FromBase64String($captured.Files[0].ContentBase64)).Length 1200000
    Equal $captured.Files[1].CapturedSha256 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
    $truncated=Get-TcpTupleRawEvidence $stage @('candidate.stdout.txt') 262144 ('A'*64) ('a'*32) $true
    Check (-not $truncated.Complete);Equal $truncated.Files[0].State 'Truncated';Equal $truncated.Files[0].ObservedBytes 1200000;Equal $truncated.Files[0].CapturedBytes 262144
    $missing=Get-TcpTupleRawEvidence $stage @('missing.txt') 2097152 ('A'*64) ('a'*32) $true
    Equal $missing.Files[0].State 'Missing';Check (-not $missing.Complete)
    $notOwned=Get-TcpTupleRawEvidence '\\never-contacted-server\share' @('candidate.stdout.txt') 2097152 ('A'*64) ('a'*32) $false
    Equal $notOwned.Files[0].State 'NotObserved';Check (-not $notOwned.Complete)
    try{Write-TcpTupleNewBytes (Join-Path $stage 'candidate.stdout.txt') ([byte[]]@(1));throw 'TCP_TUPLE_TEST_OVERWRITE_ALLOWED'}catch{if($_.Exception.Message -ceq 'TCP_TUPLE_TEST_OVERWRITE_ALLOWED'){throw};$cases++}
    # The aggregate envelope has an explicit 4MiB cap even with more files.
    foreach($name in @('one.txt','two.txt','three.txt')){Write-TcpTupleNewBytes (Join-Path $stage $name) (New-Object byte[] 2097152)}
    $bounded=Get-TcpTupleRawEvidence $stage @('one.txt','two.txt','three.txt') 2097152 ('A'*64) ('a'*32) $true
    Equal $bounded.TotalLimitBytes 4194304;Equal $bounded.TotalCapturedBytes 4194304
    Check (-not $bounded.Complete);Equal $bounded.Files[2].State 'Truncated';Equal $bounded.Files[2].CapturedBytes 0
    # Import only audited function definitions. Its bottom-level entry is absent.
    $library=Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
    $libraryCopy=Join-Path $stage 'library.ps1';[IO.File]::Copy($library,$libraryCopy)
    Import-TcpTupleBuildLibrary $libraryCopy;$cases++
    # Pinning and file integrity are real; all Guest facts, AppID and child work are fabricated.
    function Import-TcpTupleBuildLibrary {param([string]$Path)}
    function Get-DiagnosticGuestFacts {return @{Manufacturer='Microsoft Corporation';Model='Virtual Machine';ComputerName='DESKTOP-PKUS0NG';Build='26300';PhysicalNICs=0;IsAdministrator=$true;TimeZone='China Standard Time';Sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;Utc=[DateTime]::UtcNow.ToString('o')}}
    function Get-DiagnosticToolchain {return @{Identities=@();Paths=@{VsDevCmd='C:\Tools\VsDevCmd.bat';Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe';Cmd='C:\Windows\System32\cmd.exe'}}}
    function Get-TcpTupleAppId {
        param([string]$Path)
        $raw=[Text.Encoding]::Unicode.GetBytes($Path.ToLowerInvariant()+[char]0)
        return @{Bytes=$raw.Length;ApiStatus=0;Sha256=(Get-TcpTupleSha256 $raw);Hex=[BitConverter]::ToString($raw).Replace('-','');ContentBase64=[Convert]::ToBase64String($raw)}
    }
    $script:scenario='Success';$script:nativeCalls=0;$script:lastExecutionText=''
    function Invoke-DiagnosticChildJob {
        param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
        $script:nativeCalls++;Check ($BudgetMs -eq 180000)
        Write-TcpTupleNewBytes $Plan.StdoutPath ([Text.Encoding]::ASCII.GetBytes('RAW_DIAGNOSTIC_TRANSCRIPT'))
        Write-TcpTupleNewBytes $Plan.StderrPath (New-Object byte[] 0)
        if($script:scenario -ceq 'ThrowAfterCapture'){throw 'SYNTHETIC_NATIVE_THROW_AFTER_CAPTURE'}
        if($Plan.ContainsKey('Artifacts')){
            foreach($artifact in $Plan.Artifacts){
                $content=[Text.Encoding]::ASCII.GetBytes('SYNTHETIC_OBJECT_OR_TEXT')
                if($artifact.Role -ceq 'Exe' -or $artifact.Role -clike '*Exe'){$marker=1;if($artifact.Role -ceq 'NonTargetExe'){$marker=2};$content=Fake-Pe $marker}
                Write-TcpTupleNewBytes $artifact.Path $content
            }
        }else{$script:lastExecutionText=[IO.File]::ReadAllText($Plan.CmdPath)}
        $exit=0;if(-not $Plan.ContainsKey('Artifacts')){$exit=3;if($script:scenario -ceq 'Execute2'){$exit=2}}
        return @{Started=$true;ProcessId=1234;CreationFileTime=987654321L;ExitCode=$exit;TimedOut=($script:scenario -ceq 'TimedOut');ContainmentVerified=($script:scenario -cne 'Uncontained');PrimaryError=$null;CleanupErrors=@();ResidualProcesses=$null}
    }
    function Make-Package {
        param($Request,[string]$Operation)
        $package=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Package-'+$Request.BuildNonce)
        [IO.Directory]::CreateDirectory((Join-Path $package 'wfp_lab'))|Out-Null
        foreach($row in $Request.Sources){Write-TcpTupleNewBytes (Join-Path $package $row.Name.Replace('/','\')) ([Text.Encoding]::ASCII.GetBytes('// fabricated '+$row.Name))}
        [IO.File]::Copy($driver,(Join-Path $package 'A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1'))
        [IO.File]::Copy($library,(Join-Path $package 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'))
        if($Operation -cne 'ToolsBuildOnly'){Write-TcpTupleNewBytes (Join-Path $package 'a750p0_diagnostic_guest_bindings.hpp') (New-TcpTupleBindingBytes $Request.Tools)}
        $raw=(New-Object Text.UTF8Encoding($false)).GetBytes(($Request|ConvertTo-Json -Depth 24)+"`n")
        Write-TcpTupleNewBytes (Join-Path $package 'request.json') $raw
        return @{Root=$package;Hash=(Get-TcpTupleSha256 $raw)}
    }
    $env:LOCALAPPDATA=Join-Path $stage 'profile';[IO.Directory]::CreateDirectory($env:LOCALAPPDATA)|Out-Null
    $tr=Make-Request 'ToolsBuildOnly';$tr.BuildNonce=[guid]::NewGuid().ToString('N');$tp=Make-Package $tr 'ToolsBuildOnly'
    $tools=Invoke-TcpTupleDiagnosticGuest 'ToolsBuildOnly' $tp.Root $tp.Hash '' '' ''
    Equal $tools.PrimaryError $null;Equal $tools.CleanupErrors.Count 0;Check $tools.ToolsBuildOnlyCompleted;Check (-not $tools.BuildOnlyCompleted)
    Check $tools.PostGuestGuardPassed;Equal $tools.Classification 'TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW'
    Equal $tools.Artifacts.Count 7;Equal $tools.AppIdQueries.Count 2;Equal $tools.ToolBindings.Count 2
    Equal $tools.GeneratedBindings.Sha256 (Get-TcpTupleSha256 ([Convert]::FromBase64String($tools.GeneratedBindings.ContentBase64)))
    Check $tools.RawTextEvidence.Complete;Equal $tools.RawTextEvidence.Files.Count 5
    Equal $tools.ToolExecutionCount 0;Check (-not $tools.ExecutionCommandStarted);Check (-not $tools.RequiresExactVmEmergencyOff)
    Check ($null -ne $tools.ResultFileIdentity);Equal $script:nativeCalls 1
    foreach($q in $tools.AppIdQueries){Equal $q.Hex ([BitConverter]::ToString([Convert]::FromBase64String($q.ContentBase64)).Replace('-',''));Equal $q.Sha256 (Get-TcpTupleSha256 ([Convert]::FromBase64String($q.ContentBase64)))}
    $br=Make-Request;$br.BuildNonce=[guid]::NewGuid().ToString('N');$br.Tools=@($tools.ToolBindings)
    $header=New-TcpTupleBindingBytes $br.Tools;$br.Bindings=[pscustomobject]@{Bytes=$header.Length;Sha256=(Get-TcpTupleSha256 $header)}
    $bp=Make-Package $br 'BuildOnly'
    $built=Invoke-TcpTupleDiagnosticGuest 'BuildOnly' $bp.Root $bp.Hash '' '' ''
    Equal $built.PrimaryError $null;Equal $built.CleanupErrors.Count 0;Check $built.BuildOnlyCompleted;Check (-not $built.ToolsBuildOnlyCompleted)
    Equal $built.Classification 'BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW';Check $built.RawTextEvidence.Complete
    Equal $built.Artifacts.Count 4;Equal $built.AppIdQueries.Count 2;Equal $script:nativeCalls 2
    Equal $built.ToolPreparationNonce $tr.BuildNonce
    Check ($null -ne $built.ToolPreparationResultIdentity)
    Equal $built.Sources.Count 19
    $priorRaw=Clone $built.RawTextEvidence
    Assert-TcpTuplePriorRaw $priorRaw $bp.Hash $br.BuildNonce 'BuildOnly';$cases++
    foreach($mutation in 0..9){
        $changed=Clone $priorRaw
        switch($mutation){
            0{$changed.Complete=$false} 1{$changed.OperationNonce='0'*32}
            2{$changed.Files[0].CapturedSha256='0'*64} 3{$changed.Files[0].CapturedBytes++}
            4{$changed.Files[0].ContentBase64+=' '} 5{$changed.Files[0].Partial=$true}
            6{$changed.TotalCapturedBytes++} 7{$changed.Files[0].ObservedBytesAfter++}
            8{$changed.Files=@($changed.Files|Select-Object -Skip 1)} 9{$changed.Files[0]|Add-Member Extra 'x'}
        }
        Reject {Assert-TcpTuplePriorRaw $changed $bp.Hash $br.BuildNonce 'BuildOnly'} 'TcpTuple_PRIOR_RAW'
    }
    $toolsResultPath=$tools.ResultFileIdentity.Path;$toolsResultRaw=[IO.File]::ReadAllBytes($toolsResultPath)
    try{
        foreach($mutation in 0..6){
            $changed=([Text.Encoding]::UTF8.GetString($toolsResultRaw)|ConvertFrom-Json);$expected='TcpTuple_TOOL_PREPARATION_REJECTED'
            switch($mutation){
                0{$changed.RawTextEvidence.Complete=$false} 1{$changed.Command.ContainmentVerified=$false}
                2{$changed.BuildNonce='0'*32} 3{$changed.Sources[0].Sha256='0'*64;$expected='TcpTuple_TOOL_PREPARATION_SOURCES'}
                4{$changed.ToolBindings[0].Sha256='0'*64;$expected='TcpTuple_TOOL_PREPARATION_BINDINGS'}
                5{$changed.GeneratedBindings.Sha256='0'*64;$expected='TcpTuple_TOOL_PREPARATION_HEADER'}
                6{$changed.RawTextEvidence.Files[0].CapturedSha256='0'*64;$expected='TcpTuple_PRIOR_RAW'}
            }
            [IO.File]::WriteAllText($toolsResultPath,($changed|ConvertTo-Json -Depth 24),(New-Object Text.UTF8Encoding($false)))
            $probePins=New-Object 'Collections.Generic.List[object]'
            try{Reject {Assert-TcpTupleToolPreparation $br $probePins} $expected}finally{foreach($pin in $probePins){$pin.Dispose()}}
        }
    }finally{[IO.File]::WriteAllBytes($toolsResultPath,$toolsResultRaw)}
    $exe=@($built.Artifacts|Where-Object {$_.Role -ceq 'Exe'})[0]
    foreach($scenario in @('Success','Execute2','ThrowAfterCapture','Uncontained','TimedOut')){
        $script:scenario=$scenario;$execNonce=[guid]::NewGuid().ToString('N')
        $executed=Invoke-TcpTupleDiagnosticGuest 'Execute' $bp.Root $bp.Hash $execNonce $exe.Sha256 $built.ResultFileIdentity.Sha256
        Check ($null -eq $executed.ToolExecutionCount)
        Check $executed.RawTextEvidence.Complete;Equal $executed.RawTextEvidence.Files.Count 2
        Equal ([Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($executed.RawTextEvidence.Files[0].ContentBase64))) 'RAW_DIAGNOSTIC_TRANSCRIPT'
        Equal $executed.RawTextEvidence.TotalLimitBytes 4194304;Check $executed.PostGuestGuardPassed
        Check (-not $executed.ProductionAuthorized -and -not $executed.WfpAttributionProved -and -not $executed.HardDeadlineProved -and -not $executed.AuditPolicyChanged)
        if($scenario -ceq 'Success'){Equal $executed.Classification 'BEHAVIOR_MATCHED_INCONCLUSIVE';Equal $executed.PrimaryError $null;Check $executed.ExecutionCommandStarted;Check (-not $executed.RequiresExactVmEmergencyOff);Check $script:lastExecutionText.Contains(('--lab-apply --run-nonce '+$execNonce))}
        elseif($scenario -ceq 'Execute2'){Equal $executed.Classification 'DIAGNOSTIC_FAILED_CONTAINED';Equal $executed.PrimaryError $null;Check $executed.ExecutionCommandStarted}
        elseif($scenario -ceq 'ThrowAfterCapture'){Equal $executed.Classification 'CONTAINMENT_UNVERIFIED';Check $executed.RequiresExactVmEmergencyOff;Equal $executed.PrimaryError 'SYNTHETIC_NATIVE_THROW_AFTER_CAPTURE'}
        elseif($scenario -ceq 'Uncontained'){Equal $executed.Classification 'CONTAINMENT_UNVERIFIED';Check $executed.RequiresExactVmEmergencyOff}
        else{Equal $executed.Classification 'TIMED_OUT_CONTAINED';Check (-not $executed.RequiresExactVmEmergencyOff)}
        Check ($null -ne $executed.ResultFileIdentity)
    }
    # A bad prior hash is refused before the fake child; no new execution output exists.
    $calls=$script:nativeCalls;$wrong=Invoke-TcpTupleDiagnosticGuest 'Execute' $bp.Root $bp.Hash ([guid]::NewGuid().ToString('N')) $exe.Sha256 ('0'*64)
    Equal $wrong.PrimaryError 'TcpTuple_BUILD_RESULT_HASH';Equal $script:nativeCalls $calls;Check (-not $wrong.ExecutionCommandStarted)
    Check ($null -eq $wrong.ToolExecutionCount)
    # Exact package closure rejects an extra source before even fabricated facts.
    Write-TcpTupleNewBytes (Join-Path $tp.Root 'extra.txt') ([byte[]]@(1))
    $badPackage=Invoke-TcpTupleDiagnosticGuest 'ToolsBuildOnly' $tp.Root $tp.Hash '' '' ''
    Equal $badPackage.PrimaryError 'TcpTuple_PACKAGE_FILE_SET';Equal $script:nativeCalls $calls
} finally {
    $env:LOCALAPPDATA=$savedLocal
    Remove-Item -LiteralPath $stage -Recurse -Force
}
Write-Host ('TCP_TUPLE_GUEST_PURE_CHECKS='+$cases)
Write-Host 'TCP_TUPLE_GUEST_PURE_VM_ACCESS=False'
Write-Host 'TCP_TUPLE_GUEST_PURE_NATIVE_JOB_EXECUTED=False'
Write-Host 'TCP_TUPLE_GUEST_PURE_APPID_API_EXECUTED=False'
