# Pure AST, mock callbacks and isolated temporary file capture only.
# No NativeJob initialization, compiler, VM, Winsock, WFP or audit API dispatch.
[CmdletBinding()]
param([string]$FixtureRoot='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$driver=Join-Path $root 'wfp_lab\A750P0-UDP-TAIL-DIAGNOSTIC-V1-GUEST.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($driver,[ref]$tokens,[ref]$errors)
if(@($errors).Count){throw 'UDP_TAIL_TEST_PARSE'}
$definitions=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]})
foreach($node in $definitions){. ([scriptblock]::Create($node.Extent.Text))}
$cases=0
function Check {param([bool]$Value);if(-not $Value){throw 'UDP_TAIL_TEST_ASSERT'};$script:cases++}
function Equal {param($Actual,$Expected);if($Actual -cne $Expected){throw ('UDP_TAIL_TEST_MISMATCH:'+ [string]$Actual+':'+[string]$Expected)};$script:cases++}
function Reject {param([scriptblock]$Action,[string]$Expected);try{& $Action;throw 'UDP_TAIL_TEST_ACCEPTED'}catch{if($_.Exception.Message -cne $Expected){throw}};$script:cases++}
function Clone {param($Value);return $Value|ConvertTo-Json -Depth 24|ConvertFrom-Json}
function Initialize-DiagnosticNativeJob {throw 'UNEXPECTED_NATIVE_INITIALIZATION'}
function Initialize-AppIdNative {throw 'UNEXPECTED_APPID_INITIALIZATION'}
function Get-CimInstance {throw 'UNEXPECTED_GUEST_QUERY'}
function Get-NetAdapter {throw 'UNEXPECTED_NETWORK_QUERY'}
Equal @(& $driver).Count 0
Equal (Get-UdpTailSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
Equal (Limit-UdpTailError (('x'*600))).Length 512
foreach($mode in @('ToolsBuildOnly','BuildOnly')){Assert-UdpTailArguments $mode (('A'*64)) '' '' '';$cases++}
Assert-UdpTailArguments Execute (('A'*64)) (('a'*32)) (('B'*64)) (('C'*64));$cases++
foreach($mode in @('','execute','Both','Run','toolsbuildonly')){Reject {Assert-UdpTailArguments $mode (('A'*64)) '' '' ''} 'UDP_TAIL_OPERATION_ARGUMENTS'}
foreach($hash in @('',('a'*64),('A'*63),('G'*64))){Reject {Assert-UdpTailArguments BuildOnly $hash '' '' ''} 'UDP_TAIL_OPERATION_ARGUMENTS'}
foreach($v in @(('a'*31),('A'*32),'../path',"a`nb")){Reject {Assert-UdpTailArguments Execute (('A'*64)) $v (('B'*64)) (('C'*64))} 'UDP_TAIL_EXECUTION_ARGUMENTS'}
Reject {Assert-UdpTailArguments BuildOnly (('A'*64)) (('a'*32)) '' ''} 'UDP_TAIL_BUILD_CANNOT_EXECUTE'
foreach($path in @('\\never-contacted\share','D:\Test','C:\Test/file','C:\Test\name:stream','C:\Test\CON','C:\Test\aux.txt','C:\Test\NUL','C:\Test\COM1','C:\Test\Lpt9.txt','C:\Test\..\other','C:\Test\trailing.','C:\Test\space name','C:\Test\dot.\x',"C:\Test\line`nname",'C:\Test\x%var','C:\Test\x&y','C:\Test\x|y','C:\Test\x^y','C:\Test\x!y','C:\Test\x\')){Reject {Assert-UdpTailPath $path} 'UDP_TAIL_LOCAL_PATH'}
Equal (Assert-UdpTailPath 'C:\CNG-Pure-Nonexistent\stage_1') 'C:\CNG-Pure-Nonexistent\stage_1'
function Make-Request {
    $sources=@();foreach($name in @(Get-UdpTailSourceNames)){$sources+=@(@{Name=$name;Bytes=100;Sha256=('A'*64)})}
    return Clone @{Schema='CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_REQUEST_V1';BuildNonce=('a'*32);ApprovalReference='codex:continuing-user-approval';Sources=$sources;V4Package=$null;ToolsReceipt=$null}
}
$request=Make-Request;Assert-UdpTailRequest $request ToolsBuildOnly;$cases++
foreach($key in @('Schema','BuildNonce','ApprovalReference')){
    $r=Clone $request;$r.$key="INVALID`n";Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_REQUEST_BINDING'
}
$r=Clone $request;$r|Add-Member Extra 'x';Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_SHAPE_REQUEST'
$r=Clone $request;$r.Sources=@($r.Sources|Select-Object -First 6);Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_SOURCE_SET'
for($i=0;$i -lt 7;$i++){$r=Clone $request;$r.Sources[$i].Name='Wrong';Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_SOURCE_PIN'}
foreach($v in @($true,0,-1,524289,1.5)){$r=Clone $request;$r.Sources[0].Bytes=$v;Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_SOURCE_PIN'}
$r=Clone $request;$r.V4Package=@{};Reject {Assert-UdpTailRequest $r ToolsBuildOnly} 'UDP_TAIL_TOOLS_BUILD_CANNOT_EXECUTE'
$invalid=Invoke-UdpTailGuest '' '\\never-contacted\share' ''
Equal $invalid.PrimaryError 'UDP_TAIL_OPERATION_ARGUMENTS'
Equal $invalid.Classification 'NOT_STARTED'
Check (-not $invalid.RequiresExactVmEmergencyOff -and -not $invalid.ExecutionCommandStarted -and -not $invalid.TailRawCaptureComplete)
$invalidExec=Invoke-UdpTailGuest Execute '\\never-contacted\share' (('A'*64)) '' '' ''
Equal $invalidExec.PrimaryError 'UDP_TAIL_EXECUTION_ARGUMENTS'
Check (-not $invalidExec.TailRawEvidence.ReadAttempted)
Check ($invalidExec.NeedsOfflineReview -and -not $invalidExec.TailCaptureComplete -and -not $invalidExec.StrictVerdictChanged -and $null -eq $invalidExec.ToolExecutionCount)
# Interpose only filesystem path checks for UNC fixtures and this host's profile;
# product path validation above was tested directly, without mutation of env.
$originalPath=(Get-Command Assert-UdpTailPath -CommandType Function).ScriptBlock
function Assert-UdpTailPath {
    param([string]$Path)
    if($FixtureRoot -and ($Path -ceq $FixtureRoot -or $Path.StartsWith($FixtureRoot+'\',[StringComparison]::Ordinal))){return $Path}
    if($Path -ceq (Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-V4-GUEST.ps1')){return $Path}
    if($Path -ceq (Join-Path $env:LOCALAPPDATA ('CNG-A750P0-UdpTail-Diagnostic-V1-Execution-'+(('a'*32))+'\tail'))){return $Path}
    return & $originalPath $Path
}
# Importing fixed functions does not execute the frozen old top-level invocation.
Import-UdpTailPinnedFunctions (Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-V4-GUEST.ps1') 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643' @('Read-V4BoundedStream','Limit-V4Error')
Check ($null -ne (Get-Command Read-V4BoundedStream -CommandType Function))
Reject {Import-UdpTailPinnedFunctions (Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-V4-GUEST.ps1') (('0'*64)) @('Read-V4BoundedStream')} 'UDP_TAIL_LIBRARY_PIN'
Reject {Import-UdpTailPinnedFunctions (Join-Path $root 'wfp_lab\A750P0-DIAGNOSTIC-V4-GUEST.ps1') 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643' @('Nonexistent')} 'UDP_TAIL_LIBRARY_FUNCTION_SET'
$nul=[string][char]0
$base='PATH=C:\Windows\System32;C:\Windows'+$nul+'SystemRoot=C:\Windows'+$nul+'TEMP=C:\Temp'+$nul+$nul
function New-DiagnosticChildEnvironment {return $base}
$tail=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-UdpTail-Diagnostic-V1-Execution-'+(('a'*32))+'\tail')
$extended=Add-UdpTailEnvironment $base $tail (('a'*32))
$expected=@(('CNG_UDP_TAIL_NONCE='+('a'*32)),('CNG_UDP_TAIL_STAGE='+$tail),'PATH=C:\Windows\System32;C:\Windows','SystemRoot=C:\Windows','TEMP=C:\Temp')
Equal $extended (($expected -join $nul)+$nul+$nul)
Equal ([regex]::Matches($extended,'CNG_UDP_TAIL_')).Count 2
Equal (Get-UdpTailEnvironmentPairs $base).Count 3
foreach($entry in $base.Substring(0,$base.Length-2).Split([char]0)){Check $extended.Contains($entry+$nul)}
foreach($bad in @($base.Substring(0,$base.Length-1),($base+$nul),($base.Replace('PATH=','path=')),($base.Replace('TEMP=','UNKNOWN=')),($base.Replace('TEMP=','CNG_UDP_TAIL_NONCE=')),($base.Replace('TEMP=C:\Temp','TEMP=')),($base.Replace('TEMP=C:\Temp',"TEMP=C:\Temp`nsecret")),($base.Replace('TEMP=C:\Temp','TEMP')),($base.Replace('TEMP=C:\Temp','SystemRoot=duplicate')))){
    try{Add-UdpTailEnvironment $bad $tail (('a'*32))|Out-Null;throw 'UDP_TAIL_TEST_ACCEPTED'}catch{Check ($_.Exception.Message -like 'UDP_TAIL_ENV_*')}
}
Reject {Add-UdpTailEnvironment ($base.Replace('TEMP=C:\Temp','TEMP=C:\Other')) $tail (('a'*32))} 'UDP_TAIL_ENV_ORIGINAL_VALUE'
Reject {Add-UdpTailEnvironment ($base.Replace('TEMP=C:\Temp'+$nul,'')) $tail (('a'*32))} 'UDP_TAIL_ENV_ORIGINAL_SET'
Reject {Add-UdpTailEnvironment $base $tail (('A'*32))} 'UDP_TAIL_ENV_BINDING'
Reject {Add-UdpTailEnvironment $base 'C:\Other\tail' (('a'*32))} 'UDP_TAIL_ENV_BINDING'
# Tools build commands reference only new adapter and frozen endpoint; no execution.
$tc=@{Paths=@{Compiler='C:\Tools\cl.exe';Linker='C:\Tools\link.exe';Dumpbin='C:\Tools\dumpbin.exe';VsDevCmd='C:\Tools\VsDevCmd.bat'}}
$plan=New-UdpTailToolsPlan 'C:\Fresh' $tc;$lines=$plan.Lines -join "`n"
Equal $plan.Artifacts.Count 10
foreach($needle in @('CNG-LabProbe-UdpTail-Diagnostic-V1.cpp','CNG-EndpointSnapshot-Diagnostic-V1.cpp','/DCNG_DIAGNOSTIC_TARGET','/DCNG_DIAGNOSTIC_NONTARGET','/W4 /WX /O2 /MD /EHsc /std:c++17','vcvars_ver=14.44.35207','winsdk=10.0.26100.0','/HIGHENTROPYVA /NXCOMPAT','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')){Check $lines.Contains($needle)}
Check (-not $lines.Contains('--lab-apply') -and -not $lines.Contains('CNG-LabProbe-Diagnostic-V2.cpp'))
# Native publication linkage is exclusive to the two new Probe roles.
$nativeLinks=@($plan.Lines|Where-Object {$_ -cmatch 'ntdll\.lib'})
Equal $nativeLinks.Count 2
foreach($role in @('Target','NonTarget')){
    $roleLink=@($nativeLinks|Where-Object {$_.Contains('CNG-LabProbe-Diagnostic-V2-'+$role+'.obj')})
    Equal $roleLink.Count 1
    Check $roleLink[0].EndsWith('Ws2_32.lib ntdll.lib')
}
Check (-not (@($plan.Lines|Where-Object {$_.Contains('CNG-EndpointSnapshot-Diagnostic-V1.obj')}) -join "`n").Contains('ntdll.lib'))
Equal $plan.Artifacts[0].Role 'TargetExe';Equal $plan.Artifacts[8].Role 'EndpointImports'
Equal $plan.Artifacts[8].Path 'C:\Fresh\build\endpoint-imports.txt'
$tools=@();for($i=0;$i -lt 3;$i++){
    $role=@('Target','NonTarget','Endpoint')[$i];$t=@{Role=$role;Path=('C:\Fresh\build\'+$role+'.exe');Sha256=([string][char](65+$i))*64;Bytes=4096}
    if($i -lt 2){$t.AppIdBytes=128;$t.AppIdSha256=([string][char](68+$i))*64};$tools+=@($t)
}
$binding=New-UdpTailBindingBytes $tools;$bindingText=[Text.Encoding]::ASCII.GetString($binding)
Check ($bindingText.Contains('UDP tail diagnostic V1') -and $bindingText.Contains('kTargetAppIdBytes=128;'))
Check ($bindingText.EndsWith("`r`n") -and -not $bindingText.Replace("`r`n",'').Contains("`n"))
$t=Clone $tools;$t[0].AppIdBytes=3;Reject {New-UdpTailBindingBytes $t} 'UDP_TAIL_BINDINGS_VALUES'
# Strict plan, exact bytes and a single frozen child dispatch.
$nonce=('a'*32);$buildNonce=('b'*32)
$execution=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Execution-'+$nonce)
$context=@{Operation='Execute';Nonce=$nonce;BuildNonce=$buildNonce;TailDirectory=$tail;Attempted=$false;Child=$null}
$nativePlan=@{CmdPath=Join-Path $execution 'execute.cmd';StdoutPath=Join-Path $execution 'candidate.stdout.txt';StderrPath=Join-Path $execution 'candidate.stderr.txt'}
$cmd=Join-Path $env:SystemRoot 'System32\cmd.exe';$confirmation=Join-Path $execution 'confirmation.txt'
$exe=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Build-'+$buildNonce+'\build\CNG-A750P0-Diagnostic-V4.exe')
$commandText=(@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply <"{1}"' -f $exe,$confirmation),'exit /b %ERRORLEVEL%') -join "`r`n")+"`r`n"
$confirmationText="A750 P0 DIAGNOSTIC V4 - ISOLATED VM ONLY`r`n"
function Read-UdpTailPlanBytes {param([string]$Path);if($Path -ceq $confirmation){return $confirmationText};return $commandText}
Assert-UdpTailNativePlan $nativePlan $cmd 180000 $context;$cases++
Reject {Assert-UdpTailNativePlan $nativePlan $cmd 179999 $context} 'UDP_TAIL_FIXED_NATIVE_RUN'
Reject {Assert-UdpTailNativePlan $nativePlan 'C:\Other\cmd.exe' 180000 $context} 'UDP_TAIL_FIXED_NATIVE_RUN'
foreach($key in @('CmdPath','StdoutPath','StderrPath')){$bad=$nativePlan.Clone();$bad[$key]='C:\Other\file';Reject {Assert-UdpTailNativePlan $bad $cmd 180000 $context} 'UDP_TAIL_NATIVE_PLAN_BINDING'}
$bad=$nativePlan.Clone();$bad.Extra='x';Reject {Assert-UdpTailNativePlan $bad $cmd 180000 $context} 'UDP_TAIL_FIXED_NATIVE_RUN'
$commandText=$commandText.Replace("`r`n","`n");Reject {Assert-UdpTailNativePlan $nativePlan $cmd 180000 $context} 'UDP_TAIL_FIXED_COMMAND_BINDING';$commandText=$commandText.Replace("`n","`r`n")
$confirmationText+='x';Reject {Assert-UdpTailNativePlan $nativePlan $cmd 180000 $context} 'UDP_TAIL_FIXED_COMMAND_BINDING';$confirmationText=$confirmationText.Substring(0,$confirmationText.Length-1)
$script:mockCalls=0;$script:mockEnvironment=$null
function Import-UdpTailOriginalV4BuildLibrary {
    param([string]$Path)
    function script:Invoke-DiagnosticChildJob {param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs);$script:mockCalls++;$script:mockEnvironment=$EnvironmentBlock;return @{Started=$true;ContainmentVerified=$true;ExitCode=2;PrimaryError='original';CleanupErrors=@('original-cleanup')}}
}
$script:UdpTailContext=@{Operation='BuildOnly'};Import-V4BuildLibrary 'unused'
$child=Invoke-DiagnosticChildJob @{} '' $base 180000
Equal $script:mockCalls 1;Equal $script:mockEnvironment $base;Equal $child.ExitCode 2
$script:UdpTailContext=$context;Import-V4BuildLibrary 'unused'
$child=Invoke-DiagnosticChildJob $nativePlan $cmd $base 180000
Equal $script:mockCalls 2;Equal $script:mockEnvironment $extended;Equal $child.PrimaryError 'original';Equal $child.CleanupErrors[0] 'original-cleanup'
Reject {Invoke-DiagnosticChildJob $nativePlan $cmd $base 180000} 'UDP_TAIL_NATIVE_ONCE_ONLY'
$script:UdpTailContext=$null
# Safe-read gate binds complete original byte captures; unknown containment never reads.
$rawRows=@();foreach($name in @('candidate.stdout.txt','candidate.stderr.txt')){
    $bytes=[Text.Encoding]::ASCII.GetBytes('original '+$name);$rawRows+=@(@{Name=$name;State='Captured';Partial=$false;Truncated=$false;ObservedBytes=$bytes.Length;ObservedBytesAfter=$bytes.Length;CapturedBytes=$bytes.Length;CapturedSha256=Get-UdpTailSha256 $bytes;ContentBase64=[Convert]::ToBase64String($bytes)})
}
$native=@{RequiresExactVmEmergencyOff=$false;Command=@{Started=$true;ContainmentVerified=$true};RawTextEvidence=@{Complete=$true;Files=$rawRows}}
$readContext=@{Attempted=$true;Child=@{Started=$true;ContainmentVerified=$true}}
Check (Test-UdpTailSafeRead $native $readContext)
foreach($v in @($false,$null,'True',1)){$bad=Clone $native;$bad.Command.ContainmentVerified=$v;Check (-not (Test-UdpTailSafeRead $bad $readContext))}
$bad=Clone $native;$bad.RawTextEvidence.Files[0].CapturedSha256=('0'*64);Check (-not (Test-UdpTailSafeRead $bad $readContext))
$bad=Clone $native;$bad.RawTextEvidence.Files[0].Partial=$true;Check (-not (Test-UdpTailSafeRead $bad $readContext))
$bad=Clone $native;$bad.RequiresExactVmEmergencyOff=$true;Check (-not (Test-UdpTailSafeRead $bad $readContext))
$bad=Clone $readContext;$bad.Child.ContainmentVerified=$false;Check (-not (Test-UdpTailSafeRead $native $bad))
$unsafe=Get-UdpTailRawEvidence '\\never-contacted\share' $nonce $false
Check (-not $unsafe.ReadAttempted -and -not $unsafe.Complete);Equal $unsafe.Files.Count 0
# Wire fixture includes all twenty original Packet lines; only the offline
# reviewer can validate frozen Parse/Assess or associate this synthetic packet.
$packetLines=@('CNG_PROBE_DIAGNOSTICS=V2 identity=TARGET','endpoint=UDP4_7898','result=API_ERROR stage=RECV wsa_error=10060 error_source=WSA_LAST_ERROR exit_code=1','socket_raw=0000000000000123','local_family=4 local_address=127.0.0.1 local_port=50000 local_scope=0','so_error=0 ack_match=0 elapsed_ms=3015 diagnostic_complete=1')
foreach($stage in @('STARTUP','SOCKET','IPV6_ONLY','RECEIVE_TIMEOUT','NONBLOCKING','CONNECT','WAIT_WRITABLE','SO_ERROR','LOCAL_NAME','SEND','RECV','SOCKET_CLOSE','WSA_CLEANUP')){$packetLines+=('stage='+$stage+' attempted=0 return=0 wsa_error=0 elapsed_ms=0')}
$packetLines+='attribution_proved=0 production_authorized=0';$packetText=($packetLines -join "`n")+"`n"
$packetBytes=[Text.Encoding]::ASCII.GetBytes($packetText);$packetHex=[BitConverter]::ToString($packetBytes).Replace('-','')
function Make-Sidecar {
    param([int]$PidValue=100,[string]$Creation='12345')
    return (@('schema=CNG_UDP_TAIL_V1',('execution_nonce='+$nonce),('process_id='+$PidValue),('process_created_filetime='+$Creation),'identity=TARGET','endpoint=UDP4_7898','socket_raw=0000000000000123',('canonical_packet_lf_bytes='+$packetBytes.Length),('canonical_packet_lf_hex='+$packetHex),
        'exchange_attempted=1','exchange_started_tick=100','exchange_finished_tick=3115','exchange_started_filetime=13000','exchange_finished_filetime=43150','tail_attempted=1','tail_query_count=1','tail_api_return=0','tail_api_wsa_error=0','tail_value_initial=-2147483647','tail_value_raw=10013','tail_optlen_input=4','tail_optlen_output=4','tail_value_available=1','tail_started_tick=3115','tail_finished_tick=3116','tail_started_filetime=43150','tail_finished_filetime=43160','close_reached=1','close_before_tick=3116','close_before_filetime=43160','strict_verdict_changed=0','production_authorized=0') -join "`n")+"`n"
}
$wire=Make-Sidecar;$wireBytes=[Text.Encoding]::ASCII.GetBytes($wire)
$parsed=Read-UdpTailSyntax $wireBytes 'udp-tail-100-12345.txt' $nonce
Equal $parsed.CanonicalPacketLfSha256 (Get-UdpTailSha256 $packetBytes)
Check ($parsed.CanonicalPacketLfSha256 -cne (Get-UdpTailSha256 ([Text.Encoding]::ASCII.GetBytes($packetText.Replace("`n","`r`n")))))
Reject {Read-UdpTailSyntax $wireBytes 'udp-tail-101-12345.txt' $nonce} 'UDP_TAIL_SIDECAR_IDENTITY'
Reject {Read-UdpTailSyntax $wireBytes 'udp-tail-100-12345.txt' (('b'*32))} 'UDP_TAIL_SIDECAR_NONCE'
foreach($pair in @(@('identity=TARGET','identity=NONTARGET','UDP_TAIL_PACKET_METADATA'),@('endpoint=UDP4_7898','endpoint=TCP4_PROXY_7898','UDP_TAIL_SIDECAR_IDENTITY'),@('socket_raw=0000000000000123','socket_raw=0000000000000124','UDP_TAIL_PACKET_METADATA'),@('process_id=100','process_id=0100','UDP_TAIL_SIDECAR_UNSIGNED'),@('process_id=100','process_id=4294967296','UDP_TAIL_SIDECAR_UNSIGNED'),@('process_created_filetime=12345','process_created_filetime=18446744073709551616','UDP_TAIL_SIDECAR_UNSIGNED'),@('tail_value_raw=10013','tail_value_raw=-0','UDP_TAIL_SIDECAR_SIGNED'),@('tail_value_raw=10013','tail_value_raw=2147483648','UDP_TAIL_SIDECAR_SIGNED'),@('tail_attempted=1','tail_attempted=2','UDP_TAIL_SIDECAR_BOOLEAN'),@('strict_verdict_changed=0','strict_verdict_changed=1','UDP_TAIL_SIDECAR_IDENTITY'))){
    $mutated=[Text.Encoding]::ASCII.GetBytes($wire.Replace($pair[0],$pair[1]));Reject {Read-UdpTailSyntax $mutated 'udp-tail-100-12345.txt' $nonce} $pair[2]
}
foreach($mutated in @($wire.Replace("`n","`r`n"),($wire+[char]0),($wire+[char]200))){Reject {Read-UdpTailSyntax ([Text.Encoding]::UTF8.GetBytes($mutated)) 'udp-tail-100-12345.txt' $nonce} 'UDP_TAIL_SIDECAR_ASCII_LF'}
Reject {Read-UdpTailSyntax ([Text.Encoding]::ASCII.GetBytes($wire.TrimEnd([char]10))) 'udp-tail-100-12345.txt' $nonce} 'UDP_TAIL_SIDECAR_LINES'
Reject {Read-UdpTailSyntax ([Text.Encoding]::ASCII.GetBytes($wire+"extra=x`n")) 'udp-tail-100-12345.txt' $nonce} 'UDP_TAIL_SIDECAR_LINES'
Reject {Read-UdpTailSyntax ([Text.Encoding]::ASCII.GetBytes($wire.Replace('tail_api_return=0','tail_api_wsa_error=0'))) 'udp-tail-100-12345.txt' $nonce} 'UDP_TAIL_SIDECAR_KEYS'
# Native raw stdout is hashed separately from sidecar canonical LF. No CRLF
# conversion or frozen Packet validation is claimed by this syntax projection.
$rawPacket=[Text.Encoding]::ASCII.GetBytes($packetText.Replace("`n","`r`n"));$rawPacketHex=[BitConverter]::ToString($rawPacket).Replace('-','')
$nativeProbeLines=@()
for($i=0;$i -lt 30;$i++){
    $nativeProbeLines+=('A750P0_DIAGNOSTIC_V4_PROBE phase={0} invocation={1} pid={2} creation_filetime=12345 started_filetime=13000 finished_filetime=45000 exit=1 output_bytes={3} output_length_valid=1 output_complete=1 output_truncated=0 output_partial=0 process_timed_out=0 primary_error=0 cleanup_error=0 primary_label_hex= output_hex={4}' -f [int][Math]::Floor($i/10),$i,(100+$i),$rawPacket.Length,$rawPacketHex)
}
$nativeProbeRaw=[Text.Encoding]::ASCII.GetBytes(($nativeProbeLines -join "`r`n")+"`r`n")
$nativeProbeEnvelope=@{RawTextEvidence=@{Files=@(@{Name='candidate.stdout.txt';CapturedBytes=$nativeProbeRaw.Length;CapturedSha256=Get-UdpTailSha256 $nativeProbeRaw;ContentBase64=[Convert]::ToBase64String($nativeProbeRaw)})}}
$hashes=Get-UdpTailNativePacketHashes $nativeProbeEnvelope
Equal $hashes.Count 30;Equal $hashes['100-12345'].Bytes $rawPacket.Length
Equal $hashes['100-12345'].Sha256 (Get-UdpTailSha256 $rawPacket)
Check ($hashes['100-12345'].Sha256 -cne $parsed.CanonicalPacketLfSha256)
$bad=Clone $nativeProbeEnvelope;$bad.RawTextEvidence.Files[0].CapturedSha256=('0'*64)
Equal (Get-UdpTailNativePacketHashes $bad).Count 0
$badBytes=[Text.Encoding]::ASCII.GetBytes((($nativeProbeLines -join "`r`n")+"`r`n").Replace('pid=101 ','pid=100 '))
$bad=Clone $nativeProbeEnvelope;$bad.RawTextEvidence.Files[0].CapturedBytes=$badBytes.Length;$bad.RawTextEvidence.Files[0].CapturedSha256=Get-UdpTailSha256 $badBytes;$bad.RawTextEvidence.Files[0].ContentBase64=[Convert]::ToBase64String($badBytes)
Equal (Get-UdpTailNativePacketHashes $bad).Count 0

# Anomalous optlen/API/value scalars remain raw evidence for offline assessment.
foreach($replacement in @('tail_value_raw=-2147483647','tail_value_raw=-1')){
    $r=Read-UdpTailSyntax ([Text.Encoding]::ASCII.GetBytes($wire.Replace('tail_value_raw=10013',$replacement))) 'udp-tail-100-12345.txt' $nonce
    Equal $r.ProcessId '100'
}
if($FixtureRoot -ceq ''){$FixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('udp-tail-guest-v1-'+[guid]::NewGuid().ToString('N'))}
[IO.Directory]::CreateDirectory($FixtureRoot)|Out-Null
$tailStage=Join-Path $FixtureRoot 'sidecars';[IO.Directory]::CreateDirectory($tailStage)|Out-Null
for($i=0;$i -lt 12;$i++){$name='udp-tail-'+(100+$i)+'-12345.txt';[IO.File]::WriteAllBytes((Join-Path $tailStage $name),[Text.Encoding]::ASCII.GetBytes((Make-Sidecar (100+$i))))}
$captured=Get-UdpTailRawEvidence $tailStage $nonce $true
Check $captured.Complete;Equal $captured.Files.Count 12;Equal $captured.PacketEvidence.Count 12
Equal $captured.TotalLimitBytes 147456;Check ($captured.TotalCapturedBytes -le 147456)
foreach($row in $captured.Files){Equal $row.CapturedSha256 (Get-UdpTailSha256 ([Convert]::FromBase64String($row.ContentBase64)))}
$first=Join-Path $tailStage 'udp-tail-100-12345.txt';$saved=[IO.File]::ReadAllBytes($first)
[IO.File]::Delete($first);$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_FILE_SET';[IO.File]::WriteAllBytes($first,$saved)
foreach($extra in @('unexpected.txt','udp-tail-100-12345.txt.tmp','udp-tail-100-12345.copy.txt')){
    $path=Join-Path $tailStage $extra;[IO.File]::WriteAllBytes($path,$saved);$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_FILE_SET';[IO.File]::Delete($path)
}
[IO.File]::WriteAllBytes($first,(New-Object byte[] 12289));$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_FILE_BOUND';[IO.File]::WriteAllBytes($first,$saved)
[IO.File]::WriteAllBytes($first,[Text.Encoding]::ASCII.GetBytes($wire.Replace('execution_nonce='+$nonce,'execution_nonce='+(('b'*32)))));$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_SIDECAR_NONCE';Check ($r.Files.Count -gt 0);[IO.File]::WriteAllBytes($first,$saved)
[IO.File]::WriteAllBytes($first,[Text.Encoding]::ASCII.GetBytes($wire.Replace('identity=TARGET','identity=NONTARGET')));$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_PACKET_METADATA';[IO.File]::WriteAllBytes($first,$saved)
# Opening an unpublished/still-writable file is an evidence failure, with raw
# capture error retained; there is no retry or automatic repair.
$held=[IO.File]::Open($first,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Check (-not [string]::IsNullOrEmpty($r.Error))}finally{$held.Dispose()}
[IO.File]::Delete($first);[IO.Directory]::CreateDirectory($first)|Out-Null
$r=Get-UdpTailRawEvidence $tailStage $nonce $true;Check (-not $r.Complete);Equal $r.Error 'UDP_TAIL_FILE_SET'
[IO.Directory]::Delete($first);[IO.File]::WriteAllBytes($first,$saved)
# A prior tools receipt is never accepted merely because JSON contains truthy
# strings or a command exit0. Header checks fail before opening any artifacts.
$originalReadPinned=(Get-Command Read-UdpTailPinnedJson -CommandType Function).ScriptBlock
$receiptStage=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+$buildNonce)
$receiptRequest=Make-Request;$receiptRequest.ToolsReceipt=[pscustomobject]@{Path=Join-Path $receiptStage 'result.json';Sha256=('A'*64)}
$script:receiptHeader=Clone @{Schema='CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1';Mode='ToolsBuildOnly';BuildNonce=$buildNonce;EvidenceDirectory=$receiptStage;
    ToolsBuildOnlyCompleted=$true;BuildOnlyCompleted=$false;PostGuestGuardPassed=$true;Classification='TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW';PrimaryError=$null;CleanupErrors=@();
    ToolExecutionCount=0;ExecutionCommandStarted=$false;RequiresExactVmEmergencyOff=$false;Command=@{Started=$true;ContainmentVerified=$true;TimedOut=$false;ExitCode=0;PrimaryError=$null;CleanupErrors=@()};
    RawTextEvidence=@{Complete=$true};Sources=@();ToolBindings=@();Artifacts=@();ProductionAuthorized=$false;StrictVerdictChanged=$false;AuditPolicyChanged=$false;ExecutionRequested=$false;TailCaptureComplete=$false;TailAssociationComplete=$false;NeedsOfflineReview=$false;AutomaticRetryCount=0;Native=$null;TailValuesAvailable=$null}
function Read-UdpTailPinnedJson {param($Path,$Hash,$Limit,$Pins);return $script:receiptHeader}
$receiptBaseline=Clone $script:receiptHeader
Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_RECEIPT_SET'
foreach($key in @('ToolsBuildOnlyCompleted','BuildOnlyCompleted','PostGuestGuardPassed','ExecutionCommandStarted','RequiresExactVmEmergencyOff','ProductionAuthorized','StrictVerdictChanged','AuditPolicyChanged','ExecutionRequested','TailCaptureComplete','TailAssociationComplete','NeedsOfflineReview')){
    $script:receiptHeader=Clone $receiptBaseline;$script:receiptHeader.$key=[string]$receiptBaseline.$key
    Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'
}
foreach($key in @('Started','ContainmentVerified','TimedOut')){
    $script:receiptHeader=Clone $receiptBaseline;$script:receiptHeader.Command.$key=[string]$receiptBaseline.Command.$key
    Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'
}
$script:receiptHeader=Clone $receiptBaseline;$script:receiptHeader.RawTextEvidence.Complete='True'
Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'
$script:receiptHeader=Clone $receiptBaseline;$script:receiptHeader.ToolExecutionCount='0'
Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'
$script:receiptHeader=Clone $receiptBaseline;$script:receiptHeader.Command.ExitCode=2
Reject {Assert-UdpTailToolReceipt $receiptRequest $null} 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'
Set-Item Function:Read-UdpTailPinnedJson -Value $originalReadPinned

# Coordinator failure data remains byte-identical inside Native, regardless of
# tail failure or a complete raw-tail capture. All OS/native callbacks are fake.
$script:integrationNative=Clone $native
$script:integrationNative|Add-Member Classification 'DIAGNOSTIC_FAILED_CONTAINED'
$script:integrationNative|Add-Member PrimaryError 'saved-primary'
$script:integrationNative|Add-Member CleanupErrors @('saved-cleanup')
$script:integrationNative|Add-Member Artifacts @()
$script:integrationNative|Add-Member BuildOnlyCompleted $false
$script:integrationNative|Add-Member ExecutionCommandStarted $true
$script:integrationNative.Command|Add-Member ExitCode 2
$script:integrationTailComplete=$false;$script:integrationRawReads=0;$script:integrationThrow=$false
$fakeRequest=Make-Request
$fakeRequest.V4Package=[pscustomobject]@{Root='C:\Fake';RequestSha256=('B'*64)}
$fakeRequest.ToolsReceipt=[pscustomobject]@{Path='C:\Fake\result.json';Sha256=('C'*64)}
function Read-UdpTailRequest {param($Root,$Hash,$Operation,$Pins);return $fakeRequest}
function Import-UdpTailLibraries {param($Root)}
function Get-DiagnosticGuestFacts {return @{Sid='FAKE-SID'}}
function Assert-DiagnosticGuestFacts {param($Facts)}
function Assert-UdpTailSources {param($Root,$Sources,$Pins,$CopiedRoot)}
function Assert-UdpTailToolReceipt {param($Request,$Pins);return @{ToolBindings=@();GeneratedBindings=$null}}
function Assert-UdpTailDelegate {param($Request,$Receipt,$Pins);return @{BuildNonce=$buildNonce}}
function New-V4OwnedDirectory {param($Path,$Owner,$Sid)}
function New-UdpTailEmptyStage {param($Path)}
function Write-DiagnosticNewJson {param($Path,$Value)}
function Get-DiagnosticFileIdentity {param($Path,$Role,$Kind);return @{Path=$Path;Role=$Role;Kind=$Kind;Bytes=1;Sha256=('A'*64)}}
function Invoke-DiagnosticV4Guest {
    param($Operation,$Root,$RequestHash,$ExecNonce,$ExeHash,$BuildHash)
    $script:UdpTailContext.Attempted=($Operation -ceq 'Execute')
    $script:UdpTailContext.Child=@{Started=$true;ContainmentVerified=$true}
    if($script:integrationThrow){$script:UdpTailContext.Child=$null;throw 'FAKE_NATIVE_THROW'}
    return $script:integrationNative
}
function Get-UdpTailRawEvidence {
    param($Directory,$Nonce,$Safe)
    if($Safe){$script:integrationRawReads++}
    return @{Complete=($Safe -and $script:integrationTailComplete);PacketEvidence=@();ReadAttempted=$Safe;Error='FAKE_TAIL'}
}
$originalNativeJson=$script:integrationNative|ConvertTo-Json -Depth 24 -Compress
foreach($complete in @($false,$true)){
    $script:integrationTailComplete=$complete
    $r=Invoke-UdpTailGuest Execute 'C:\Fake' ('A'*64) $nonce ('B'*64) ('C'*64)
    Equal ($r.Native|ConvertTo-Json -Depth 24 -Compress) $originalNativeJson
    Equal $r.Command.ExitCode 2;Equal $r.PrimaryError 'saved-primary';Equal $r.CleanupErrors[0] 'saved-cleanup'
    Equal $r.Classification 'DIAGNOSTIC_FAILED_CONTAINED';Equal $r.TailRawCaptureComplete $complete
    Check (-not $r.TailCaptureComplete -and -not $r.TailAssociationComplete -and $null -eq $r.TailValuesAvailable -and $r.NeedsOfflineReview)
    Check (-not $r.StrictVerdictChanged -and -not $r.AuditPolicyChanged -and -not $r.ProductionAuthorized -and $r.AutomaticRetryCount -eq 0)
}
Equal $script:integrationRawReads 2
$script:integrationNative.RequiresExactVmEmergencyOff=$true
$r=Invoke-UdpTailGuest Execute 'C:\Fake' ('A'*64) $nonce ('B'*64) ('C'*64)
Equal $script:integrationRawReads 2;Check (-not $r.TailRawEvidence.ReadAttempted -and $r.RequiresExactVmEmergencyOff)
Equal $r.Classification 'CONTAINMENT_UNVERIFIED'
$script:integrationNative.RequiresExactVmEmergencyOff=$false;$script:integrationThrow=$true
$r=Invoke-UdpTailGuest Execute 'C:\Fake' ('A'*64) $nonce ('B'*64) ('C'*64)
Equal $r.PrimaryError 'FAKE_NATIVE_THROW';Check ($r.RequiresExactVmEmergencyOff -and -not $r.TailRawEvidence.ReadAttempted)
Check ($null -eq $script:UdpTailContext)
$script:integrationThrow=$false
$r=Invoke-UdpTailGuest BuildOnly 'C:\Fake' ('A'*64)
Equal $r.ToolExecutionCount 0;Check ($null -eq $r.TailRawEvidence -and -not $r.NeedsOfflineReview)
Equal $script:integrationRawReads 2

# Do not erase fixture evidence; the caller owns this one temporary root.
Check (-not $invalid.AuditPolicyChanged -and -not $invalid.ProductionAuthorized -and $invalid.AutomaticRetryCount -eq 0)
"UDP_TAIL_GUEST_PURE_PASS=$cases"
