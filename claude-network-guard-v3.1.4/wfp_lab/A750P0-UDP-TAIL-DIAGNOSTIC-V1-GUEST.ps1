# Independent UDP tail evidence adapter. No mode means definitions only.
# Frozen V4 Native/Packet/strict behavior is preserved; offline review is required.
[CmdletBinding()]
param([string]$Mode='',[string]$RequestRoot='',[string]$ExpectedRequestSha256='',
    [string]$ExecutionNonce='',[string]$ExpectedExeSha256='',[string]$ExpectedBuildResultSha256='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-UdpTailSha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}finally{$sha.Dispose()}
}
function Limit-UdpTailError {param([string]$Message);if($Message.Length -gt 512){return $Message.Substring(0,498)+'...[truncated]'};return $Message}
function Test-UdpTailInteger {
    param($Value,[long]$Minimum,[long]$Maximum)
    return $Value -is [ValueType] -and $Value -isnot [bool] -and [decimal]$Value -ge $Minimum -and
        [decimal]$Value -le $Maximum -and [decimal]$Value -eq [Math]::Floor([decimal]$Value)
}
function Test-UdpTailBoolean {
    param($Value,[bool]$Expected)
    return $Value -is [bool] -and $Value -eq $Expected
}
function Assert-UdpTailPath {
    param([string]$Path)
    if($Path.Length -gt 240 -or $Path -cnotmatch '^C:\\[A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+)*\z' -or
        $Path -match '(?:^|\\)(?:\.|\.\.|[^\\]*\.|CON(?:\..*)?|PRN(?:\..*)?|AUX(?:\..*)?|NUL(?:\..*)?|COM[1-9](?:\..*)?|LPT[1-9](?:\..*)?)(?:\\|$)') {throw 'UDP_TAIL_LOCAL_PATH'}
    if([IO.Path]::GetFullPath($Path) -cne $Path){throw 'UDP_TAIL_CANONICAL_PATH'}
    $cursor=$Path
    while($cursor){
        if(Test-Path -LiteralPath $cursor){if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TAIL_REPARSE_PATH'}}
        $parent=[IO.Path]::GetDirectoryName($cursor);if($parent -ceq $cursor){break};$cursor=$parent
    }
    return $Path
}
function Assert-UdpTailKeys {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('UDP_TAIL_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('UDP_TAIL_SHAPE_'+$Label)}}
}
function Import-UdpTailPinnedFunctions {
    param([string]$Path,[string]$Hash,[string[]]$Names,[hashtable]$Rename=@{})
    $null=Assert-UdpTailPath $Path
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-UdpTailSha256 $raw) -cne $Hash){throw 'UDP_TAIL_LIBRARY_PIN'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput((New-Object Text.UTF8Encoding($false,$true)).GetString($raw),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'UDP_TAIL_LIBRARY_PARSE'}
    $functions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
    foreach($name in $Names){
        $found=@($functions|Where-Object {$_.Name -ceq $name})
        if($found.Count -ne 1){throw 'UDP_TAIL_LIBRARY_FUNCTION_SET'}
        $target=$name;if($Rename.ContainsKey($name)){$target=$Rename[$name]}
        $definition=$found[0].Extent.Text -creplace ('^function '+[regex]::Escape($name)),('function script:'+$target)
        . ([scriptblock]::Create($definition))
    }
}
function Import-UdpTailLibraries {
    param([string]$Root)
    Import-UdpTailPinnedFunctions (Join-Path $Root 'A750P0-DIAGNOSTIC-V4-GUEST.ps1') 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643' @(
        'Get-V4Sha256','Limit-V4Error','Assert-V4Arguments','Assert-V4Path','Assert-V4PropertySet','Get-V4SourcePins',
        'Assert-V4RequestValue','Import-V4BuildLibrary','Read-V4Request','Assert-V4Inputs','New-V4OwnedDirectory',
        'Write-V4NewBytes','New-V4BuildPlan','Assert-V4Pe','Read-V4BoundedStream','Get-V4RawEvidence',
        'ConvertTo-V4CommandResult','Get-V4ExecutionDisposition','Invoke-DiagnosticV4Guest') @{'Import-V4BuildLibrary'='Import-UdpTailOriginalV4BuildLibrary'}
    Import-UdpTailOriginalV4BuildLibrary (Join-Path $Root 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')
    Import-UdpTailPinnedFunctions (Join-Path $Root 'A750P0-DIAGNOSTIC-GUEST-APPID.ps1') 'D108DB0AAF3447D3553F719A0896F6F6CBFAEA09A5BF4654B7872F9E5B11286B' @('Initialize-AppIdNative')
}
function Import-V4BuildLibrary {
    param([string]$Path)
    Import-UdpTailOriginalV4BuildLibrary $Path
    Set-Item -Path Function:script:Invoke-UdpTailOriginalChild -Value (Get-Command Invoke-DiagnosticChildJob -CommandType Function).ScriptBlock
    if($null -ne $script:UdpTailContext -and $script:UdpTailContext.Operation -ceq 'Execute'){
        function script:Invoke-DiagnosticChildJob {
            param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
            if($script:UdpTailContext.Attempted){throw 'UDP_TAIL_NATIVE_ONCE_ONLY'}
            $script:UdpTailContext.Attempted=$true
            Assert-UdpTailNativePlan $Plan $Cmd $BudgetMs $script:UdpTailContext
            $extended=Add-UdpTailEnvironment $EnvironmentBlock $script:UdpTailContext.TailDirectory $script:UdpTailContext.Nonce
            $script:UdpTailContext.Child=Invoke-UdpTailOriginalChild $Plan $Cmd $extended $BudgetMs
            return $script:UdpTailContext.Child
        }
    }
}
function Get-UdpTailSourceNames {
    return @('wfp_lab/CNG-LabProbe-UdpTail-Diagnostic-V1.cpp','a750p0_udp_tail_v1.hpp',
        'wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp','a750p0_probe_diagnostics_v2.hpp',
        'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp','a750p0_endpoint_snapshot_v1.hpp','a750p0_endpoint_snapshot_v1_windows.hpp')
}
function Assert-UdpTailArguments {
    param([string]$Operation,[string]$Hash,[string]$Nonce,[string]$ExeHash,[string]$BuildHash)
    if($Operation -cnotin @('ToolsBuildOnly','BuildOnly','Execute') -or $Hash -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_OPERATION_ARGUMENTS'}
    if($Operation -ceq 'Execute'){
        if($Nonce -cnotmatch '^[a-f0-9]{32}\z' -or $ExeHash -cnotmatch '^[A-F0-9]{64}\z' -or $BuildHash -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_EXECUTION_ARGUMENTS'}
    }elseif($Nonce -cne '' -or $ExeHash -cne '' -or $BuildHash -cne ''){throw 'UDP_TAIL_BUILD_CANNOT_EXECUTE'}
}
function Assert-UdpTailRequest {
    param($Request,[string]$Operation)
    Assert-UdpTailKeys $Request @('Schema','BuildNonce','ApprovalReference','Sources','V4Package','ToolsReceipt') 'REQUEST'
    if($Request.Schema -cne 'CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_REQUEST_V1' -or
        $Request.BuildNonce -isnot [string] -or $Request.BuildNonce -cnotmatch '^[a-f0-9]{32}\z' -or
        $Request.ApprovalReference -isnot [string] -or $Request.ApprovalReference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}\z'){throw 'UDP_TAIL_REQUEST_BINDING'}
    $names=@(Get-UdpTailSourceNames)
    if($Request.Sources -isnot [Array] -or $Request.Sources.Count -ne $names.Count){throw 'UDP_TAIL_SOURCE_SET'}
    for($i=0;$i -lt $names.Count;$i++){
        $row=$Request.Sources[$i];Assert-UdpTailKeys $row @('Name','Bytes','Sha256') 'SOURCE'
        if($row.Name -cne $names[$i] -or -not (Test-UdpTailInteger $row.Bytes 1 524288) -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_SOURCE_PIN'}
    }
    if($Operation -ceq 'ToolsBuildOnly'){
        if($null -ne $Request.V4Package -or $null -ne $Request.ToolsReceipt){throw 'UDP_TAIL_TOOLS_BUILD_CANNOT_EXECUTE'}
        return
    }
    Assert-UdpTailKeys $Request.V4Package @('Root','RequestSha256') 'V4_PACKAGE'
    Assert-UdpTailKeys $Request.ToolsReceipt @('Path','Sha256') 'TOOLS_RECEIPT'
    $v4root=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Package-'+$Request.BuildNonce)
    if($Request.V4Package.Root -cne $v4root -or $Request.V4Package.RequestSha256 -cnotmatch '^[A-F0-9]{64}\z' -or
        $Request.ToolsReceipt.Sha256 -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_DELEGATE_BINDING'}
    $receipt=Assert-UdpTailPath $Request.ToolsReceipt.Path
    if([IO.Path]::GetFileName($receipt) -cne 'result.json' -or [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($receipt)) -cne $env:LOCALAPPDATA -or
        [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($receipt)) -cnotmatch '^CNG-A750P0-Diagnostic-Preparation-[a-f0-9]{32}\z'){throw 'UDP_TAIL_RECEIPT_PATH'}
}
function Read-UdpTailRequest {
    param([string]$Root,[string]$Hash,[string]$Operation,$Pins)
    $Root=Assert-UdpTailPath $Root;$path=Join-Path $Root 'request.json'
    $Pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
    $info=Get-Item -LiteralPath $path -Force
    if($info.PSIsContainer -or $info.Length -lt 1 -or $info.Length -gt 32768){throw 'UDP_TAIL_REQUEST_SIZE'}
    $raw=[IO.File]::ReadAllBytes($path)
    if((Get-UdpTailSha256 $raw) -cne $Hash){throw 'UDP_TAIL_REQUEST_HASH'}
    $request=(New-Object Text.UTF8Encoding($false,$true)).GetString($raw)|ConvertFrom-Json
    Assert-UdpTailRequest $request $Operation
    if($Root -cne (Join-Path $env:LOCALAPPDATA ('CNG-A750P0-UdpTail-Diagnostic-V1-Package-'+$request.BuildNonce))){throw 'UDP_TAIL_REQUEST_ROOT'}
    $expected=@('request.json','A750P0-UDP-TAIL-DIAGNOSTIC-V1-GUEST.ps1','A750P0-DIAGNOSTIC-V4-GUEST.ps1','A750P0-DIAGNOSTIC-GUEST-BUILD.ps1','A750P0-DIAGNOSTIC-GUEST-APPID.ps1')+@(Get-UdpTailSourceNames)
    $entries=@(Get-ChildItem -LiteralPath $Root -Force -Recurse)
    foreach($entry in $entries){if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TAIL_PACKAGE_REPARSE'}}
    $files=@($entries|Where-Object {-not $_.PSIsContainer}|ForEach-Object {$_.FullName.Substring($Root.Length+1).Replace('\','/')})
    $dirs=@($entries|Where-Object {$_.PSIsContainer})
    if($files.Count -ne $expected.Count -or $dirs.Count -ne 1 -or $dirs[0].Name -cne 'wfp_lab'){throw 'UDP_TAIL_PACKAGE_SET'}
    foreach($name in $expected){if($files -cnotcontains $name){throw 'UDP_TAIL_PACKAGE_SET'}}
    return $request
}
function Assert-UdpTailSources {
    param([string]$Root,$Sources,$Pins,[string]$CopiedRoot='')
    $frozen=@{
        'wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp'='0E88DDF30E424624807107153D5A80EB50B4CC3BE674AB54C3D7990561E63318'
        'a750p0_probe_diagnostics_v2.hpp'='B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB'
        'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp'='DDDFCC0BACD44095128EF61714B63BD074FF9F817F8B2C32A6D0D0AFC47511AA'
        'a750p0_endpoint_snapshot_v1.hpp'='CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B'
        'a750p0_endpoint_snapshot_v1_windows.hpp'='63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75'
    }
    foreach($row in $Sources){
        if($frozen.ContainsKey($row.Name) -and $row.Sha256 -cne $frozen[$row.Name]){throw 'UDP_TAIL_FROZEN_SOURCE'}
        foreach($base in @($Root,$CopiedRoot)){
            if(-not $base){continue};$path=Join-Path $base $row.Name.Replace('/','\');$null=Assert-UdpTailPath $path
            $Pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $id=Get-DiagnosticFileIdentity $path $row.Name 'Source'
            if($id.Bytes -ne $row.Bytes -or $id.Sha256 -cne $row.Sha256){throw 'UDP_TAIL_SOURCE_CHANGED'}
        }
    }
}
function New-UdpTailBindingBytes {
    param($Tools)
    if(@($Tools).Count -ne 3){throw 'UDP_TAIL_BINDINGS_TOOLS'}
    $lines=@('#pragma once','// Exact offline Guest UDP tail diagnostic V1 bindings.','namespace cng::p0::diagnostic_binding {')
    for($i=0;$i -lt 2;$i++){
        $row=$Tools[$i];$role=@('Target','NonTarget')[$i];$null=Assert-UdpTailPath $row.Path
        if($row.Role -cne $role -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}\z' -or $row.AppIdSha256 -cnotmatch '^[A-F0-9]{64}\z' -or
            -not (Test-UdpTailInteger $row.AppIdBytes 2 8192) -or $row.AppIdBytes%2 -ne 0){throw 'UDP_TAIL_BINDINGS_VALUES'}
        $lines+=('inline constexpr wchar_t k{0}Path[]=L"{1}";' -f $role,$row.Path.Replace('\','\\'))
    }
    for($i=0;$i -lt 2;$i++){$lines+=('inline constexpr char k{0}Sha256[]="{1}";' -f @('Target','NonTarget')[$i],$Tools[$i].Sha256)}
    for($i=0;$i -lt 2;$i++){$lines+=('inline constexpr char k{0}AppIdSha256[]="{1}";' -f @('Target','NonTarget')[$i],$Tools[$i].AppIdSha256)}
    for($i=0;$i -lt 2;$i++){$lines+=('inline constexpr unsigned int k{0}AppIdBytes={1};' -f @('Target','NonTarget')[$i],$Tools[$i].AppIdBytes)}
    $lines+='}';return [Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n")
}
function New-UdpTailToolsPlan {
    param([string]$Root,$Toolchain)
    $build=Join-Path $Root 'build'
    $lines=@('@echo off','setlocal','set "PATH=%SystemRoot%\System32;%SystemRoot%"','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
        ('call "{0}" -arch=x64 -host_arch=x64 -vcvars_ver=14.44.35207 -winsdk=10.0.26100.0 >nul' -f $Toolchain.Paths.VsDevCmd),
        'if errorlevel 1 exit /b 70','if not "%VCToolsVersion%"=="14.44.35207" exit /b 75','if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 76',
        'set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')
    $artifacts=@()
    foreach($role in @('Target','NonTarget','Endpoint')){
        $stem='CNG-LabProbe-Diagnostic-V2-'+$role;$cpp='CNG-LabProbe-UdpTail-Diagnostic-V1.cpp';$macro='/DCNG_DIAGNOSTIC_'+$role.ToUpperInvariant();$lib='Ws2_32.lib ntdll.lib'
        if($role -ceq 'Endpoint'){$stem='CNG-EndpointSnapshot-Diagnostic-V1';$cpp=$stem+'.cpp';$macro='';$lib='Iphlpapi.lib'}
        $exe=Join-Path $build ($stem+'.exe');$obj=Join-Path $build ($stem+'.obj');$imports=Join-Path $build ($role.ToLowerInvariant()+'-imports.txt')
        $lines+=@(('"{0}" /nologo /W4 /WX /O2 /MD /EHsc /std:c++17 /c {1} /Fo"{2}" "{3}"' -f $Toolchain.Paths.Compiler,$macro,$obj,(Join-Path $Root ('source\wfp_lab\'+$cpp))),
            'if errorlevel 1 exit /b 71',('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" {3}' -f $Toolchain.Paths.Linker,$exe,$obj,$lib),
            'if errorlevel 1 exit /b 72',('"{0}" /imports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$exe,$imports),'if errorlevel 1 exit /b 73')
        foreach($pair in @(@($exe,($role+'Exe')),@($obj,($role+'Object')),@($imports,($role+'Imports')))){$artifacts+=@(@{Path=$pair[0];Role=$pair[1];Kind='BuildArtifact'})}
    }
    $exports=Join-Path $Root 'winsock-exports.txt'
    $lines+=@(('"{0}" /exports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,(Join-Path $env:SystemRoot 'System32\ws2_32.dll'),$exports),'if errorlevel 1 exit /b 74','exit /b 0')
    $artifacts+=@(@{Path=$exports;Role='WinsockExports';Kind='BuildArtifact'})
    return @{CmdPath=Join-Path $Root 'build.cmd';StdoutPath=Join-Path $Root 'build.stdout.txt';StderrPath=Join-Path $Root 'build.stderr.txt';Lines=$lines;Artifacts=$artifacts}
}
function Get-UdpTailAppId {
    param([string]$Path)
    Initialize-AppIdNative
    return [Cng.DiagnosticAppId.ReadOnly]::Get($Path)
}
function Read-UdpTailPinnedJson {
    param([string]$Path,[string]$Hash,[int]$Limit,$Pins)
    $null=Assert-UdpTailPath $Path
    $pin=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$Pins.Add($pin)
    if($pin.Length -lt 1 -or $pin.Length -gt $Limit){throw 'UDP_TAIL_JSON_BOUND'}
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-UdpTailSha256 $raw) -cne $Hash){throw 'UDP_TAIL_JSON_HASH'}
    return (New-Object Text.UTF8Encoding($false,$true)).GetString($raw)|ConvertFrom-Json
}
function Assert-UdpTailToolReceipt {
    param($Request,$Pins)
    $prior=Read-UdpTailPinnedJson $Request.ToolsReceipt.Path $Request.ToolsReceipt.Sha256 4194304 $Pins
    $stage=[IO.Path]::GetDirectoryName($Request.ToolsReceipt.Path);$nonce=[IO.Path]::GetFileName($stage).Substring('CNG-A750P0-Diagnostic-Preparation-'.Length)
    if($prior.Schema -cne 'CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1' -or $prior.Mode -cne 'ToolsBuildOnly' -or
        $prior.BuildNonce -cne $nonce -or $prior.EvidenceDirectory -cne $stage -or -not (Test-UdpTailBoolean $prior.ToolsBuildOnlyCompleted $true) -or
        -not (Test-UdpTailBoolean $prior.BuildOnlyCompleted $false) -or -not (Test-UdpTailBoolean $prior.PostGuestGuardPassed $true) -or
        $prior.Classification -cne 'TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW' -or $null -ne $prior.PrimaryError -or @($prior.CleanupErrors).Count -or
        -not (Test-UdpTailInteger $prior.ToolExecutionCount 0 0) -or -not (Test-UdpTailBoolean $prior.ExecutionCommandStarted $false) -or -not (Test-UdpTailBoolean $prior.RequiresExactVmEmergencyOff $false) -or
        $null -eq $prior.Command -or -not (Test-UdpTailBoolean $prior.Command.Started $true) -or -not (Test-UdpTailBoolean $prior.Command.ContainmentVerified $true) -or -not (Test-UdpTailBoolean $prior.Command.TimedOut $false) -or
        -not (Test-UdpTailInteger $prior.Command.ExitCode 0 0) -or $null -ne $prior.Command.PrimaryError -or @($prior.Command.CleanupErrors).Count -or -not (Test-UdpTailBoolean $prior.RawTextEvidence.Complete $true)){throw 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'}
    foreach($key in @('ProductionAuthorized','StrictVerdictChanged','AuditPolicyChanged','ExecutionRequested','TailCaptureComplete','TailAssociationComplete','NeedsOfflineReview')){
        if(-not (Test-UdpTailBoolean $prior.$key $false)){throw 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'}
    }
    if(-not (Test-UdpTailInteger $prior.AutomaticRetryCount 0 0) -or $null -ne $prior.Native -or $null -ne $prior.TailValuesAvailable){throw 'UDP_TAIL_TOOLS_RECEIPT_REJECTED'}
    if(@($prior.Sources).Count -ne 7 -or @($prior.ToolBindings).Count -ne 3 -or @($prior.Artifacts).Count -ne 10){throw 'UDP_TAIL_RECEIPT_SET'}
    for($i=0;$i -lt 7;$i++){
        foreach($key in @('Name','Bytes','Sha256')){if($prior.Sources[$i].$key -cne $Request.Sources[$i].$key){throw 'UDP_TAIL_RECEIPT_SOURCES'}}
    }
    $expectedArtifacts=@()
    for($i=0;$i -lt 3;$i++){
        $role=@('Target','NonTarget','Endpoint')[$i]
        $stem='CNG-LabProbe-Diagnostic-V2-'+$role;if($i -eq 2){$stem='CNG-EndpointSnapshot-Diagnostic-V1'}
        $build=Join-Path $stage 'build'
        $tool=$prior.ToolBindings[$i];$keys=@('Role','Path','Bytes','Sha256');if($i -lt 2){$keys+=@('AppIdBytes','AppIdSha256')}
        Assert-UdpTailKeys $tool $keys 'RECEIPT_TOOL'
        if($tool.Role -cne $role -or $tool.Path -cne (Join-Path $build ($stem+'.exe')) -or
            -not (Test-UdpTailInteger $tool.Bytes 512 2097152) -or $tool.Sha256 -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_RECEIPT_TOOL'}
        $expectedArtifacts+=@(@{Path=$tool.Path;Role=$role+'Exe'},@{Path=Join-Path $build ($stem+'.obj');Role=$role+'Object'},
            @{Path=Join-Path $build ($role.ToLowerInvariant()+'-imports.txt');Role=$role+'Imports'})
        if($prior.Artifacts[3*$i].Sha256 -cne $tool.Sha256 -or $prior.Artifacts[3*$i].Bytes -ne $tool.Bytes){throw 'UDP_TAIL_RECEIPT_TOOL_ARTIFACT'}
    }
    $expectedArtifacts+=@(@{Path=Join-Path $stage 'winsock-exports.txt';Role='WinsockExports'})
    for($i=0;$i -lt 10;$i++){
        $row=$prior.Artifacts[$i];Assert-UdpTailKeys $row @('Path','Role','Kind','Bytes','Sha256') 'RECEIPT_ARTIFACT'
        if($row.Path -cne $expectedArtifacts[$i].Path -or $row.Role -cne $expectedArtifacts[$i].Role -or $row.Kind -cne 'BuildArtifact' -or
            -not (Test-UdpTailInteger $row.Bytes 1 8388608) -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}\z'){throw 'UDP_TAIL_RECEIPT_ARTIFACT_PATH'}
        $null=Assert-UdpTailPath $row.Path;$Pins.Add([IO.File]::Open($row.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $id=Get-DiagnosticFileIdentity $row.Path
        if($id.Bytes -ne $row.Bytes -or $id.Sha256 -cne $row.Sha256){throw 'UDP_TAIL_RECEIPT_ARTIFACT_CHANGED'}
    }
    $rawNames=@('build.stdout.txt','build.stderr.txt','build\target-imports.txt','build\nontarget-imports.txt','build\endpoint-imports.txt','winsock-exports.txt')
    if($prior.RawTextEvidence.Schema -cne 'CNG_A750P0_DIAGNOSTIC_V4_INLINE_TEXT_V1' -or $prior.RawTextEvidence.RequestSha256 -cne $prior.RequestSha256 -or
        $prior.RawTextEvidence.OperationNonce -cne $nonce -or @($prior.RawTextEvidence.Files).Count -ne 6){throw 'UDP_TAIL_RECEIPT_RAW_SET'}
    for($i=0;$i -lt 6;$i++){
        $row=$prior.RawTextEvidence.Files[$i]
        if($row.Name -cne $rawNames[$i] -or $row.State -cne 'Captured' -or -not (Test-UdpTailBoolean $row.Partial $false) -or
            -not (Test-UdpTailBoolean $row.Truncated $false) -or -not (Test-UdpTailInteger $row.CapturedBytes 0 262144) -or $null -ne $row.Error){throw 'UDP_TAIL_RECEIPT_RAW'}
        $bytes=[Convert]::FromBase64String($row.ContentBase64)
        if($bytes.Length -ne $row.CapturedBytes -or (Get-UdpTailSha256 $bytes) -cne $row.CapturedSha256){throw 'UDP_TAIL_RECEIPT_RAW_HASH'}
    }
    $generated=New-UdpTailBindingBytes $prior.ToolBindings
    if($generated.Length -ne $prior.GeneratedBindings.Bytes -or (Get-UdpTailSha256 $generated) -cne $prior.GeneratedBindings.Sha256 -or
        [Convert]::ToBase64String($generated) -cne $prior.GeneratedBindings.ContentBase64){throw 'UDP_TAIL_RECEIPT_BINDINGS'}
    return $prior
}
function Assert-UdpTailDelegate {
    param($Request,$Receipt,$Pins)
    $root=$Request.V4Package.Root
    $v4=Read-V4Request $root $Request.V4Package.RequestSha256
    if($v4.BuildNonce -cne $Request.BuildNonce -or $v4.ApprovalReference -cne $Request.ApprovalReference){throw 'UDP_TAIL_V4_REQUEST_BINDING'}
    for($i=0;$i -lt 3;$i++){
        foreach($key in @($v4.Tools[$i].PSObject.Properties.Name)){if($v4.Tools[$i].$key -cne $Receipt.ToolBindings[$i].$key){throw 'UDP_TAIL_V4_TOOL_BINDING'}}
        $tool=$v4.Tools[$i];$Pins.Add([IO.File]::Open($tool.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $id=Get-DiagnosticFileIdentity $tool.Path
        if($id.Bytes -ne $tool.Bytes -or $id.Sha256 -cne $tool.Sha256){throw 'UDP_TAIL_V4_TOOL_CHANGED'}
        if($i -lt 2){$app=Get-UdpTailAppId $tool.Path;if($app.ApiStatus -ne 0 -or $app.Bytes -ne $tool.AppIdBytes -or $app.Sha256 -cne $tool.AppIdSha256){throw 'UDP_TAIL_V4_APPID_CHANGED'}}
    }
    $bytes=New-UdpTailBindingBytes $Receipt.ToolBindings
    if($v4.Bindings.Bytes -ne $bytes.Length -or $v4.Bindings.Sha256 -cne (Get-UdpTailSha256 $bytes)){throw 'UDP_TAIL_V4_BINDINGS'}
    return $v4
}
function Get-UdpTailEnvironmentPairs {
    param([string]$Block)
    if($Block.Length -lt 3 -or -not $Block.EndsWith(([string][char]0)+[char]0) -or $Block.Contains("`r") -or $Block.Contains("`n")){throw 'UDP_TAIL_ENV_BLOCK'}
    $body=$Block.Substring(0,$Block.Length-2)
    if($body.Contains(([string][char]0)+[char]0)){throw 'UDP_TAIL_ENV_BLOCK'}
    $allowed=@('ALLUSERSPROFILE','APPDATA','COMPUTERNAME','HOMEDRIVE','HOMEPATH','LOCALAPPDATA','NUMBER_OF_PROCESSORS','OS',
        'PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER','PROCESSOR_LEVEL','PROCESSOR_REVISION','ProgramData','ProgramFiles','ProgramFiles(x86)',
        'ProgramW6432','PUBLIC','SystemDrive','SystemRoot','TEMP','TMP','USERDOMAIN','USERNAME','USERPROFILE','windir','PATH','COMSPEC','VSCMD_SKIP_SENDTELEMETRY','VSCMD_SKIP_LOGO')
    $pairs=New-Object 'Collections.Generic.SortedDictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in $body.Split([char]0)){
        $split=$entry.IndexOf('=');if($split -lt 1 -or $split -eq $entry.Length-1){throw 'UDP_TAIL_ENV_ENTRY'}
        $key=$entry.Substring(0,$split);$value=$entry.Substring($split+1)
        if($allowed -cnotcontains $key -or $pairs.ContainsKey($key)){throw 'UDP_TAIL_ENV_KEY'}
        $pairs.Add($key,$value)
    }
    return ,$pairs
}
function Add-UdpTailEnvironment {
    param([string]$Block,[string]$TailDirectory,[string]$Nonce)
    $null=Assert-UdpTailPath $TailDirectory
    if($Nonce -cnotmatch '^[a-f0-9]{32}\z' -or $TailDirectory -cne (Join-Path $env:LOCALAPPDATA ('CNG-A750P0-UdpTail-Diagnostic-V1-Execution-'+$Nonce+'\tail'))){throw 'UDP_TAIL_ENV_BINDING'}
    $pairs=Get-UdpTailEnvironmentPairs $Block
    # Verify against the frozen builder, including its exact original key casing.
    $expected=Get-UdpTailEnvironmentPairs (New-DiagnosticChildEnvironment)
    if($pairs.Count -ne $expected.Count){throw 'UDP_TAIL_ENV_ORIGINAL_SET'}
    foreach($entry in $expected.GetEnumerator()){if(-not $pairs.ContainsKey($entry.Key) -or $pairs[$entry.Key] -cne $entry.Value){throw 'UDP_TAIL_ENV_ORIGINAL_VALUE'}}
    $pairs.Add('CNG_UDP_TAIL_STAGE',$TailDirectory);$pairs.Add('CNG_UDP_TAIL_NONCE',$Nonce)
    $builder=New-Object Text.StringBuilder
    foreach($entry in $pairs.GetEnumerator()){$null=$builder.Append($entry.Key).Append('=').Append($entry.Value).Append([char]0)}
    $null=$builder.Append([char]0);return $builder.ToString()
}
function Read-UdpTailPlanBytes {
    param([string]$Path)
    $null=Assert-UdpTailPath $Path;$info=Get-Item -LiteralPath $Path -Force
    if($info.PSIsContainer -or $info.Length -lt 1 -or $info.Length -gt 8192){throw 'UDP_TAIL_PLAN_SIZE'}
    $bytes=[IO.File]::ReadAllBytes($Path)
    foreach($b in $bytes){if($b -gt 127){throw 'UDP_TAIL_PLAN_ENCODING'}}
    return [Text.Encoding]::ASCII.GetString($bytes)
}
function Assert-UdpTailNativePlan {
    param($Plan,[string]$Cmd,[int]$BudgetMs,$Context)
    if($Plan -isnot [hashtable] -or $Plan.Count -ne 3 -or $Context.Operation -cne 'Execute' -or $Context.BuildNonce -cnotmatch '^[a-f0-9]{32}\z' -or $Context.Nonce -cnotmatch '^[a-f0-9]{32}\z' -or
        $BudgetMs -ne 180000 -or $Cmd -cne (Join-Path $env:SystemRoot 'System32\cmd.exe')){throw 'UDP_TAIL_FIXED_NATIVE_RUN'}
    $expectedRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Execution-'+$Context.Nonce)
    foreach($pair in @(@('CmdPath','execute.cmd'),@('StdoutPath','candidate.stdout.txt'),@('StderrPath','candidate.stderr.txt'))){
        if(-not $Plan.ContainsKey($pair[0]) -or $Plan[$pair[0]] -cne (Join-Path $expectedRoot $pair[1])){throw 'UDP_TAIL_NATIVE_PLAN_BINDING'}
    }
    $exe=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-V4-Build-'+$Context.BuildNonce+'\build\CNG-A750P0-Diagnostic-V4.exe')
    $confirmation=Join-Path $expectedRoot 'confirmation.txt'
    $lines=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply <"{1}"' -f $exe,$confirmation),'exit /b %ERRORLEVEL%')
    if((Read-UdpTailPlanBytes $Plan.CmdPath) -cne (($lines -join "`r`n")+"`r`n") -or
        (Read-UdpTailPlanBytes $confirmation) -cne "A750 P0 DIAGNOSTIC V4 - ISOLATED VM ONLY`r`n"){throw 'UDP_TAIL_FIXED_COMMAND_BINDING'}
}
function ConvertFrom-UdpTailHex {
    param([string]$Hex,[int]$Length)
    if($Length -lt 1 -or $Length -gt 4096 -or $Hex.Length -ne 2*$Length -or $Hex -cnotmatch '^[A-F0-9]+\z'){throw 'UDP_TAIL_PACKET_HEX'}
    $bytes=New-Object byte[] $Length
    for($i=0;$i -lt $Length;$i++){$bytes[$i]=[Convert]::ToByte($Hex.Substring(2*$i,2),16)}
    return ,$bytes
}
function Read-UdpTailSyntax {
    param([byte[]]$Bytes,[string]$Name,[string]$Nonce)
    if($Bytes.Length -lt 1 -or $Bytes.Length -gt 12288){throw 'UDP_TAIL_SIDECAR_SIZE'}
    foreach($b in $Bytes){if($b -gt 126 -or ($b -lt 32 -and $b -ne 10)){throw 'UDP_TAIL_SIDECAR_ASCII_LF'}}
    $text=[Text.Encoding]::ASCII.GetString($Bytes)
    $keys=@('schema','execution_nonce','process_id','process_created_filetime','identity','endpoint','socket_raw','canonical_packet_lf_bytes','canonical_packet_lf_hex',
        'exchange_attempted','exchange_started_tick','exchange_finished_tick','exchange_started_filetime','exchange_finished_filetime','tail_attempted','tail_query_count',
        'tail_api_return','tail_api_wsa_error','tail_value_initial','tail_value_raw','tail_optlen_input','tail_optlen_output','tail_value_available',
        'tail_started_tick','tail_finished_tick','tail_started_filetime','tail_finished_filetime','close_reached','close_before_tick','close_before_filetime','strict_verdict_changed','production_authorized')
    if(-not $text.EndsWith("`n")){throw 'UDP_TAIL_SIDECAR_LINES'}
    $lines=$text.Substring(0,$text.Length-1).Split([char]10)
    if($lines.Count -ne $keys.Count){throw 'UDP_TAIL_SIDECAR_LINES'}
    $values=@{}
    for($i=0;$i -lt $keys.Count;$i++){
        $prefix=$keys[$i]+'=';if(-not $lines[$i].StartsWith($prefix,[StringComparison]::Ordinal)){throw 'UDP_TAIL_SIDECAR_KEYS'}
        $values[$keys[$i]]=$lines[$i].Substring($prefix.Length)
    }
    if($values.schema -cne 'CNG_UDP_TAIL_V1' -or $values.execution_nonce -cne $Nonce -or $Nonce -cnotmatch '^[a-f0-9]{32}\z'){throw 'UDP_TAIL_SIDECAR_NONCE'}
    $uint32=@('process_id','tail_query_count','tail_api_wsa_error')
    $signed=@('tail_api_return','tail_value_initial','tail_value_raw','tail_optlen_input','tail_optlen_output')
    $bools=@('exchange_attempted','tail_attempted','tail_value_available','close_reached','strict_verdict_changed','production_authorized')
    foreach($key in @('process_id','process_created_filetime','canonical_packet_lf_bytes','exchange_started_tick','exchange_finished_tick','exchange_started_filetime','exchange_finished_filetime',
        'tail_query_count','tail_api_wsa_error','tail_started_tick','tail_finished_tick','tail_started_filetime','tail_finished_filetime','close_before_tick','close_before_filetime')){
        [uint64]$n=0
        if($values[$key] -cnotmatch '^(?:0|[1-9][0-9]{0,19})\z' -or -not [uint64]::TryParse($values[$key],[ref]$n) -or ($uint32 -ccontains $key -and $n -gt [uint32]::MaxValue)){throw 'UDP_TAIL_SIDECAR_UNSIGNED'}
    }
    foreach($key in $signed){[int]$n=0;if($values[$key] -cnotmatch '^(?:0|-?[1-9][0-9]{0,9})\z' -or -not [int]::TryParse($values[$key],[ref]$n)){throw 'UDP_TAIL_SIDECAR_SIGNED'}}
    foreach($key in $bools){if($values[$key] -cnotmatch '^[01]\z'){throw 'UDP_TAIL_SIDECAR_BOOLEAN'}}
    if($values.process_id -ceq '0' -or $values.process_created_filetime -ceq '0' -or
        $Name -cne ('udp-tail-'+$values.process_id+'-'+$values.process_created_filetime+'.txt') -or
        $values.identity -cnotin @('TARGET','NONTARGET') -or $values.endpoint -cnotin @('UDP4_7898','UDP6_7898') -or
        $values.socket_raw -cnotmatch '^[A-F0-9]{16}\z' -or $values.strict_verdict_changed -cne '0' -or $values.production_authorized -cne '0'){throw 'UDP_TAIL_SIDECAR_IDENTITY'}
    if([uint64]$values.canonical_packet_lf_bytes -lt 1 -or [uint64]$values.canonical_packet_lf_bytes -gt 4096){throw 'UDP_TAIL_PACKET_SIZE'}
    $packet=ConvertFrom-UdpTailHex $values.canonical_packet_lf_hex ([int]$values.canonical_packet_lf_bytes)
    foreach($b in $packet){if($b -gt 126 -or ($b -lt 32 -and $b -ne 10)){throw 'UDP_TAIL_PACKET_ASCII_LF'}}
    if($packet[-1] -ne 10){throw 'UDP_TAIL_PACKET_ASCII_LF'}
    $packetLines=[Text.Encoding]::ASCII.GetString($packet).Split([char]10)
    if($packetLines.Count -ne 21 -or $packetLines[0] -cne ('CNG_PROBE_DIAGNOSTICS=V2 identity='+$values.identity) -or
        $packetLines[1] -cne ('endpoint='+$values.endpoint) -or $packetLines[3] -cne ('socket_raw='+$values.socket_raw)){
        throw 'UDP_TAIL_PACKET_METADATA'
    }
    return @{Name=$Name;ProcessId=$values.process_id;ProcessCreatedFileTime=$values.process_created_filetime;Identity=$values.identity;Endpoint=$values.endpoint;
        CanonicalPacketLfBytes=$packet.Length;CanonicalPacketLfSha256=Get-UdpTailSha256 $packet;RawPacketCapturedBytes=$null;RawPacketCapturedSha256=$null}
}
function Test-UdpTailSafeRead {
    param($Native,$Context)
    # Frozen NativeJob sets ContainmentVerified only after Drain(job) and closes
    # every inherited output handle before returning. That is the Job-empty/EOF gate.
    try{
        if($null -eq $Native -or -not (Test-UdpTailBoolean $Native.RequiresExactVmEmergencyOff $false) -or
            $null -eq $Context -or -not (Test-UdpTailBoolean $Context.Attempted $true) -or $null -eq $Context.Child -or
            -not (Test-UdpTailBoolean $Context.Child.Started $true) -or -not (Test-UdpTailBoolean $Context.Child.ContainmentVerified $true) -or
            $null -eq $Native.Command -or -not (Test-UdpTailBoolean $Native.Command.Started $true) -or -not (Test-UdpTailBoolean $Native.Command.ContainmentVerified $true) -or
            $null -eq $Native.RawTextEvidence -or -not (Test-UdpTailBoolean $Native.RawTextEvidence.Complete $true) -or @($Native.RawTextEvidence.Files).Count -ne 2){return $false}
        foreach($name in @('candidate.stdout.txt','candidate.stderr.txt')){
            $rows=@($Native.RawTextEvidence.Files|Where-Object {$_.Name -ceq $name})
            if($rows.Count -ne 1){return $false};$row=$rows[0]
            if($row.State -cne 'Captured' -or -not (Test-UdpTailBoolean $row.Partial $false) -or -not (Test-UdpTailBoolean $row.Truncated $false) -or
                -not (Test-UdpTailInteger $row.CapturedBytes 0 2097152) -or $row.CapturedSha256 -cnotmatch '^[A-F0-9]{64}\z'){return $false}
            $bytes=[Convert]::FromBase64String($row.ContentBase64)
            if($bytes.Length -ne $row.CapturedBytes -or $row.ObservedBytes -ne $row.CapturedBytes -or $row.ObservedBytesAfter -ne $row.CapturedBytes -or (Get-UdpTailSha256 $bytes) -cne $row.CapturedSha256){return $false}
        }
        return $true
    }catch{return $false}
}
function Get-UdpTailRawEvidence {
    param([string]$Directory,[string]$Nonce,[bool]$Safe)
    $e=@{Schema='CNG_A750P0_UDP_TAIL_INLINE_RAW_V1';ExecutionNonce=$Nonce;PerFileLimitBytes=12288;TotalLimitBytes=147456;TotalCapturedBytes=0L;
        Files=@();Complete=$false;Error=$null;ReadAttempted=$false;PacketEvidence=@()}
    if(-not $Safe){$e.Error='UDP_TAIL_READ_UNSAFE';return $e}
    $e.ReadAttempted=$true
    $streams=New-Object 'Collections.Generic.List[object]'
    try{
        $null=Assert-UdpTailPath $Directory
        $directoryInfo=Get-Item -LiteralPath $Directory -Force
        if(-not $directoryInfo.PSIsContainer -or ($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TAIL_STAGE_NOT_ORDINARY'}
        $entries=@(Get-ChildItem -LiteralPath $Directory -Force|Sort-Object Name -CaseSensitive)
        if($entries.Count -ne 12){throw 'UDP_TAIL_FILE_SET'}
        $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach($entry in $entries){
            if($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                ($null -ne $entry.PSObject.Properties['LinkType'] -and -not [string]::IsNullOrEmpty([string]$entry.PSObject.Properties['LinkType'].Value)) -or
                $entry.Name -cnotmatch '^udp-tail-[1-9][0-9]{0,9}-[1-9][0-9]{0,19}\.txt\z' -or -not $seen.Add($entry.Name)){throw 'UDP_TAIL_FILE_SET'}
            $path=Join-Path $Directory $entry.Name;$null=Assert-UdpTailPath $path
            # No write/delete sharing: capture only an already closed publication.
            $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$streams.Add($stream)
            if($stream.Length -lt 1 -or $stream.Length -gt 12288){throw 'UDP_TAIL_FILE_BOUND'}
            $raw=Read-V4BoundedStream $stream 12288
            $row=@{Name=$entry.Name;State='Captured';ObservedBytes=$raw.ObservedBytes;CapturedBytes=$raw.Bytes.Length;CapturedSha256=Get-UdpTailSha256 $raw.Bytes;
                ContentBase64=[Convert]::ToBase64String($raw.Bytes);Partial=$raw.Partial;Truncated=$raw.Truncated;Error=$raw.Error}
            $e.Files+=@($row);$e.TotalCapturedBytes+=$raw.Bytes.Length
            if($raw.Partial -or $raw.Truncated -or $e.TotalCapturedBytes -gt 147456){throw 'UDP_TAIL_RAW_INCOMPLETE'}
            $e.PacketEvidence+=@(Read-UdpTailSyntax $raw.Bytes $entry.Name $Nonce)
        }
        $after=@(Get-ChildItem -LiteralPath $Directory -Force)
        if($after.Count -ne 12){throw 'UDP_TAIL_FILE_SET_CHANGED'}
        foreach($entry in $after){if(-not $seen.Contains($entry.Name) -or $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UDP_TAIL_FILE_SET_CHANGED'}}
        $e.Complete=$true
    }catch{$e.Error=Limit-UdpTailError $_.Exception.Message}
    finally{foreach($stream in $streams){try{$stream.Dispose()}catch{$e.Complete=$false;$e.Error='UDP_TAIL_READ_CLOSE'}}}
    return $e
}
function Get-UdpTailNativePacketHashes {
    param($Native)
    # Hash original output_hex bytes verbatim. This projection deliberately does
    # not assert frozen Parse/Format equivalence or assign a tail invocation.
    $empty=@{}
    try{
        $rows=@($Native.RawTextEvidence.Files|Where-Object {$_.Name -ceq 'candidate.stdout.txt'})
        if($rows.Count -ne 1){return ,$empty}
        $bytes=[Convert]::FromBase64String($rows[0].ContentBase64)
        if($bytes.Length -ne $rows[0].CapturedBytes -or (Get-UdpTailSha256 $bytes) -cne $rows[0].CapturedSha256){return ,$empty}
        $text=(New-Object Text.UTF8Encoding($false,$true)).GetString($bytes)
        $matches=[regex]::Matches($text,'(?m)^A750P0_DIAGNOSTIC_V4_PROBE phase=[012] invocation=(0|[1-9][0-9]?) pid=([1-9][0-9]{0,9}) creation_filetime=([1-9][0-9]{0,19}) [^\r\n]* output_hex=([A-F0-9]{2,8192})\r?$')
        if($matches.Count -ne 30){return ,$empty}
        $found=@{};$invocations=New-Object 'Collections.Generic.HashSet[int]'
        foreach($match in $matches){
            $inv=[int]$match.Groups[1].Value;$pidValue=0L;[uint64]$creation=0
            if($inv -gt 29 -or -not $invocations.Add($inv) -or -not [long]::TryParse($match.Groups[2].Value,[ref]$pidValue) -or $pidValue -gt [uint32]::MaxValue -or
                -not [uint64]::TryParse($match.Groups[3].Value,[ref]$creation)){return ,$empty}
            $key=$match.Groups[2].Value+'-'+$match.Groups[3].Value
            if($found.ContainsKey($key)){return ,$empty}
            $hex=$match.Groups[4].Value
            if($hex.Length%2){return ,$empty}
            $raw=ConvertFrom-UdpTailHex $hex ($hex.Length/2)
            $found[$key]=@{Bytes=$raw.Length;Sha256=Get-UdpTailSha256 $raw}
        }
        return ,$found
    }catch{return ,$empty}
}
function New-UdpTailEmptyStage {
    param([string]$Path)
    $null=Assert-UdpTailPath $Path
    if(Test-Path -LiteralPath $Path){throw 'UDP_TAIL_STAGE_ALREADY_EXISTS'}
    [IO.Directory]::CreateDirectory($Path)|Out-Null
    if(@(Get-ChildItem -LiteralPath $Path -Force).Count){throw 'UDP_TAIL_STAGE_NOT_EMPTY'}
}
function Invoke-UdpTailGuest {
    param([string]$Operation,[string]$Root,[string]$RequestHash,[string]$ExecNonce='', [string]$ExeHash='', [string]$BuildHash='')
    $result=@{Schema='CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1';Mode=$Operation;BuildNonce=$null;ExecutionNonce=$ExecNonce;
        RequestSha256=$RequestHash;RequestRoot=$Root;ApprovalReference=$null;Sources=@();Before=$null;After=$null;PostGuestGuardPassed=$false;
        Toolchain=@();Artifacts=@();ToolBindings=@();AppIdQueries=@();GeneratedBindings=$null;ToolsBuildOnlyCompleted=$false;BuildOnlyCompleted=$false;
        ExecutionRequested=($Operation -ceq 'Execute');ExecutionCommandStarted=$false;ToolExecutionCount=$(if($Operation -ceq 'Execute'){$null}else{0});Command=$null;RawTextEvidence=$null;Native=$null;
        PrimaryError=$null;CleanupErrors=@();Classification='NOT_STARTED';RequiresExactVmEmergencyOff=$false;EvidenceDirectory=$null;ResultFileIdentity=$null;
        TailRawEvidence=$null;TailPacketEvidence=@();TailRawCaptureComplete=$false;TailCaptureComplete=$false;TailAssociationComplete=$false;TailValuesAvailable=$null;
        NeedsOfflineReview=($Operation -ceq 'Execute');AutomaticRetryCount=0;AuditPolicyChanged=$false;ProductionAuthorized=$false;StrictVerdictChanged=$false}
    $pins=New-Object 'Collections.Generic.List[object]';$cleanup=New-Object 'Collections.Generic.List[string]'
    $owned=$false;$directory=$null;$plan=$null;$context=$null;$request=$null;$childInvoked=$false;$imported=$false
    try{
        Assert-UdpTailArguments $Operation $RequestHash $ExecNonce $ExeHash $BuildHash
        $request=Read-UdpTailRequest $Root $RequestHash $Operation $pins
        $result.BuildNonce=$request.BuildNonce;$result.ApprovalReference=$request.ApprovalReference;$result.Sources=@($request.Sources)
        Import-UdpTailLibraries $Root;$imported=$true
        $result.Before=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.Before
        Assert-UdpTailSources $Root $request.Sources $pins
        if($Operation -ceq 'ToolsBuildOnly'){
            $directory=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+$request.BuildNonce)
            New-V4OwnedDirectory $directory @{Schema='CNG_A750P0_UDP_TAIL_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;RequestSha256=$RequestHash} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            [IO.Directory]::CreateDirectory((Join-Path $directory 'source\wfp_lab'))|Out-Null
            [IO.Directory]::CreateDirectory((Join-Path $directory 'build'))|Out-Null
            foreach($row in $request.Sources){Write-V4NewBytes (Join-Path $directory ('source\'+$row.Name.Replace('/','\'))) ([IO.File]::ReadAllBytes((Join-Path $Root $row.Name.Replace('/','\'))))}
            Assert-UdpTailSources $Root $request.Sources $pins (Join-Path $directory 'source')
            $toolchain=Get-DiagnosticToolchain;$result.Toolchain=@($toolchain.Identities)
            foreach($id in $toolchain.Identities){$pins.Add([IO.File]::Open($id.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))}
            $plan=New-UdpTailToolsPlan $directory $toolchain
            Write-V4NewBytes $plan.CmdPath ([Text.Encoding]::ASCII.GetBytes(($plan.Lines -join "`r`n")+"`r`n"))
            $childInvoked=$true;$child=Invoke-DiagnosticChildJob $plan $toolchain.Paths.Cmd (New-DiagnosticChildEnvironment) 180000
            $result.Command=ConvertTo-V4CommandResult $child
            if(-not $child.Started -or -not $child.ContainmentVerified -or $child.TimedOut -or $null -ne $child.PrimaryError -or @($child.CleanupErrors).Count -or $child.ExitCode -ne 0){throw 'UDP_TAIL_TOOLS_BUILD_FAILED'}
            foreach($artifact in $plan.Artifacts){
                $pins.Add([IO.File]::Open($artifact.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
                $id=Get-DiagnosticFileIdentity $artifact.Path $artifact.Role $artifact.Kind
                if($id.Bytes -lt 1 -or $id.Bytes -gt 8388608){throw 'UDP_TAIL_ARTIFACT_BOUND'};$result.Artifacts+=@($id)
            }
            for($i=0;$i -lt 3;$i++){
                $role=@('Target','NonTarget','Endpoint')[$i];$artifact=$result.Artifacts[3*$i];Assert-V4Pe ([IO.File]::ReadAllBytes($artifact.Path))
                $tool=@{Role=$role;Path=$artifact.Path;Bytes=$artifact.Bytes;Sha256=$artifact.Sha256}
                if($i -lt 2){
                    $app=Get-UdpTailAppId $tool.Path;$result.AppIdQueries+=@(@{Role=$role;ApiStatus=$app.ApiStatus;Bytes=$app.Bytes;Sha256=$app.Sha256})
                    if($app.ApiStatus -ne 0){throw 'UDP_TAIL_APPID_QUERY'};$tool.AppIdBytes=[long]$app.Bytes;$tool.AppIdSha256=$app.Sha256
                }
                $result.ToolBindings+=@($tool)
            }
            if($result.ToolBindings[0].Sha256 -ceq $result.ToolBindings[1].Sha256 -or $result.ToolBindings[0].AppIdSha256 -ceq $result.ToolBindings[1].AppIdSha256){throw 'UDP_TAIL_DISTINCT_IDENTITIES'}
            $binding=New-UdpTailBindingBytes $result.ToolBindings
            $result.GeneratedBindings=@{Bytes=$binding.Length;Sha256=Get-UdpTailSha256 $binding;ContentBase64=[Convert]::ToBase64String($binding)}
            $result.ToolsBuildOnlyCompleted=$true;$result.Classification='TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW'
        }else{
            $receipt=Assert-UdpTailToolReceipt $request $pins
            $v4=Assert-UdpTailDelegate $request $receipt $pins
            $result.ToolBindings=@($receipt.ToolBindings);$result.GeneratedBindings=$receipt.GeneratedBindings
            $suffix='Build-'+$request.BuildNonce;if($Operation -ceq 'Execute'){$suffix='Execution-'+$ExecNonce}
            $directory=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-UdpTail-Diagnostic-V1-'+$suffix)
            New-V4OwnedDirectory $directory @{Schema='CNG_A750P0_UDP_TAIL_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;ExecutionNonce=$ExecNonce;RequestSha256=$RequestHash} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            $context=@{Operation=$Operation;BuildNonce=$v4.BuildNonce;Nonce=$ExecNonce;Attempted=$false;Child=$null;TailDirectory=$null}
            if($Operation -ceq 'Execute'){
                $context.TailDirectory=Join-Path $directory 'tail';$null=Assert-UdpTailPath $context.TailDirectory
                New-UdpTailEmptyStage $context.TailDirectory
            }
            $script:UdpTailContext=$context
            $result.Native=Invoke-DiagnosticV4Guest $Operation $request.V4Package.Root $request.V4Package.RequestSha256 $ExecNonce $ExeHash $BuildHash
            $result.Classification=$result.Native.Classification;$result.PrimaryError=$result.Native.PrimaryError
            $result.CleanupErrors=@($result.Native.CleanupErrors);$result.Command=$result.Native.Command;$result.RawTextEvidence=$result.Native.RawTextEvidence
            $result.Artifacts=@($result.Native.Artifacts);$result.BuildOnlyCompleted=$result.Native.BuildOnlyCompleted
            $result.ExecutionCommandStarted=$result.Native.ExecutionCommandStarted;$result.RequiresExactVmEmergencyOff=$result.Native.RequiresExactVmEmergencyOff
        }
    }catch{$result.PrimaryError=Limit-UdpTailError $_.Exception.Message}
    finally{
        if($childInvoked -and ($null -eq $result.Command -or -not $result.Command.ContainmentVerified)){$result.RequiresExactVmEmergencyOff=$true}
        if($null -ne $context -and $context.Attempted -and ($null -eq $context.Child -or -not $context.Child.ContainmentVerified)){$result.RequiresExactVmEmergencyOff=$true}
        if($Operation -ceq 'Execute'){
            $safe=$false;if($null -ne $context){$safe=Test-UdpTailSafeRead $result.Native $context}
            $tailDirectory='';if($null -ne $context){$tailDirectory=[string]$context.TailDirectory}
            $result.TailRawEvidence=Get-UdpTailRawEvidence $tailDirectory $ExecNonce $safe
            $result.TailRawCaptureComplete=$result.TailRawEvidence.Complete;$result.TailPacketEvidence=@($result.TailRawEvidence.PacketEvidence)
            if($safe){
                $rawHashes=Get-UdpTailNativePacketHashes $result.Native
                foreach($row in $result.TailPacketEvidence){
                    $key=$row.ProcessId+'-'+$row.ProcessCreatedFileTime
                    if($rawHashes.ContainsKey($key)){$row.RawPacketCapturedBytes=$rawHashes[$key].Bytes;$row.RawPacketCapturedSha256=$rawHashes[$key].Sha256}
                }
            }
        }
        if($imported){try{$result.After=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.After;$result.PostGuestGuardPassed=$true}catch{$cleanup.Add('GUEST_POST_GUARD:'+(Limit-UdpTailError $_.Exception.Message))}}
        if($Operation -ceq 'ToolsBuildOnly' -and $owned){
            $names=@('build.stdout.txt','build.stderr.txt','build\target-imports.txt','build\nontarget-imports.txt','build\endpoint-imports.txt','winsock-exports.txt')
            $result.RawTextEvidence=Get-V4RawEvidence $directory $names 262144 $RequestHash $result.BuildNonce $true
            if(-not $result.RawTextEvidence.Complete){$cleanup.Add('RAW_TEXT_EVIDENCE_INCOMPLETE')}
        }
        foreach($pin in $pins){try{$pin.Dispose()}catch{$cleanup.Add('PIN_DISPOSE:'+(Limit-UdpTailError $_.Exception.Message))}}
        $result.CleanupErrors+=@($cleanup.ToArray())
        if($result.RequiresExactVmEmergencyOff){$result.Classification='CONTAINMENT_UNVERIFIED'}
        if($owned){try{$path=Join-Path $directory 'result.json';Write-DiagnosticNewJson $path $result;$result.ResultFileIdentity=Get-DiagnosticFileIdentity $path 'PersistedResult' 'Evidence'}catch{$result.CleanupErrors+=('RESULT_PERSIST:'+(Limit-UdpTailError $_.Exception.Message))}}
        # Restore the saved frozen child function so a later import cannot inherit injection.
        if(Get-Command Invoke-UdpTailOriginalChild -CommandType Function -ErrorAction SilentlyContinue){Set-Item -Path Function:script:Invoke-DiagnosticChildJob -Value (Get-Command Invoke-UdpTailOriginalChild -CommandType Function).ScriptBlock}
        $script:UdpTailContext=$null
    }
    return $result
}
if($Mode -cne ''){Invoke-UdpTailGuest $Mode $RequestRoot $ExpectedRequestSha256 $ExecutionNonce $ExpectedExeSha256 $ExpectedBuildResultSha256}
