# Separate tcp_tuple diagnostic. No operation is selected by default.
# All subprocesses use the pinned shared NativeJob helper. HOST owns independent
# static review, VM isolation, result persistence and exact-VM emergency shutdown.
# Tools are compiled and queried for AppID only, never executed by this driver.
[CmdletBinding()]
param(
    [string]$Mode='', [string]$RequestRoot='', [string]$ExpectedRequestSha256='',
    [string]$ExecutionNonce='', [string]$ExpectedExeSha256='', [string]$ExpectedBuildResultSha256=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-TcpTupleSha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') } finally {$sha.Dispose()}
}
function Limit-TcpTupleError { param([string]$Message); if($Message.Length -gt 512){return $Message.Substring(0,498)+'...[truncated]'};return $Message }
function Assert-TcpTuplePath {
    param([string]$Path)
    if($Path -cnotmatch '^C:\\' -or $Path.Substring(2).Contains(':') -or $Path.Contains('/') -or
        $Path -match '[%!^&|<>"\x00-\x1f\x7f]' -or $Path -match '[\\/](?:[ .]|[^\\/]*[ .])(?:[\\/]|$)') {throw 'TcpTuple_LOCAL_PATH'}
    $full=[IO.Path]::GetFullPath($Path)
    if($Path -cne $full.TrimEnd('\')) {throw 'TcpTuple_CANONICAL_PATH'}
    $cursor=$full
    while($cursor) {
        if(Test-Path -LiteralPath $cursor) {
            if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'TcpTuple_REPARSE_PATH'}
        }
        $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
    }
    return $full
}
function Assert-TcpTuplePropertySet {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('TcpTuple_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('TcpTuple_SHAPE_'+$Label)}}
}
function Import-TcpTupleBuildLibrary {
    param([string]$Path)
    $null=Assert-TcpTuplePath $Path
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-TcpTupleSha256 $raw) -cne '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568'){throw 'TcpTuple_BUILD_LIBRARY_PIN'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput(([Text.Encoding]::UTF8.GetString($raw)),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'TcpTuple_BUILD_LIBRARY_PARSE'}
    $wanted=@('Get-DiagnosticSha256','Limit-DiagnosticError','Assert-DiagnosticLocalPath','Get-DiagnosticFileIdentity',
        'Get-DiagnosticGuestFacts','Assert-DiagnosticGuestFacts','Write-DiagnosticNewJson','Get-DiagnosticToolchain',
        'New-DiagnosticChildEnvironment','Initialize-DiagnosticNativeJob','Invoke-DiagnosticChildJob','ConvertTo-DiagnosticResidualRecord')
    $functions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
    foreach($name in $wanted) {
        $matches=@($functions|Where-Object {$_.Name -ceq $name})
        if($matches.Count -ne 1){throw 'TcpTuple_BUILD_LIBRARY_FUNCTION_SET'}
        # Import only named definitions into script scope, never the entry body.
        $definition=$matches[0].Extent.Text -creplace ('^function '+[regex]::Escape($name)),('function script:'+$name)
        . ([scriptblock]::Create($definition))
    }
}
function New-TcpTupleOwnedDirectory {
    param([string]$Path,$Owner,[string]$Sid)
    $null=Assert-TcpTuplePath $Path
    $reservation=[IO.File]::Open($Path+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        if(Test-Path -LiteralPath $Path){throw 'TcpTuple_NONCE_ALREADY_USED'}
        $acl=New-Object Security.AccessControl.DirectorySecurity
        $ownerSid=New-Object Security.Principal.SecurityIdentifier($Sid)
        $acl.SetOwner($ownerSid);$acl.SetAccessRuleProtection($true,$false)
        foreach($principal in @($ownerSid,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
            $rule=New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        # .NET Framework exposes the ACL overload on Directory; modern .NET
        # exposes the same atomic ACL creation through FileSystemAclExtensions.
        if($PSVersionTable.PSEdition -ceq 'Core') {
            [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($Path)),$acl)
        } else {
            [IO.Directory]::CreateDirectory($Path,$acl)|Out-Null
        }
        Write-DiagnosticNewJson (Join-Path $Path 'owner.json') $Owner
    } finally {$reservation.Dispose()}
}
function Write-TcpTupleNewBytes {
    param([string]$Path,[byte[]]$Bytes)
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush()}finally{$stream.Dispose()}
}
function Assert-TcpTuplePe {
    param([byte[]]$Bytes)
    if($Bytes.Length -lt 512 -or $Bytes.Length -gt 8388608 -or $Bytes[0] -ne 77 -or $Bytes[1] -ne 90){throw 'TcpTuple_PE_DOS'}
    $pe=[BitConverter]::ToUInt32($Bytes,60)
    if($pe -lt 64 -or $pe -gt $Bytes.Length-264 -or [BitConverter]::ToUInt32($Bytes,$pe) -ne 17744 -or
        [BitConverter]::ToUInt16($Bytes,$pe+4) -ne 34404){throw 'TcpTuple_PE_AMD64'}
    $optional=$pe+24;$size=[BitConverter]::ToUInt16($Bytes,$pe+20);$count=[BitConverter]::ToUInt16($Bytes,$pe+6)
    $table=$optional+$size
    if($count -lt 1 -or $size -lt 112 -or $table+[uint64]$count*40 -gt $Bytes.Length -or
        ([BitConverter]::ToUInt16($Bytes,$pe+22)-band 2) -ne 2 -or [BitConverter]::ToUInt16($Bytes,$optional) -ne 523 -or
        [BitConverter]::ToUInt16($Bytes,$optional+68) -ne 3 -or ([BitConverter]::ToUInt16($Bytes,$optional+70)-band 352) -ne 352){throw 'TcpTuple_PE_MITIGATIONS'}
    $entry=[BitConverter]::ToUInt32($Bytes,$optional+16);$found=$false
    for($i=0;$i -lt $count;$i++) {
        $offset=$table+$i*40;$start=[BitConverter]::ToUInt32($Bytes,$offset+12)
        $length=[Math]::Max([BitConverter]::ToUInt32($Bytes,$offset+8),[BitConverter]::ToUInt32($Bytes,$offset+16))
        if($entry -ne 0 -and $entry -ge $start -and [uint64]$entry -lt [uint64]$start+$length -and ([BitConverter]::ToUInt32($Bytes,$offset+36)-band 536870912)){ $found=$true }
    }
    if(-not $found){throw 'TcpTuple_PE_EXECUTABLE_ENTRY'}
}
function Read-TcpTupleBoundedStream {
    param($Stream,[int]$Limit)
    if($Limit -lt 1 -or $Limit -gt 2097152){throw 'TcpTuple_RAW_LIMIT'}
    $before=[long]$Stream.Length
    if($before -lt 0){throw 'TcpTuple_RAW_LENGTH'}
    $length=[int][Math]::Min($before,$Limit);$bytes=New-Object byte[] $length;$offset=0;$errorText=$null;$after=$null
    try {
        while($offset -lt $length) {
            $read=$Stream.Read($bytes,$offset,$length-$offset)
            if($read -le 0){$errorText='TcpTuple_RAW_SHORT_READ';break}
            if($read -gt $length-$offset){throw 'TcpTuple_RAW_READ_COUNT'}
            $offset+=$read
        }
    } catch {$errorText=Limit-TcpTupleError $_.Exception.Message}
    try {$after=[long]$Stream.Length;if($after -ne $before -and $null -eq $errorText){$errorText='TcpTuple_RAW_LENGTH_CHANGED'}}
    catch {if($null -eq $errorText){$errorText=Limit-TcpTupleError $_.Exception.Message}}
    if($offset -ne $bytes.Length) {
        $prefix=New-Object byte[] $offset;if($offset){[Array]::Copy($bytes,$prefix,$offset)};$bytes=$prefix
    }
    return @{Bytes=$bytes;ObservedBytes=$before;ObservedBytesAfter=$after
        Partial=($null -ne $errorText);Truncated=($before -gt $Limit -or ($null -ne $after -and $after -gt $Limit));Error=$errorText}
}
function ConvertTo-TcpTupleCommandResult {
    param($Child)
    return @{Started=$Child.Started;ProcessId=$Child.ProcessId;CreationFileTime=$Child.CreationFileTime
        ExitCode=$Child.ExitCode;TimedOut=$Child.TimedOut;ContainmentVerified=$Child.ContainmentVerified;PrimaryError=$Child.PrimaryError
        CleanupErrors=@($Child.CleanupErrors);ResidualProcesses=(ConvertTo-DiagnosticResidualRecord $Child.ResidualProcesses)}
}
function Get-TcpTupleExecutionDisposition {
    param($Command)
    if(-not $Command.Started){return 'COMMAND_NOT_STARTED'}
    if(-not $Command.ContainmentVerified){return 'CONTAINMENT_UNVERIFIED'}
    if($Command.TimedOut){return 'TIMED_OUT_CONTAINED'}
    if($null -ne $Command.PrimaryError -or @($Command.CleanupErrors).Count){return 'PROCESS_FAILURE_CONTAINED'}
    if($Command.ExitCode -eq 3){return 'BEHAVIOR_MATCHED_INCONCLUSIVE'}
    if($Command.ExitCode -eq 2){return 'DIAGNOSTIC_FAILED_CONTAINED'}
    return 'UNEXPECTED_EXIT_CONTAINED'
}

function Test-TcpTupleInteger {
    param($Value,[long]$Minimum,[long]$Maximum)
    return $Value -is [ValueType] -and $Value -isnot [bool] -and
        [decimal]$Value -ge $Minimum -and [decimal]$Value -le $Maximum -and
        [decimal]$Value -eq [Math]::Floor([decimal]$Value)
}
function Assert-TcpTupleArguments {
    param([string]$Operation,[string]$Hash,[string]$Nonce,[string]$ExeHash,[string]$BuildHash)
    if($Operation -cnotin @('ToolsBuildOnly','BuildOnly','Execute') -or $Hash -cnotmatch '^[A-F0-9]{64}$') {throw 'TcpTuple_OPERATION_ARGUMENTS'}
    if($Operation -ceq 'Execute') {
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $ExeHash -cnotmatch '^[A-F0-9]{64}$' -or $BuildHash -cnotmatch '^[A-F0-9]{64}$') {throw 'TcpTuple_EXECUTION_ARGUMENTS'}
    } elseif($Nonce -cne '' -or $ExeHash -cne '' -or $BuildHash -cne '') {throw 'TcpTuple_BUILD_CANNOT_EXECUTE'}
}
function Get-TcpTupleSourceNames {
    return @(
        'wfp_lab/CNG-WfpLab-A750P0-TcpTuple-Diagnostic-V1.cpp',
        'wfp_lab/CNG-TcpTupleProbe-Diagnostic-V1.cpp',
        'a750p0_tcp_tuple_probe_v1.hpp','a750p0_tcp_tuple_experiment_v1.hpp',
        'a750p0_tcp_tuple_listener_v1.hpp','a750p0_tcp_tuple_listener_windows_v1.hpp',
        'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp',
        'a750p0_diagnostic_experiment.hpp','a750p0_endpoint_drain.hpp','a750p0_matrix.hpp',
        'a750p0_probe_diagnostics_v2.hpp','a750p0_sixkey_recovery.hpp',
        'a750p0_endpoint_snapshot_v1_windows.hpp','a750p0_endpoint_snapshot_v1.hpp',
        'a750p0_sixkey_recovery_windows.hpp','a750p0_supervised_worker_windows.hpp',
        'a750p0_owned_listener_windows.hpp','a750p0_event_attribution_windows.hpp','a750p0_event_attribution.hpp'
    )
}
function Assert-TcpTupleRequestValue {
    param($Request,[string]$Operation)
    Assert-TcpTuplePropertySet $Request @('Schema','BuildNonce','ApprovalReference','Sources','Bindings','Tools') 'REQUEST'
    if($Request.Schema -isnot [string] -or $Request.BuildNonce -isnot [string] -or $Request.ApprovalReference -isnot [string] -or $Request.Schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_REQUEST_V1' -or
        $Request.BuildNonce -cnotmatch '^[a-f0-9]{32}$' -or
        $Request.ApprovalReference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}$'){throw 'TcpTuple_REQUEST_BINDING'}
    $names=@(Get-TcpTupleSourceNames)
    if($Request.Sources -isnot [Array] -or @($Request.Sources).Count -ne $names.Count){throw 'TcpTuple_SOURCE_SET'}
    $total=0L
    for($i=0;$i -lt $names.Count;$i++) {
        $row=$Request.Sources[$i];Assert-TcpTuplePropertySet $row @('Name','Bytes','Sha256') 'SOURCE'
        if($row.Name -isnot [string] -or $row.Sha256 -isnot [string] -or $row.Name -cne $names[$i] -or -not (Test-TcpTupleInteger $row.Bytes 1 524288) -or
            $row.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TcpTuple_SOURCE_PIN'}
        $total+=[long]$row.Bytes
    }
    if($total -gt 4194304){throw 'TcpTuple_SOURCE_TOTAL_BOUND'}
    if($Operation -ceq 'ToolsBuildOnly') {
        if($null -ne $Request.Bindings -or $Request.Tools -isnot [Array] -or @($Request.Tools).Count){throw 'TcpTuple_TOOLS_BUILD_CANNOT_BIND_WRITER'}
        return
    }
    if($Operation -cnotin @('BuildOnly','Execute')){throw 'TcpTuple_OPERATION_ARGUMENTS'}
    Assert-TcpTuplePropertySet $Request.Bindings @('Bytes','Sha256') 'BINDINGS'
    if($Request.Bindings.Sha256 -isnot [string] -or -not (Test-TcpTupleInteger $Request.Bindings.Bytes 1 16384) -or $Request.Bindings.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TcpTuple_BINDINGS_PIN'}
    if($Request.Tools -isnot [Array] -or @($Request.Tools).Count -ne 2){throw 'TcpTuple_TOOL_SET'}
    $roles=@('Target','NonTarget');$roots=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    for($i=0;$i -lt 2;$i++) {
        $row=$Request.Tools[$i]
        Assert-TcpTuplePropertySet $row @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'TOOL'
        if($row.Role -isnot [string] -or $row.Path -isnot [string] -or $row.Sha256 -isnot [string] -or $row.AppIdSha256 -isnot [string] -or $row.Role -cne $roles[$i] -or -not (Test-TcpTupleInteger $row.Bytes 512 2097152) -or
            $row.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TcpTuple_TOOL_PIN'}
        $path=Assert-TcpTuplePath ([string]$row.Path)
        if([IO.Path]::GetFileName($path) -cne ('CNG-TcpTupleProbe-Diagnostic-V1-'+$roles[$i]+'.exe')){throw 'TcpTuple_TOOL_PATH'}
        $build=[IO.Path]::GetDirectoryName($path);$stage=[IO.Path]::GetDirectoryName($build)
        if([IO.Path]::GetFileName($build) -cne 'build' -or
            [IO.Path]::GetFileName($stage) -cnotmatch '^CNG-A750P0-Diagnostic-Preparation-[a-f0-9]{32}$' -or
            [IO.Path]::GetDirectoryName($stage) -cne $env:LOCALAPPDATA){throw 'TcpTuple_TOOL_PATH'}
        $null=$roots.Add($build)
        if(-not (Test-TcpTupleInteger $row.AppIdBytes 2 8192) -or [decimal]$row.AppIdBytes%2 -ne 0 -or
            $row.AppIdSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'TcpTuple_APPID_PIN'}
    }
    if($roots.Count -ne 1 -or $Request.Tools[0].Sha256 -ceq $Request.Tools[1].Sha256 -or
        $Request.Tools[0].AppIdSha256 -ceq $Request.Tools[1].AppIdSha256){throw 'TcpTuple_DISTINCT_PROBE_IDENTITIES'}
    $generated=New-TcpTupleBindingBytes $Request.Tools
    if($generated.Length -ne $Request.Bindings.Bytes -or (Get-TcpTupleSha256 $generated) -cne $Request.Bindings.Sha256){throw 'TcpTuple_BINDINGS_CONTENT'}
}
function Read-TcpTupleRequest {
    param([string]$Root,[string]$Hash,[string]$Operation,$Pins)
    $Root=Assert-TcpTuplePath $Root;$path=Join-Path $Root 'request.json';$null=Assert-TcpTuplePath $path
    $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$Pins.Add($pin)
    if($pin.Length -lt 1 -or $pin.Length -gt 32768){throw 'TcpTuple_REQUEST_SIZE'}
    $raw=[IO.File]::ReadAllBytes($path)
    if((Get-TcpTupleSha256 $raw) -cne $Hash){throw 'TcpTuple_REQUEST_HASH'}
    $request=(New-Object Text.UTF8Encoding($false,$true)).GetString($raw)|ConvertFrom-Json
    Assert-TcpTupleRequestValue $request $Operation
    $expected=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Package-'+$request.BuildNonce)
    if($Root -cne $expected){throw 'TcpTuple_REQUEST_ROOT'}
    $expectedNames=@('request.json','A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1','A750P0-DIAGNOSTIC-GUEST-BUILD.ps1')+@(Get-TcpTupleSourceNames)
    if($Operation -cne 'ToolsBuildOnly'){$expectedNames+=@('a750p0_diagnostic_guest_bindings.hpp')}
    $entries=@(Get-ChildItem -LiteralPath $Root -Recurse -Force)
    foreach($entry in $entries){if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'TcpTuple_PACKAGE_REPARSE'}}
    $files=@($entries|Where-Object {-not $_.PSIsContainer}|ForEach-Object {$_.FullName.Substring($Root.Length+1).Replace('\','/')})
    $dirs=@($entries|Where-Object {$_.PSIsContainer}|ForEach-Object {$_.FullName.Substring($Root.Length+1).Replace('\','/')})
    if($files.Count -ne $expectedNames.Count -or $dirs.Count -ne 1 -or $dirs[0] -cne 'wfp_lab'){throw 'TcpTuple_PACKAGE_FILE_SET'}
    foreach($name in $expectedNames){if($files -cnotcontains $name){throw 'TcpTuple_PACKAGE_FILE_SET'}}
    return $request
}
function New-TcpTupleBindingBytes {
    param([object[]]$Tools)
    if($Tools.Count -ne 2){throw 'TcpTuple_BINDINGS_TOOL_COUNT'}
    foreach($row in $Tools) {
        $null=Assert-TcpTuplePath $row.Path
        foreach($letter in $row.Path.ToCharArray()){if([int]$letter -gt 127){throw 'TcpTuple_BINDINGS_NONASCII'}}
        if($row.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or $row.AppIdSha256 -cnotmatch '^[A-F0-9]{64}$' -or
            -not (Test-TcpTupleInteger $row.AppIdBytes 2 8192) -or [decimal]$row.AppIdBytes%2 -ne 0){throw 'TcpTuple_BINDINGS_TOOL_VALUE'}
    }
    $target=$Tools[0];$other=$Tools[1]
    $lines=@('#pragma once','// Exact offline Guest TCP tuple diagnostic bindings.','namespace cng::p0::diagnostic_binding {',
        ('inline constexpr wchar_t kTargetPath[]=L"{0}";' -f $target.Path.Replace('\','\\')),
        ('inline constexpr wchar_t kNonTargetPath[]=L"{0}";' -f $other.Path.Replace('\','\\')),
        ('inline constexpr char kTargetSha256[]="{0}";' -f $target.Sha256),
        ('inline constexpr char kNonTargetSha256[]="{0}";' -f $other.Sha256),
        ('inline constexpr char kTargetAppIdSha256[]="{0}";' -f $target.AppIdSha256),
        ('inline constexpr char kNonTargetAppIdSha256[]="{0}";' -f $other.AppIdSha256),
        ('inline constexpr unsigned int kTargetAppIdBytes={0};' -f $target.AppIdBytes),
        ('inline constexpr unsigned int kNonTargetAppIdBytes={0};' -f $other.AppIdBytes),'}')
    return [Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n")
}
function Initialize-TcpTupleAppId {
    if('Cng.TcpTupleDiagnosticV1.ReadOnly' -as [type]){return}
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
namespace Cng.TcpTupleDiagnosticV1 {
 public sealed class Identity { public uint Bytes,ApiStatus; public string Sha256,Hex,ContentBase64; }
 public static class ReadOnly {
  [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
  [DllImport("Fwpuclnt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
  static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)] string file,out IntPtr appId);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern void FwpmFreeMemory0(ref IntPtr memory);
  public static Identity Get(string path) {
   IntPtr memory=IntPtr.Zero;
   try {
    uint code=FwpmGetAppIdFromFileName0(path,out memory);
    if(code!=0)throw new InvalidOperationException("TCP_TUPLE_APPID_READ_FAILED:"+code);
    if(memory==IntPtr.Zero)throw new InvalidOperationException("TCP_TUPLE_APPID_NULL");
    Blob blob=(Blob)Marshal.PtrToStructure(memory,typeof(Blob));
    if(blob.Size<2||blob.Size>8192||(blob.Size&1)!=0||blob.Data==IntPtr.Zero)throw new InvalidOperationException("TCP_TUPLE_APPID_BOUND");
    byte[] bytes=new byte[blob.Size];Marshal.Copy(blob.Data,bytes,0,bytes.Length);
    using(SHA256 sha=SHA256.Create())return new Identity {Bytes=blob.Size,ApiStatus=code,
     Sha256=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-",""),Hex=BitConverter.ToString(bytes).Replace("-",""),
     ContentBase64=Convert.ToBase64String(bytes)};
   }finally{if(memory!=IntPtr.Zero)FwpmFreeMemory0(ref memory);}
  }
 }
}
'@ -ErrorAction Stop|Out-Null
}
function Get-TcpTupleAppId {
    param([string]$Path)
    Initialize-TcpTupleAppId
    return [Cng.TcpTupleDiagnosticV1.ReadOnly]::Get($Path)
}
function Assert-TcpTupleInputs {
    param([string]$Root,$Request,$Pins,[string]$Operation,[string]$CopiedRoot='')
    $rows=@($Request.Sources)
    if($Operation -cne 'ToolsBuildOnly'){$rows+=@(@{Name='a750p0_diagnostic_guest_bindings.hpp';Bytes=$Request.Bindings.Bytes;Sha256=$Request.Bindings.Sha256})}
    foreach($row in $rows) {
        $path=Join-Path $Root $row.Name.Replace('/','\');$null=Assert-TcpTuplePath $path
        $Pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $identity=Get-DiagnosticFileIdentity $path $row.Name 'Source'
        if($identity.Bytes -ne $row.Bytes -or $identity.Sha256 -cne $row.Sha256){throw 'TcpTuple_INPUT_CHANGED'}
        if($CopiedRoot) {
            $copy=Join-Path $CopiedRoot $row.Name.Replace('/','\');$null=Assert-TcpTuplePath $copy
            $Pins.Add([IO.File]::Open($copy,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $identity=Get-DiagnosticFileIdentity $copy
            if($identity.Bytes -ne $row.Bytes -or $identity.Sha256 -cne $row.Sha256){throw 'TcpTuple_COMPILED_SOURCE_CHANGED'}
        }
    }
    foreach($row in $Request.Tools) {
        $null=Assert-TcpTuplePath $row.Path
        $Pins.Add([IO.File]::Open($row.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $identity=Get-DiagnosticFileIdentity $row.Path $row.Role 'DiagnosticTool'
        if($identity.Bytes -ne $row.Bytes -or $identity.Sha256 -cne $row.Sha256){throw 'TcpTuple_BOUND_TOOL_CHANGED'}
    }
}
function Assert-TcpTupleToolAppIds {
    param([object[]]$Tools,$Queries)
    foreach($tool in $Tools) {
        $app=Get-TcpTupleAppId $tool.Path
        $Queries.Add(@{Role=$tool.Role;ApiStatus=[long]$app.ApiStatus;Bytes=[long]$app.Bytes;Sha256=$app.Sha256;Hex=$app.Hex;ContentBase64=$app.ContentBase64})
        if($app.ApiStatus -ne 0 -or $app.Bytes -ne $tool.AppIdBytes -or $app.Sha256 -cne $tool.AppIdSha256){throw 'TcpTuple_BOUND_APPID_CHANGED'}
    }
}
function Assert-TcpTupleToolPreparation {
    param($Request,$Pins)
    $stage=Split-Path -Parent (Split-Path -Parent $Request.Tools[0].Path)
    $name=[IO.Path]::GetFileName($stage)
    if($name -cnotmatch '^CNG-A750P0-Diagnostic-Preparation-([a-f0-9]{32})$'){throw 'TcpTuple_TOOL_PREPARATION_PATH'}
    $nonce=$Matches[1];$path=Join-Path $stage 'result.json';$null=Assert-TcpTuplePath $path
    $Pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
    $identity=Get-DiagnosticFileIdentity $path 'ToolPreparationResult' 'Evidence'
    if($identity.Bytes -lt 1 -or $identity.Bytes -gt 4194304){throw 'TcpTuple_TOOL_PREPARATION_RESULT_BOUND'}
    $prior=(New-Object Text.UTF8Encoding($false,$true)).GetString([IO.File]::ReadAllBytes($path))|ConvertFrom-Json
    if($prior.Schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1' -or
        $prior.Mode -cne 'ToolsBuildOnly' -or $prior.BuildNonce -cne $nonce -or
        $prior.EvidenceDirectory -cne $stage -or $prior.ToolsBuildOnlyCompleted -ne $true -or
        $prior.BuildOnlyCompleted -ne $false -or $prior.PostGuestGuardPassed -ne $true -or
        $prior.Classification -cne 'TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW' -or
        $null -ne $prior.PrimaryError -or @($prior.CleanupErrors).Count -or
        $prior.RawTextEvidence.Complete -ne $true -or $prior.ToolExecutionCount -ne 0 -or
        $prior.ExecutionCommandStarted -ne $false -or $prior.RequiresExactVmEmergencyOff -ne $false -or
        $null -eq $prior.Command -or $prior.Command.Started -ne $true -or
        $prior.Command.ContainmentVerified -ne $true -or $prior.Command.TimedOut -ne $false -or
        $prior.Command.ExitCode -ne 0 -or $null -ne $prior.Command.PrimaryError -or @($prior.Command.CleanupErrors).Count){throw 'TcpTuple_TOOL_PREPARATION_REJECTED'}
    Assert-TcpTuplePriorRaw $prior.RawTextEvidence $prior.RequestSha256 $nonce 'ToolsBuildOnly'
    if(@($prior.Sources).Count -ne @($Request.Sources).Count -or @($prior.ToolBindings).Count -ne 2){throw 'TcpTuple_TOOL_PREPARATION_SET'}
    for($i=0;$i -lt @($Request.Sources).Count;$i++) {
        $a=$prior.Sources[$i];$b=$Request.Sources[$i]
        Assert-TcpTuplePropertySet $a @('Name','Bytes','Sha256') 'PRIOR_SOURCE'
        if($a.Name -cne $b.Name -or $a.Bytes -ne $b.Bytes -or $a.Sha256 -cne $b.Sha256){throw 'TcpTuple_TOOL_PREPARATION_SOURCES'}
    }
    for($i=0;$i -lt 2;$i++) {
        $a=$prior.ToolBindings[$i];$b=$Request.Tools[$i]
        Assert-TcpTuplePropertySet $a @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256') 'PRIOR_TOOL'
        foreach($property in @('Role','Path','Bytes','Sha256','AppIdBytes','AppIdSha256')) {
            if($a.$property -cne $b.$property){throw 'TcpTuple_TOOL_PREPARATION_BINDINGS'}
        }
    }
    if($prior.GeneratedBindings.Bytes -ne $Request.Bindings.Bytes -or
        $prior.GeneratedBindings.Sha256 -cne $Request.Bindings.Sha256){throw 'TcpTuple_TOOL_PREPARATION_HEADER'}
    return @{Nonce=$nonce;ResultIdentity=$identity}
}
function New-TcpTupleBuildPlan {
    param([string]$Root,$Toolchain,[string]$Operation)
    $build=Join-Path $Root 'build';$winsock=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
    $lines=@('@echo off','setlocal','set "PATH=%SystemRoot%\System32;%SystemRoot%"','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
        ('call "{0}" -arch=x64 -host_arch=x64 -vcvars_ver=14.44.35207 -winsdk=10.0.26100.0 >nul' -f $Toolchain.Paths.VsDevCmd),
        'if errorlevel 1 exit /b 70','if not "%VCToolsVersion%"=="14.44.35207" exit /b 75',
        'if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 76','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="')
    $artifacts=New-Object 'Collections.Generic.List[object]'
    if($Operation -ceq 'ToolsBuildOnly') {
        foreach($role in @('Target','NonTarget')) {
            $stem='CNG-TcpTupleProbe-Diagnostic-V1-'+$role;$exe=Join-Path $build ($stem+'.exe');$obj=Join-Path $build ($stem+'.obj')
            $imports=Join-Path $Root ($role.ToLowerInvariant()+'-imports.txt');$macro=''
            if($role -ceq 'NonTarget'){$macro='/DCNG_TCP_TUPLE_DIAGNOSTIC_NONTARGET'}
            $lines+=@(('"{0}" /nologo /W4 /WX /O2 /MD /EHsc /permissive- /std:c++17 /c {1} /Fo"{2}" "{3}"' -f $Toolchain.Paths.Compiler,$macro,$obj,(Join-Path $Root 'source\wfp_lab\CNG-TcpTupleProbe-Diagnostic-V1.cpp')),
                'if errorlevel 1 exit /b 71',('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" Ws2_32.lib' -f $Toolchain.Paths.Linker,$exe,$obj),
                'if errorlevel 1 exit /b 72',('"{0}" /imports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$exe,$imports),'if errorlevel 1 exit /b 73')
            $artifacts.Add(@{Path=$exe;Role=($role+'Exe');Kind='BuildArtifact'});$artifacts.Add(@{Path=$obj;Role=($role+'Object');Kind='BuildArtifact'})
            $artifacts.Add(@{Path=$imports;Role=($role+'Imports');Kind='BuildArtifact'})
        }
    } elseif($Operation -ceq 'BuildOnly') {
        $exe=Join-Path $build 'CNG-A750P0-TcpTuple-Diagnostic-V1.exe';$obj=Join-Path $build 'CNG-A750P0-TcpTuple-Diagnostic-V1.obj'
        $imports=Join-Path $Root 'writer-imports.txt'
        $lines+=@(('"{0}" /nologo /W4 /WX /O2 /MD /EHsc /permissive- /std:c++17 /c /DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD /DCNG_ACK_DIAGNOSTIC_V4_BINDINGS /Fo"{1}" "{2}"' -f $Toolchain.Paths.Compiler,$obj,(Join-Path $Root 'source\wfp_lab\CNG-WfpLab-A750P0-TcpTuple-Diagnostic-V1.cpp')),
            'if errorlevel 1 exit /b 71',('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" Fwpuclnt.lib Rpcrt4.lib Advapi32.lib Iphlpapi.lib Ws2_32.lib Uuid.lib' -f $Toolchain.Paths.Linker,$exe,$obj),
            'if errorlevel 1 exit /b 72',('"{0}" /imports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$exe,$imports),'if errorlevel 1 exit /b 73')
        $artifacts.Add(@{Path=$exe;Role='Exe';Kind='BuildArtifact'});$artifacts.Add(@{Path=$obj;Role='Object';Kind='BuildArtifact'});$artifacts.Add(@{Path=$imports;Role='Imports';Kind='BuildArtifact'})
    } else {throw 'TcpTuple_BUILD_PLAN_OPERATION'}
    $exports=Join-Path $Root 'winsock-exports.txt'
    $lines+=@(('"{0}" /exports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$winsock,$exports),'if errorlevel 1 exit /b 74','exit /b 0')
    $artifacts.Add(@{Path=$exports;Role='WinsockExports';Kind='BuildArtifact'})
    return @{CmdPath=Join-Path $Root 'build.cmd';StdoutPath=Join-Path $Root 'build.stdout.txt';StderrPath=Join-Path $Root 'build.stderr.txt';
        Lines=[string[]]$lines;Artifacts=@($artifacts.ToArray())}
}
function Get-TcpTupleRawNames {
    param([string]$Operation)
    if($Operation -ceq 'Execute'){return @('candidate.stdout.txt','candidate.stderr.txt')}
    if($Operation -ceq 'ToolsBuildOnly'){return @('build.stdout.txt','build.stderr.txt','target-imports.txt','nontarget-imports.txt','winsock-exports.txt')}
    return @('build.stdout.txt','build.stderr.txt','writer-imports.txt','winsock-exports.txt')
}
function Get-TcpTupleRawEvidence {
    param([string]$Directory,[string[]]$Names,[int]$PerFileLimit,[string]$RequestHash,[string]$Nonce,[bool]$Owned)
    if($PerFileLimit -lt 1 -or $PerFileLimit -gt 2097152 -or $Names.Count -gt 8){throw 'TcpTuple_RAW_LIMIT'}
    $rows=New-Object 'Collections.Generic.List[object]';$total=0L;$totalLimit=[Math]::Min(4194304L,[long]$Names.Count*$PerFileLimit)
    foreach($name in $Names) {
        $row=@{Name=$name;State='NotObserved';ObservedBytes=$null;ObservedBytesAfter=$null;CapturedBytes=0;CapturedSha256=$null;ContentBase64=$null;Partial=$false;Truncated=$false;Error=$null}
        if($Owned) {
            try {
                if($name -cnotmatch '^[a-z][a-z0-9.-]{0,79}\.txt$'){throw 'TcpTuple_RAW_NAME'}
                $path=Join-Path $Directory $name;$null=Assert-TcpTuplePath $path
                if(-not (Test-Path -LiteralPath $path -PathType Leaf)){$row.State='Missing'}else{
                    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                    try {
                        $remaining=$totalLimit-$total
                        if($remaining -le 0){$row.State='Truncated';$row.Truncated=$true;$row.Error='TcpTuple_RAW_TOTAL_LIMIT'}else{
                            $captured=Read-TcpTupleBoundedStream $stream ([int][Math]::Min($PerFileLimit,$remaining))
                            $row.ObservedBytes=$captured.ObservedBytes;$row.ObservedBytesAfter=$captured.ObservedBytesAfter
                            $row.Partial=$captured.Partial;$row.Truncated=$captured.Truncated;$row.Error=$captured.Error
                            $row.CapturedBytes=$captured.Bytes.Length;$row.CapturedSha256=Get-TcpTupleSha256 $captured.Bytes
                            $row.ContentBase64=[Convert]::ToBase64String($captured.Bytes)
                            $row.State=$(if($row.Partial){'Partial'}elseif($row.Truncated){'Truncated'}else{'Captured'})
                        }
                    }finally{$stream.Dispose()}
                }
            }catch{$row.State='Error';$row.Error=Limit-TcpTupleError $_.Exception.Message}
        }
        $total+=$row.CapturedBytes;$rows.Add($row)
    }
    return @{Schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1';RequestSha256=$RequestHash;OperationNonce=$Nonce;
        PerFileLimitBytes=$PerFileLimit;TotalLimitBytes=$totalLimit;TotalCapturedBytes=$total;Files=@($rows.ToArray());
        Complete=(@($rows|Where-Object {$_.State -cne 'Captured'}).Count -eq 0)}
}
function Assert-TcpTuplePriorRaw {
    param($Raw,[string]$RequestHash,[string]$Nonce,[string]$Operation)
    try {
        Assert-TcpTuplePropertySet $Raw @('Schema','RequestSha256','OperationNonce','PerFileLimitBytes','TotalLimitBytes','TotalCapturedBytes','Files','Complete') 'PRIOR_RAW'
        $names=@(Get-TcpTupleRawNames $Operation)
        if($Raw.Schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1' -or
            $Raw.RequestSha256 -cne $RequestHash -or $Raw.OperationNonce -cne $Nonce -or
            -not (Test-TcpTupleInteger $Raw.PerFileLimitBytes 262144 262144) -or -not (Test-TcpTupleInteger $Raw.TotalCapturedBytes 0 4194304) -or $Raw.PerFileLimitBytes -ne 262144 -or $Raw.TotalLimitBytes -ne [long]$names.Count*262144 -or
            $Raw.Complete -isnot [bool] -or -not $Raw.Complete -or $Raw.Files -isnot [Array] -or
            @($Raw.Files).Count -ne $names.Count){throw 'TcpTuple_PRIOR_RAW'}
        $total=0L
        for($i=0;$i -lt $names.Count;$i++) {
            $row=$Raw.Files[$i]
            Assert-TcpTuplePropertySet $row @('Name','State','ObservedBytes','ObservedBytesAfter','CapturedBytes','CapturedSha256','ContentBase64','Partial','Truncated','Error') 'PRIOR_RAW_FILE'
            if($row.Name -isnot [string] -or $row.CapturedSha256 -isnot [string] -or $row.Name -cne $names[$i] -or $row.State -cne 'Captured' -or
                -not (Test-TcpTupleInteger $row.CapturedBytes 0 262144) -or
                -not (Test-TcpTupleInteger $row.ObservedBytes 0 262144) -or -not (Test-TcpTupleInteger $row.ObservedBytesAfter 0 262144) -or $row.ObservedBytes -ne $row.CapturedBytes -or $row.ObservedBytesAfter -ne $row.CapturedBytes -or
                $row.CapturedSha256 -cnotmatch '^[A-F0-9]{64}$' -or $row.ContentBase64 -isnot [string] -or
                $row.ContentBase64.Length -gt 349528 -or $row.Partial -isnot [bool] -or $row.Partial -or
                $row.Truncated -isnot [bool] -or $row.Truncated -or $null -ne $row.Error){throw 'TcpTuple_PRIOR_RAW'}
            $bytes=[Convert]::FromBase64String($row.ContentBase64)
            if($bytes.Length -ne $row.CapturedBytes -or (Get-TcpTupleSha256 $bytes) -cne $row.CapturedSha256 -or
                [Convert]::ToBase64String($bytes) -cne $row.ContentBase64){throw 'TcpTuple_PRIOR_RAW'}
            $total+=$row.CapturedBytes
        }
        if($total -ne $Raw.TotalCapturedBytes -or $total -gt $Raw.TotalLimitBytes){throw 'TcpTuple_PRIOR_RAW'}
    }catch{throw 'TcpTuple_PRIOR_RAW'}
}
function Assert-TcpTuplePriorBuild {
    param($Prior,[string]$RequestHash,[string]$BuildNonce)
    if($Prior.Schema -cne 'CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1' -or $Prior.Mode -cne 'BuildOnly' -or
        $Prior.BuildOnlyCompleted -ne $true -or $Prior.BuildNonce -cne $BuildNonce -or $Prior.RequestSha256 -cne $RequestHash -or
        $null -ne $Prior.PrimaryError -or @($Prior.CleanupErrors).Count -or $Prior.RawTextEvidence.Complete -ne $true -or
        $Prior.Classification -cne 'BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW' -or $Prior.PostGuestGuardPassed -ne $true -or
        $null -eq $Prior.Command -or $Prior.Command.Started -ne $true -or $Prior.Command.ContainmentVerified -ne $true -or
        $Prior.Command.TimedOut -ne $false -or $Prior.Command.ExitCode -ne 0 -or $null -ne $Prior.Command.PrimaryError -or
        @($Prior.Command.CleanupErrors).Count){throw 'TcpTuple_BUILD_RESULT_REJECTED'}
    Assert-TcpTuplePriorRaw $Prior.RawTextEvidence $RequestHash $BuildNonce 'BuildOnly'
}
function Invoke-TcpTupleDiagnosticGuest {
    param([string]$Operation,[string]$Root,[string]$RequestHash,[string]$ExecNonce,[string]$ExeHash,[string]$BuildHash)
    # Build modes never run diagnostic tools. Execute does not collect a
    # verified tool count; its raw per-invocation records retain that evidence.
    $toolExecutionCount=0
    if($Operation -ceq 'Execute'){$toolExecutionCount=$null}
    $result=@{Schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1';Mode=$Operation;RequestSha256=$RequestHash;
        BuildNonce=$null;ExecutionNonce=$ExecNonce;ApprovalReference=$null;RequestRoot=$Root;Before=$null;After=$null;
        PostGuestGuardPassed=$false;WinsockBefore=$null;WinsockAfter=$null;Utc=[DateTime]::UtcNow.ToString('o');
        PrimaryError=$null;CleanupErrors=@();Command=$null;RawTextEvidence=$null;EvidenceDirectory=$null;ResultFileIdentity=$null;
        BuildOnlyCompleted=$false;ToolsBuildOnlyCompleted=$false;ExecutionRequested=($Operation -ceq 'Execute');
        ExecutionCommandStarted=$false;Classification='NOT_STARTED';RequiresExactVmEmergencyOff=$false;AutomaticRetryCount=0;
        AuditPolicyChanged=$false;ProductionAuthorized=$false;WfpAttributionProved=$false;HardDeadlineProved=$false;
        Artifacts=@();Toolchain=@();ToolBindings=@();AppIdQueries=@();GeneratedBindings=$null;ToolExecutionCount=$toolExecutionCount;Sources=@();
        ToolPreparationNonce=$null;ToolPreparationResultIdentity=$null}
    $cleanup=New-Object 'Collections.Generic.List[string]';$pins=New-Object 'Collections.Generic.List[object]'
    $queries=New-Object 'Collections.Generic.List[object]';$owned=$false;$directory=$null;$nativePending=$false;
    $libraryImported=$false;$request=$null;$plan=$null
    try {
        Assert-TcpTupleArguments $Operation $RequestHash $ExecNonce $ExeHash $BuildHash
        $request=Read-TcpTupleRequest $Root $RequestHash $Operation $pins
        $result.BuildNonce=$request.BuildNonce;$result.ApprovalReference=$request.ApprovalReference;$result.Sources=@($request.Sources)
        if($Operation -ceq 'ToolsBuildOnly'){$result.ToolPreparationNonce=$request.BuildNonce}
        $library=Join-Path $Root 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
        $pins.Add([IO.File]::Open($library,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        Import-TcpTupleBuildLibrary $library;$libraryImported=$true
        $result.Before=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.Before
        $winsock=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
        $pins.Add([IO.File]::Open($winsock,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $result.WinsockBefore=Get-DiagnosticFileIdentity $winsock 'Winsock' 'Dependency'
        $buildRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Build-'+$request.BuildNonce)
        $null=Assert-TcpTuplePath $buildRoot
        if($Operation -cne 'Execute') {
            $directory=$buildRoot
            if($Operation -ceq 'ToolsBuildOnly'){$directory=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+$request.BuildNonce)}
            New-TcpTupleOwnedDirectory $directory @{Schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;RequestSha256=$RequestHash;ApprovalReference=$request.ApprovalReference;Sid=$result.Before.Sid} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            $source=Join-Path $directory 'source';[IO.Directory]::CreateDirectory((Join-Path $source 'wfp_lab'))|Out-Null
            [IO.Directory]::CreateDirectory((Join-Path $directory 'build'))|Out-Null
            Assert-TcpTupleInputs $Root $request $pins $Operation
            $rows=@($request.Sources)
            if($Operation -ceq 'BuildOnly'){$rows+=@(@{Name='a750p0_diagnostic_guest_bindings.hpp';Bytes=$request.Bindings.Bytes;Sha256=$request.Bindings.Sha256})}
            foreach($row in $rows){Write-TcpTupleNewBytes (Join-Path $source $row.Name.Replace('/','\')) ([IO.File]::ReadAllBytes((Join-Path $Root $row.Name.Replace('/','\'))))}
            Assert-TcpTupleInputs $Root $request $pins $Operation $source
            if($Operation -ceq 'BuildOnly'){
                $preparation=Assert-TcpTupleToolPreparation $request $pins
                $result.ToolPreparationNonce=$preparation.Nonce;$result.ToolPreparationResultIdentity=$preparation.ResultIdentity
                Assert-TcpTupleToolAppIds $request.Tools $queries
            }
            $toolchain=Get-DiagnosticToolchain;$result.Toolchain=@($toolchain.Identities)
            foreach($row in $toolchain.Identities){$pins.Add([IO.File]::Open($row.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))}
            $winsock=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
            $pins.Add([IO.File]::Open($winsock,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $result.WinsockBefore=Get-DiagnosticFileIdentity $winsock 'Winsock' 'Dependency'
            $plan=New-TcpTupleBuildPlan $directory $toolchain $Operation
            Write-TcpTupleNewBytes $plan.CmdPath ([Text.Encoding]::ASCII.GetBytes(($plan.Lines -join "`r`n")+"`r`n"))
            $nativePending=$true;$child=Invoke-DiagnosticChildJob $plan $toolchain.Paths.Cmd (New-DiagnosticChildEnvironment) 180000
            $result.Command=ConvertTo-TcpTupleCommandResult $child;$nativePending=$false
            if(-not $child.Started -or -not $child.ContainmentVerified -or $child.TimedOut -or $null -ne $child.PrimaryError -or @($child.CleanupErrors).Count -or $child.ExitCode -ne 0){throw 'TcpTuple_BUILD_COMMAND_FAILED'}
            $identities=New-Object 'Collections.Generic.List[object]'
            foreach($artifact in $plan.Artifacts) {
                $pins.Add([IO.File]::Open($artifact.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
                $identity=Get-DiagnosticFileIdentity $artifact.Path $artifact.Role $artifact.Kind
                if($identity.Bytes -lt 1 -or $identity.Bytes -gt 8388608){throw 'TcpTuple_ARTIFACT_SIZE'}
                if($artifact.Role -ceq 'Exe' -or $artifact.Role -clike '*Exe'){Assert-TcpTuplePe ([IO.File]::ReadAllBytes($artifact.Path))}
                $identities.Add($identity)
            }
            $result.Artifacts=@($identities.ToArray())
            if($Operation -ceq 'ToolsBuildOnly') {
                $tools=New-Object 'Collections.Generic.List[object]'
                foreach($role in @('Target','NonTarget')) {
                    $exe=Join-Path (Join-Path $directory 'build') ('CNG-TcpTupleProbe-Diagnostic-V1-'+$role+'.exe')
                    $file=Get-DiagnosticFileIdentity $exe $role 'DiagnosticTool';$app=Get-TcpTupleAppId $exe
                    if($file.Bytes -lt 512 -or $file.Bytes -gt 2097152 -or $app.ApiStatus -ne 0){throw 'TcpTuple_TOOL_IDENTITY'}
                    $queries.Add(@{Role=$role;ApiStatus=[long]$app.ApiStatus;Bytes=[long]$app.Bytes;Sha256=$app.Sha256;Hex=$app.Hex;ContentBase64=$app.ContentBase64})
                    $tools.Add(@{Role=$role;Path=$exe;Bytes=$file.Bytes;Sha256=$file.Sha256;AppIdBytes=[long]$app.Bytes;AppIdSha256=$app.Sha256})
                }
                if($tools[0].Sha256 -ceq $tools[1].Sha256 -or $tools[0].AppIdSha256 -ceq $tools[1].AppIdSha256){throw 'TcpTuple_DISTINCT_PROBE_IDENTITIES'}
                $result.ToolBindings=@($tools.ToArray());$header=New-TcpTupleBindingBytes $result.ToolBindings
                $bindingPath=Join-Path $directory 'a750p0_diagnostic_guest_bindings.hpp';Write-TcpTupleNewBytes $bindingPath $header
                $result.GeneratedBindings=@{Path=$bindingPath;Bytes=$header.Length;Sha256=(Get-TcpTupleSha256 $header);ContentBase64=[Convert]::ToBase64String($header)}
                $result.ToolsBuildOnlyCompleted=$true;$result.Classification='TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW'
            }else{$result.BuildOnlyCompleted=$true;$result.Classification='BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW'}
            $result.WinsockAfter=Get-DiagnosticFileIdentity $winsock 'Winsock' 'Dependency'
            if($result.WinsockAfter.Sha256 -cne $result.WinsockBefore.Sha256){throw 'TcpTuple_WINSOCK_CHANGED'}
        }else{
            $buildResultPath=Join-Path $buildRoot 'result.json';$null=Assert-TcpTuplePath $buildResultPath
            $pins.Add([IO.File]::Open($buildResultPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $buildIdentity=Get-DiagnosticFileIdentity $buildResultPath
            if($buildIdentity.Bytes -gt 4194304 -or $buildIdentity.Sha256 -cne $BuildHash){throw 'TcpTuple_BUILD_RESULT_HASH'}
            $prior=(New-Object Text.UTF8Encoding($false,$true)).GetString([IO.File]::ReadAllBytes($buildResultPath))|ConvertFrom-Json
            Assert-TcpTuplePriorBuild $prior $RequestHash $request.BuildNonce
            $exe=Join-Path $buildRoot 'build\CNG-A750P0-TcpTuple-Diagnostic-V1.exe';$null=Assert-TcpTuplePath $exe
            $pins.Add([IO.File]::Open($exe,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $identity=Get-DiagnosticFileIdentity $exe
            $exeRecord=@($prior.Artifacts|Where-Object {$_.Role -ceq 'Exe'})
            if($identity.Bytes -lt 512 -or $identity.Bytes -gt 8388608 -or $exeRecord.Count -ne 1 -or
                $identity.Sha256 -cne $ExeHash -or $exeRecord[0].Sha256 -cne $ExeHash -or
                $exeRecord[0].Path -cne $exe -or $identity.Bytes -ne $exeRecord[0].Bytes){throw 'TcpTuple_EXECUTABLE_PIN'}
            Assert-TcpTuplePe ([IO.File]::ReadAllBytes($exe))
            Assert-TcpTupleInputs $Root $request $pins $Operation (Join-Path $buildRoot 'source')
            $preparation=Assert-TcpTupleToolPreparation $request $pins
            $result.ToolPreparationNonce=$preparation.Nonce;$result.ToolPreparationResultIdentity=$preparation.ResultIdentity
            Assert-TcpTupleToolAppIds $request.Tools $queries
            $directory=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-TcpTuple-Diagnostic-V1-Execution-'+$ExecNonce)
            New-TcpTupleOwnedDirectory $directory @{Schema='CNG_A750P0_TCP_TUPLE_DIAGNOSTIC_V1_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;ExecutionNonce=$ExecNonce;RequestSha256=$RequestHash;ExeSha256=$ExeHash;BuildResultSha256=$BuildHash;ApprovalReference=$request.ApprovalReference;Sid=$result.Before.Sid} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            $confirmation=Join-Path $directory 'confirmation.txt'
            Write-TcpTupleNewBytes $confirmation ([Text.Encoding]::ASCII.GetBytes("A750 P0 TCP TUPLE DIAGNOSTIC V1 - ISOLATED VM ONLY`r`n"))
            $plan=@{CmdPath=Join-Path $directory 'execute.cmd';StdoutPath=Join-Path $directory 'candidate.stdout.txt';StderrPath=Join-Path $directory 'candidate.stderr.txt'}
            $lines=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('"{0}" --lab-apply --run-nonce {1} <"{2}"' -f $exe,$ExecNonce,$confirmation),'exit /b %ERRORLEVEL%')
            Write-TcpTupleNewBytes $plan.CmdPath ([Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n"))
            $nativePending=$true;$child=Invoke-DiagnosticChildJob $plan (Join-Path $env:SystemRoot 'System32\cmd.exe') (New-DiagnosticChildEnvironment) 180000
            $result.Command=ConvertTo-TcpTupleCommandResult $child;$nativePending=$false;$result.ExecutionCommandStarted=$child.Started
            $result.Classification=Get-TcpTupleExecutionDisposition $result.Command
            if($null -ne $child.PrimaryError){$result.PrimaryError=Limit-TcpTupleError $child.PrimaryError}
        }
    }catch{$result.PrimaryError=Limit-TcpTupleError $_.Exception.Message}
    finally{
        if($nativePending -or ($null -ne $result.Command -and -not $result.Command.ContainmentVerified)){$result.RequiresExactVmEmergencyOff=$true}
        if($null -ne $result.Command){foreach($errorText in $result.Command.CleanupErrors){$cleanup.Add('NATIVE_JOB:'+(Limit-TcpTupleError $errorText))}}
        if($libraryImported -and $null -ne $result.WinsockBefore){
            try{$result.WinsockAfter=Get-DiagnosticFileIdentity (Join-Path $env:SystemRoot 'System32\ws2_32.dll') 'Winsock' 'Dependency';if($result.WinsockAfter.Sha256 -cne $result.WinsockBefore.Sha256){throw 'TcpTuple_WINSOCK_CHANGED'}}catch{$cleanup.Add('WINSOCK_POST_GUARD:'+(Limit-TcpTupleError $_.Exception.Message))}
        }
        if($libraryImported){try{$result.After=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.After;$result.PostGuestGuardPassed=$true}catch{$cleanup.Add('GUEST_POST_GUARD:'+(Limit-TcpTupleError $_.Exception.Message))}}
        foreach($pin in $pins){try{$pin.Dispose()}catch{$cleanup.Add('PIN_DISPOSE:'+(Limit-TcpTupleError $_.Exception.Message))}}
        $result.AppIdQueries=@($queries.ToArray())
        $limit=262144;$nonce=$result.BuildNonce;if($Operation -ceq 'Execute'){$limit=2097152;$nonce=$ExecNonce}
        $result.RawTextEvidence=Get-TcpTupleRawEvidence $directory @(Get-TcpTupleRawNames $Operation) $limit $RequestHash $nonce $owned
        if($owned -and -not $result.RawTextEvidence.Complete){$cleanup.Add('RAW_TEXT_EVIDENCE_INCOMPLETE')}
        $result.CleanupErrors=@($cleanup.ToArray())
        if($result.RequiresExactVmEmergencyOff){$result.Classification='CONTAINMENT_UNVERIFIED'}
        if($owned){try{
            $resultPath=Join-Path $directory 'result.json';Write-DiagnosticNewJson $resultPath $result
            $result.ResultFileIdentity=Get-DiagnosticFileIdentity $resultPath 'PersistedResult' 'Evidence'
        }catch{$result.CleanupErrors+=('RESULT_PERSIST:'+(Limit-TcpTupleError $_.Exception.Message))}}
    }
    return $result
}
if($MyInvocation.InvocationName -cne '.') {
    Invoke-TcpTupleDiagnosticGuest $Mode $RequestRoot $ExpectedRequestSha256 $ExecutionNonce $ExpectedExeSha256 $ExpectedBuildResultSha256
}
