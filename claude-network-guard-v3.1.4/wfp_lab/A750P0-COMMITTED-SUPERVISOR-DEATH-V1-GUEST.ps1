# Separate exact-Guest committed Supervisor death build and execution. No action is selected by default.
# This driver never changes audit policy. HOST independently owns VM isolation,
# static import review, result persistence and exact-VM emergency containment.
[CmdletBinding()]
param(
    [string]$Mode='', [string]$RequestRoot='', [string]$ExpectedRequestSha256='',
    [string]$ExecutionNonce='', [string]$ExpectedExeSha256='', [string]$ExpectedBuildResultSha256=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-CSDV1Sha256 {
    param([byte[]]$Bytes)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') } finally {$sha.Dispose()}
}
function Limit-CSDV1Error { param([string]$Message); if($Message.Length -gt 512){return $Message.Substring(0,498)+'...[truncated]'};return $Message }
function Assert-CSDV1Arguments {
    param([string]$Operation,[string]$Hash,[string]$Nonce,[string]$ExeHash,[string]$BuildHash)
    if($Operation -cnotin @('BuildOnly','Execute') -or $Hash -cnotmatch '^[A-F0-9]{64}$') {throw 'CSDV1_OPERATION_ARGUMENTS'}
    if($Operation -ceq 'Execute') {
        if($Nonce -cnotmatch '^[a-f0-9]{32}$' -or $ExeHash -cnotmatch '^[A-F0-9]{64}$' -or $BuildHash -cnotmatch '^[A-F0-9]{64}$') {throw 'CSDV1_EXECUTION_ARGUMENTS'}
    } elseif($Nonce -cne '' -or $ExeHash -cne '' -or $BuildHash -cne '') {throw 'CSDV1_BUILD_CANNOT_EXECUTE'}
}
function Assert-CSDV1Path {
    param([string]$Path)
    if($Path -cnotmatch '^C:\\' -or $Path.Substring(2).Contains(':') -or $Path.Contains('/') -or
        $Path -match '[%!^&|<>"\x00-\x1f\x7f]' -or $Path -match '[\\/](?:[ .]|[^\\/]*[ .])(?:[\\/]|$)') {throw 'CSDV1_LOCAL_PATH'}
    $full=[IO.Path]::GetFullPath($Path)
    if($Path -cne $full.TrimEnd('\')) {throw 'CSDV1_CANONICAL_PATH'}
    $cursor=$full
    while($cursor) {
        if(Test-Path -LiteralPath $cursor) {
            if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'CSDV1_REPARSE_PATH'}
        }
        $next=[IO.Path]::GetDirectoryName($cursor);if($next -ceq $cursor){break};$cursor=$next
    }
    return $full
}
function Assert-CSDV1PropertySet {
    param($Value,[string[]]$Names,[string]$Label)
    if($null -eq $Value -or @($Value.PSObject.Properties).Count -ne $Names.Count){throw ('CSDV1_SHAPE_'+$Label)}
    foreach($name in $Names){if(@($Value.PSObject.Properties.Name) -cnotcontains $name){throw ('CSDV1_SHAPE_'+$Label)}}
}
function Get-CSDV1SourcePins {
    # Frozen production closure: unchanged V4 and held reader adapter plus this Supervisor-death entry.
    return @(
        @{ Name='wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp'; Bytes=123734L; Sha256='D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA' },
        @{ Name='a750p0_diagnostic_experiment.hpp'; Bytes=37283L; Sha256='3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B' },
        @{ Name='a750p0_endpoint_drain.hpp'; Bytes=9220L; Sha256='0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E' },
        @{ Name='a750p0_matrix.hpp'; Bytes=6779L; Sha256='4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32' },
        @{ Name='a750p0_probe_diagnostics_v2.hpp'; Bytes=21097L; Sha256='B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB' },
        @{ Name='a750p0_sixkey_recovery.hpp'; Bytes=5159L; Sha256='A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A' },
        @{ Name='a750p0_endpoint_snapshot_v1_windows.hpp'; Bytes=5543L; Sha256='63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75' },
        @{ Name='a750p0_endpoint_snapshot_v1.hpp'; Bytes=11877L; Sha256='CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B' },
        @{ Name='a750p0_sixkey_recovery_windows.hpp'; Bytes=2169L; Sha256='64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83' },
        @{ Name='a750p0_supervised_worker_windows.hpp'; Bytes=20819L; Sha256='D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475' },
        @{ Name='a750p0_owned_listener_windows.hpp'; Bytes=22625L; Sha256='8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2' },
        @{ Name='a750p0_event_attribution_windows.hpp'; Bytes=9169L; Sha256='8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483' },
        @{ Name='a750p0_event_attribution.hpp'; Bytes=7043L; Sha256='EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5' },
        @{ Name='a750p0_committed_worker_exit_v1.hpp'; Bytes=13115L; Sha256='75A568504280E31D18172D6A8C5657C7A35F08A06C5FC8A5797BE11B410847AE' },
        @{ Name='a750p0_committed_worker_exit_v1_windows.hpp'; Bytes=12039L; Sha256='BC12261CA764CFECAE46EE13FAD5FB147202908CC40CFB29F144555E8C88D27C' },
        @{ Name='a750p0_committed_supervisor_death_v1.hpp'; Bytes=14579L; Sha256='10C74F0152662C6BA6181C72BB99043B8997BEE75DCB9133D18DB5E3AEF0923F' },
        @{ Name='a750p0_committed_supervisor_death_v1_windows.hpp'; Bytes=20888L; Sha256='126AB7EAE8CE0A3A16570560DC78EE70D5FD43B90FBA3F243C12F3457D664CFA' },
        @{ Name='wfp_lab/CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp'; Bytes=39482L; Sha256='0DB0CBB05922FEDBEB3F4D8AEE583A187CE1A0A0610A88750C9C8E7F9AF529F3' }
    )
}
function Assert-CSDV1RequestValue {
    param($Request)
    Assert-CSDV1PropertySet $Request @('Schema','BuildNonce','ApprovalReference','Sources','Bindings','Tools') 'REQUEST'
    if($Request.Schema -cne 'CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_REQUEST_V1' -or
        $Request.BuildNonce -cnotmatch '^[a-f0-9]{32}$' -or
        $Request.ApprovalReference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}$'){throw 'CSDV1_REQUEST_BINDING'}
    $pins=@(Get-CSDV1SourcePins)
    if($Request.Sources -isnot [Array] -or @($Request.Sources).Count -ne $pins.Count){throw 'CSDV1_SOURCE_SET'}
    for($i=0;$i -lt $pins.Count;$i++) {
        $row=$Request.Sources[$i];$pin=$pins[$i]
        Assert-CSDV1PropertySet $row @('Name','Bytes','Sha256') 'SOURCE'
        if($row.Name -cne $pin.Name -or $row.Bytes -isnot [ValueType] -or $row.Bytes -is [bool] -or
            [decimal]$row.Bytes -ne $pin.Bytes -or $row.Sha256 -cne $pin.Sha256){throw 'CSDV1_SOURCE_PIN'}
    }
    Assert-CSDV1PropertySet $Request.Bindings @('Bytes','Sha256') 'BINDINGS'
    if($Request.Bindings.Bytes -isnot [ValueType] -or $Request.Bindings.Bytes -is [bool] -or
        [decimal]$Request.Bindings.Bytes -lt 1 -or [decimal]$Request.Bindings.Bytes -gt 16384 -or
        [decimal]$Request.Bindings.Bytes -ne [Math]::Floor([decimal]$Request.Bindings.Bytes) -or
        $Request.Bindings.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'CSDV1_BINDINGS_PIN'}
    if($Request.Tools -isnot [Array] -or @($Request.Tools).Count -ne 3){throw 'CSDV1_TOOL_SET'}
    $names=@('CNG-LabProbe-Diagnostic-V2-Target.exe','CNG-LabProbe-Diagnostic-V2-NonTarget.exe','CNG-EndpointSnapshot-Diagnostic-V1.exe')
    $roles=@('Target','NonTarget','Endpoint');$roots=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    for($i=0;$i -lt 3;$i++) {
        $row=$Request.Tools[$i]
        $expected=@('Role','Path','Bytes','Sha256');if($i -lt 2){$expected+=@('AppIdBytes','AppIdSha256')}
        Assert-CSDV1PropertySet $row $expected 'TOOL'
        if($row.Role -cne $roles[$i] -or $row.Bytes -isnot [ValueType] -or $row.Bytes -is [bool] -or
            [decimal]$row.Bytes -lt 1 -or [decimal]$row.Bytes -gt 2097152 -or
            [decimal]$row.Bytes -ne [Math]::Floor([decimal]$row.Bytes) -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'CSDV1_TOOL_PIN'}
        $path=Assert-CSDV1Path ([string]$row.Path)
        if([IO.Path]::GetFileName($path) -cne $names[$i]){throw 'CSDV1_TOOL_PATH'}
        $root=[IO.Path]::GetDirectoryName($path);$parent=[IO.Path]::GetDirectoryName($root)
        if([IO.Path]::GetFileName($root) -cne 'build' -or [IO.Path]::GetFileName($parent) -cnotmatch '^CNG-A750P0-Diagnostic-Preparation-[a-f0-9]{32}$' -or
            [IO.Path]::GetDirectoryName($parent) -cne $env:LOCALAPPDATA){throw 'CSDV1_TOOL_PATH'}
        $null=$roots.Add($root)
        if($i -lt 2 -and ($row.AppIdBytes -isnot [ValueType] -or $row.AppIdBytes -is [bool] -or
            [decimal]$row.AppIdBytes -lt 2 -or [decimal]$row.AppIdBytes -gt 8192 -or [decimal]$row.AppIdBytes%2 -ne 0 -or
            $row.AppIdSha256 -cnotmatch '^[A-F0-9]{64}$')){throw 'CSDV1_APPID_PIN'}
    }
    if($roots.Count -ne 1 -or $Request.Tools[0].Sha256 -ceq $Request.Tools[1].Sha256 -or
        $Request.Tools[0].AppIdSha256 -ceq $Request.Tools[1].AppIdSha256){throw 'CSDV1_DISTINCT_PROBE_IDENTITIES'}
}
function Import-CSDV1BuildLibrary {
    param([string]$Path)
    $null=Assert-CSDV1Path $Path
    $raw=[IO.File]::ReadAllBytes($Path)
    if((Get-CSDV1Sha256 $raw) -cne '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568'){throw 'CSDV1_BUILD_LIBRARY_PIN'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput(([Text.Encoding]::UTF8.GetString($raw)),[ref]$tokens,[ref]$errors)
    if(@($errors).Count){throw 'CSDV1_BUILD_LIBRARY_PARSE'}
    $wanted=@('Get-DiagnosticSha256','Limit-DiagnosticError','Assert-DiagnosticLocalPath','Get-DiagnosticFileIdentity',
        'Get-DiagnosticGuestFacts','Assert-DiagnosticGuestFacts','Write-DiagnosticNewJson','Get-DiagnosticToolchain',
        'New-DiagnosticChildEnvironment','Initialize-DiagnosticNativeJob','Invoke-DiagnosticChildJob','ConvertTo-DiagnosticResidualRecord')
    $functions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
    foreach($name in $wanted) {
        $matches=@($functions|Where-Object {$_.Name -ceq $name})
        if($matches.Count -ne 1){throw 'CSDV1_BUILD_LIBRARY_FUNCTION_SET'}
        # Import only named definitions into script scope, never the entry body.
        $definition=$matches[0].Extent.Text -creplace ('^function '+[regex]::Escape($name)),('function script:'+$name)
        . ([scriptblock]::Create($definition))
    }
}
function Read-CSDV1Request {
    param([string]$Root,[string]$Hash)
    $Root=Assert-CSDV1Path $Root
    $path=Join-Path $Root 'request.json';$null=Assert-CSDV1Path $path
    $info=Get-Item -LiteralPath $path -Force
    if($info.PSIsContainer -or $info.Length -lt 1 -or $info.Length -gt 32768){throw 'CSDV1_REQUEST_SIZE'}
    $raw=[IO.File]::ReadAllBytes($path)
    if((Get-CSDV1Sha256 $raw) -cne $Hash){throw 'CSDV1_REQUEST_HASH'}
    $request=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
    Assert-CSDV1RequestValue $request
    $expected=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Committed-Supervisor-Death-V1-Package-'+$request.BuildNonce)
    if($Root -cne $expected){throw 'CSDV1_REQUEST_ROOT'}
    return $request
}
function Assert-CSDV1Inputs {
    param([string]$Root,$Request,$Pins,[string]$CopiedRoot='')
    foreach($row in @($Request.Sources)+@(@{Name='a750p0_diagnostic_guest_bindings.hpp';Bytes=$Request.Bindings.Bytes;Sha256=$Request.Bindings.Sha256})) {
        $path=Join-Path $Root $row.Name.Replace('/','\')
        $Pins.Add([IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $identity=Get-DiagnosticFileIdentity $path $row.Name 'Source'
        if($identity.Bytes -ne $row.Bytes -or $identity.Sha256 -cne $row.Sha256){throw 'CSDV1_INPUT_CHANGED'}
        if($CopiedRoot) {
            $copy=Join-Path $CopiedRoot $row.Name.Replace('/','\')
            $Pins.Add([IO.File]::Open($copy,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $copyIdentity=Get-DiagnosticFileIdentity $copy
            if($copyIdentity.Bytes -ne $row.Bytes -or $copyIdentity.Sha256 -cne $row.Sha256){throw 'CSDV1_COMPILED_SOURCE_CHANGED'}
        }
    }
    foreach($row in $Request.Tools) {
        $Pins.Add([IO.File]::Open($row.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $identity=Get-DiagnosticFileIdentity $row.Path $row.Role 'DiagnosticTool'
        if($identity.Bytes -ne $row.Bytes -or $identity.Sha256 -cne $row.Sha256){throw 'CSDV1_BOUND_TOOL_CHANGED'}
    }
}
function New-CSDV1OwnedDirectory {
    param([string]$Path,$Owner,[string]$Sid)
    $null=Assert-CSDV1Path $Path
    $reservation=[IO.File]::Open($Path+'.reservation',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        if(Test-Path -LiteralPath $Path){throw 'CSDV1_NONCE_ALREADY_USED'}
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
function Write-CSDV1NewBytes {
    param([string]$Path,[byte[]]$Bytes)
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush()}finally{$stream.Dispose()}
}
function New-CSDV1BuildPlan {
    param([string]$Root,$Toolchain)
    $build=Join-Path $Root 'build';$exe=Join-Path $build 'CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe';$obj=Join-Path $build 'CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.obj'
    $winsock=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
    return @{ CmdPath=Join-Path $Root 'build.cmd';StdoutPath=Join-Path $Root 'build.stdout.txt';StderrPath=Join-Path $Root 'build.stderr.txt'
        ExePath=$exe;ObjectPath=$obj;ImportsPath=Join-Path $Root 'writer-imports.txt';ExportsPath=Join-Path $Root 'winsock-exports.txt'
        Lines=@('@echo off','setlocal','set "PATH=%SystemRoot%\System32;%SystemRoot%"',
            'set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
            ('call "{0}" -arch=x64 -host_arch=x64 -vcvars_ver=14.44.35207 -winsdk=10.0.26100.0 >nul' -f $Toolchain.Paths.VsDevCmd),
            'if errorlevel 1 exit /b 70','if not "%VCToolsVersion%"=="14.44.35207" exit /b 75',
            'if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 76','set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
            ('"{0}" /nologo /W4 /WX /O2 /MD /EHsc /std:c++17 /c /DCNG_ENABLE_LAB_APPLY /DCNG_ACK_LAB_BUILD /DCNG_ACK_DIAGNOSTIC_V4_BINDINGS /Fo"{1}" "{2}"' -f $Toolchain.Paths.Compiler,$obj,(Join-Path $Root 'source\wfp_lab\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.cpp')),
            'if errorlevel 1 exit /b 71',
            ('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" Fwpuclnt.lib Rpcrt4.lib Advapi32.lib Iphlpapi.lib Ws2_32.lib Uuid.lib' -f $Toolchain.Paths.Linker,$exe,$obj),
            'if errorlevel 1 exit /b 72',('"{0}" /imports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$exe,(Join-Path $Root 'writer-imports.txt')),
            'if errorlevel 1 exit /b 73',('"{0}" /exports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$winsock,(Join-Path $Root 'winsock-exports.txt')),
            'if errorlevel 1 exit /b 74','exit /b 0') }
}
function Assert-CSDV1Pe {
    param([byte[]]$Bytes)
    if($Bytes.Length -lt 512 -or $Bytes.Length -gt 8388608 -or $Bytes[0] -ne 77 -or $Bytes[1] -ne 90){throw 'CSDV1_PE_DOS'}
    $pe=[BitConverter]::ToUInt32($Bytes,60)
    if($pe -lt 64 -or $pe -gt $Bytes.Length-264 -or [BitConverter]::ToUInt32($Bytes,$pe) -ne 17744 -or
        [BitConverter]::ToUInt16($Bytes,$pe+4) -ne 34404){throw 'CSDV1_PE_AMD64'}
    $optional=$pe+24;$size=[BitConverter]::ToUInt16($Bytes,$pe+20);$count=[BitConverter]::ToUInt16($Bytes,$pe+6)
    $table=$optional+$size
    if($count -lt 1 -or $size -lt 112 -or $table+[uint64]$count*40 -gt $Bytes.Length -or
        ([BitConverter]::ToUInt16($Bytes,$pe+22)-band 2) -ne 2 -or [BitConverter]::ToUInt16($Bytes,$optional) -ne 523 -or
        [BitConverter]::ToUInt16($Bytes,$optional+68) -ne 3 -or ([BitConverter]::ToUInt16($Bytes,$optional+70)-band 352) -ne 352){throw 'CSDV1_PE_MITIGATIONS'}
    $entry=[BitConverter]::ToUInt32($Bytes,$optional+16);$found=$false
    for($i=0;$i -lt $count;$i++) {
        $offset=$table+$i*40;$start=[BitConverter]::ToUInt32($Bytes,$offset+12)
        $length=[Math]::Max([BitConverter]::ToUInt32($Bytes,$offset+8),[BitConverter]::ToUInt32($Bytes,$offset+16))
        if($entry -ne 0 -and $entry -ge $start -and [uint64]$entry -lt [uint64]$start+$length -and ([BitConverter]::ToUInt32($Bytes,$offset+36)-band 536870912)){ $found=$true }
    }
    if(-not $found){throw 'CSDV1_PE_EXECUTABLE_ENTRY'}
}
function Read-CSDV1BoundedStream {
    param($Stream,[int]$Limit)
    if($Limit -lt 1 -or $Limit -gt 2097152){throw 'CSDV1_RAW_LIMIT'}
    $before=[long]$Stream.Length
    if($before -lt 0){throw 'CSDV1_RAW_LENGTH'}
    $length=[int][Math]::Min($before,$Limit);$bytes=New-Object byte[] $length;$offset=0;$errorText=$null;$after=$null
    try {
        while($offset -lt $length) {
            $read=$Stream.Read($bytes,$offset,$length-$offset)
            if($read -le 0){$errorText='CSDV1_RAW_SHORT_READ';break}
            if($read -gt $length-$offset){throw 'CSDV1_RAW_READ_COUNT'}
            $offset+=$read
        }
    } catch {$errorText=Limit-CSDV1Error $_.Exception.Message}
    try {$after=[long]$Stream.Length;if($after -ne $before -and $null -eq $errorText){$errorText='CSDV1_RAW_LENGTH_CHANGED'}}
    catch {if($null -eq $errorText){$errorText=Limit-CSDV1Error $_.Exception.Message}}
    if($offset -ne $bytes.Length) {
        $prefix=New-Object byte[] $offset;if($offset){[Array]::Copy($bytes,$prefix,$offset)};$bytes=$prefix
    }
    return @{Bytes=$bytes;ObservedBytes=$before;ObservedBytesAfter=$after
        Partial=($null -ne $errorText);Truncated=($before -gt $Limit -or ($null -ne $after -and $after -gt $Limit));Error=$errorText}
}
function Get-CSDV1RawEvidence {
    param([string]$Directory,[string[]]$Names,[int]$PerFileLimit,[string]$RequestHash,[string]$Nonce,[bool]$Owned)
    $rows=New-Object 'Collections.Generic.List[object]';$total=0L
    foreach($name in $Names) {
        $row=@{Name=$name;State='NotObserved';ObservedBytes=$null;ObservedBytesAfter=$null;CapturedBytes=0;CapturedSha256=$null;ContentBase64=$null;Partial=$false;Truncated=$false;Error=$null}
        if($Owned) {
            try {
                $path=Join-Path $Directory $name;$null=Assert-CSDV1Path $path
                if(-not (Test-Path -LiteralPath $path -PathType Leaf)){$row.State='Missing'}else{
                    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                    try {
                        $captured=Read-CSDV1BoundedStream $stream $PerFileLimit
                        $row.ObservedBytes=$captured.ObservedBytes;$row.ObservedBytesAfter=$captured.ObservedBytesAfter
                        $row.Partial=$captured.Partial;$row.Truncated=$captured.Truncated;$row.Error=$captured.Error
                        $row.CapturedBytes=$captured.Bytes.Length;$row.CapturedSha256=Get-CSDV1Sha256 $captured.Bytes
                        $row.ContentBase64=[Convert]::ToBase64String($captured.Bytes)
                        $row.State=$(if($row.Partial){'Partial'}elseif($row.Truncated){'Truncated'}else{'Captured'})
                    }finally{$stream.Dispose()}
                }
            } catch {$row.State='Error';$row.Error=Limit-CSDV1Error $_.Exception.Message}
        }
        $total+=$row.CapturedBytes;$rows.Add($row)
    }
    return @{Schema='CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_INLINE_TEXT_V1';RequestSha256=$RequestHash;OperationNonce=$Nonce
        PerFileLimitBytes=$PerFileLimit;TotalLimitBytes=[long]$Names.Count*$PerFileLimit;TotalCapturedBytes=$total
        Files=@($rows.ToArray());Complete=(@($rows|Where-Object {$_.State -cne 'Captured'}).Count -eq 0)}
}
function ConvertTo-CSDV1CommandResult {
    param($Child)
    foreach($name in @('Started','TimedOut','ContainmentVerified')) {
        if($null -eq $Child -or $Child.$name -isnot [bool]){throw 'CSDV1_NATIVE_COMMAND_BOOLEAN'}
    }
    return @{Started=$Child.Started;ProcessId=$Child.ProcessId;CreationFileTime=$Child.CreationFileTime
        ExitCode=$Child.ExitCode;TimedOut=$Child.TimedOut;ContainmentVerified=$Child.ContainmentVerified;PrimaryError=$Child.PrimaryError
        CleanupErrors=@($Child.CleanupErrors);ResidualProcesses=(ConvertTo-DiagnosticResidualRecord $Child.ResidualProcesses)}
}
function Get-CSDV1ExecutionDisposition {
    param($Command)
    if($null -eq $Command -or $Command.Started -isnot [bool] -or $Command.ContainmentVerified -isnot [bool] -or $Command.TimedOut -isnot [bool]){return 'CONTAINMENT_UNVERIFIED'}
    if(-not $Command.Started){return 'COMMAND_NOT_STARTED'}
    if(-not $Command.ContainmentVerified){return 'CONTAINMENT_UNVERIFIED'}
    if($Command.TimedOut){return 'TIMED_OUT_CONTAINED'}
    if($null -ne $Command.PrimaryError -or @($Command.CleanupErrors).Count){return 'PROCESS_FAILURE_CONTAINED'}
    if($Command.ExitCode -eq 3){return 'EXPECTED_SUPERVISOR_DEATH_CLEANUP_SAMPLE'}
    if($Command.ExitCode -eq 2){return 'SUPERVISOR_DEATH_CLEANUP_NOT_ESTABLISHED'}
    return 'UNEXPECTED_EXIT_CONTAINED'
}
function Invoke-CommittedSupervisorDeathV1Guest {
    param([string]$Operation,[string]$Root,[string]$RequestHash,[string]$ExecNonce,[string]$ExeHash,[string]$BuildHash)
    $result=@{Schema='CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_GUEST_OPERATION_RESULT_V1';Mode=$Operation;RequestSha256=$RequestHash
        BuildNonce=$null;ExecutionNonce=$ExecNonce;ApprovalReference=$null;RequestRoot=$Root;Before=$null;After=$null;PostGuestGuardPassed=$false
        WinsockBefore=$null;WinsockAfter=$null;Utc=[DateTime]::UtcNow.ToString('o')
        PrimaryError=$null;CleanupErrors=@();Command=$null;RawTextEvidence=$null;EvidenceDirectory=$null;ResultFileIdentity=$null
        BuildOnlyCompleted=$false;ExecutionRequested=($Operation -ceq 'Execute');ExecutionCommandStarted=$false
        Classification='NOT_STARTED';RequiresExactVmEmergencyOff=$false;AutomaticRetryCount=0;AuditPolicyChanged=$false
        ProductionAuthorized=$false;WfpAttributionProved=$false;HardDeadlineProved=$false;Artifacts=@();Toolchain=@();Sources=@();Bindings=$null;Tools=@();ExpectedSelfImageSha256=$ExeHash
        PersistentNetworkFailClosedProved=$false;ProcessIdentityProved=$false;NormalRunSuccessProved=$false}
    $cleanup=New-Object 'Collections.Generic.List[string]';$pins=New-Object 'Collections.Generic.List[object]'
    $owned=$false;$directory=$null;$nativeInvoked=$false;$request=$null;$buildRoot=$null;$plan=$null
    try {
        Assert-CSDV1Arguments $Operation $RequestHash $ExecNonce $ExeHash $BuildHash
        $request=Read-CSDV1Request $Root $RequestHash;$result.BuildNonce=$request.BuildNonce;$result.ApprovalReference=$request.ApprovalReference;$result.Sources=@($request.Sources);$result.Bindings=$request.Bindings;$result.Tools=@($request.Tools)
        $library=Join-Path $Root 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1'
        $pins.Add([IO.File]::Open($library,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        Import-CSDV1BuildLibrary $library
        $result.Before=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.Before
        $buildRoot=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Committed-Supervisor-Death-V1-Build-'+$request.BuildNonce)
        $null=Assert-CSDV1Path $buildRoot
        if($Operation -ceq 'BuildOnly') {
            $directory=$buildRoot
            New-CSDV1OwnedDirectory $directory @{Schema='CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;RequestSha256=$RequestHash;ApprovalReference=$request.ApprovalReference} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            $source=Join-Path $directory 'source';[IO.Directory]::CreateDirectory((Join-Path $source 'wfp_lab'))|Out-Null
            [IO.Directory]::CreateDirectory((Join-Path $directory 'build'))|Out-Null
            Assert-CSDV1Inputs $Root $request $pins
            foreach($row in @($request.Sources)+@(@{Name='a750p0_diagnostic_guest_bindings.hpp';Bytes=$request.Bindings.Bytes;Sha256=$request.Bindings.Sha256})) {
                Write-CSDV1NewBytes (Join-Path $source $row.Name.Replace('/','\')) ([IO.File]::ReadAllBytes((Join-Path $Root $row.Name.Replace('/','\'))))
            }
            Assert-CSDV1Inputs $Root $request $pins $source
            $toolchain=Get-DiagnosticToolchain;$result.Toolchain=@($toolchain.Identities)
            foreach($row in $toolchain.Identities){$pins.Add([IO.File]::Open($row.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))}
            $winsock=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
            $pins.Add([IO.File]::Open($winsock,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $result.WinsockBefore=Get-DiagnosticFileIdentity $winsock 'Winsock' 'Dependency'
            $plan=New-CSDV1BuildPlan $directory $toolchain
            Write-CSDV1NewBytes $plan.CmdPath ([Text.Encoding]::ASCII.GetBytes(($plan.Lines -join "`r`n")+"`r`n"))
            $nativeInvoked=$true;$child=Invoke-DiagnosticChildJob $plan $toolchain.Paths.Cmd (New-DiagnosticChildEnvironment) 180000
            $result.Command=ConvertTo-CSDV1CommandResult $child
            if(-not $child.Started -or -not $child.ContainmentVerified -or $child.TimedOut -or $null -ne $child.PrimaryError -or @($child.CleanupErrors).Count -or $child.ExitCode -ne 0){throw 'CSDV1_BUILD_COMMAND_FAILED'}
            $identities=New-Object 'Collections.Generic.List[object]'
            foreach($pair in @(@($plan.ExePath,'Exe'),@($plan.ObjectPath,'Object'),@($plan.ImportsPath,'Imports'),@($plan.ExportsPath,'WinsockExports'))) {
                $pins.Add([IO.File]::Open($pair[0],[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
                $identity=Get-DiagnosticFileIdentity $pair[0] $pair[1] 'BuildArtifact'
                if($identity.Bytes -lt 1 -or $identity.Bytes -gt 8388608){throw 'CSDV1_ARTIFACT_SIZE'}
                $identities.Add($identity)
            }
            Assert-CSDV1Pe ([IO.File]::ReadAllBytes($plan.ExePath))
            $result.WinsockAfter=Get-DiagnosticFileIdentity $winsock 'Winsock' 'Dependency'
            if($result.WinsockAfter.Sha256 -cne $result.WinsockBefore.Sha256){throw 'CSDV1_WINSOCK_CHANGED'}
            $result.Artifacts=@($identities.ToArray());$result.BuildOnlyCompleted=$true;$result.Classification='BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW'
        } else {
            $buildResultPath=Join-Path $buildRoot 'result.json'
            $pins.Add([IO.File]::Open($buildResultPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $buildIdentity=Get-DiagnosticFileIdentity $buildResultPath
            if($buildIdentity.Bytes -gt 4194304 -or $buildIdentity.Sha256 -cne $BuildHash){throw 'CSDV1_BUILD_RESULT_HASH'}
            $prior=[IO.File]::ReadAllText($buildResultPath)|ConvertFrom-Json
            if($prior.Schema -cne $result.Schema -or $prior.Mode -cne 'BuildOnly' -or $prior.BuildOnlyCompleted -ne $true -or
                $prior.BuildNonce -cne $request.BuildNonce -or $prior.RequestSha256 -cne $RequestHash -or
                $null -ne $prior.PrimaryError -or @($prior.CleanupErrors).Count -or $prior.RawTextEvidence.Complete -ne $true -or
                $prior.Classification -cne 'BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW' -or $prior.PostGuestGuardPassed -ne $true){throw 'CSDV1_BUILD_RESULT_REJECTED'}
            $exe=Join-Path $buildRoot 'build\CNG-WfpLab-A750P0-Committed-Supervisor-Death-V1.exe'
            $pins.Add([IO.File]::Open($exe,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            $identity=Get-DiagnosticFileIdentity $exe
            if($identity.Bytes -lt 512 -or $identity.Bytes -gt 8388608){throw 'CSDV1_EXECUTABLE_SIZE'}
            $exeRecord=@($prior.Artifacts|Where-Object {$_.Role -ceq 'Exe'})
            if($exeRecord.Count -ne 1 -or $identity.Sha256 -cne $ExeHash -or $exeRecord[0].Sha256 -cne $ExeHash -or
                $exeRecord[0].Path -cne $exe -or $identity.Bytes -ne $exeRecord[0].Bytes){throw 'CSDV1_EXECUTABLE_PIN'}
            Assert-CSDV1Pe ([IO.File]::ReadAllBytes($exe))
            Assert-CSDV1Inputs $Root $request $pins (Join-Path $buildRoot 'source')
            $directory=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Committed-Supervisor-Death-V1-Execution-'+$ExecNonce)
            New-CSDV1OwnedDirectory $directory @{Schema='CNG_A750P0_COMMITTED_SUPERVISOR_DEATH_V1_OWNER_V1';Mode=$Operation;BuildNonce=$request.BuildNonce;ExecutionNonce=$ExecNonce;RequestSha256=$RequestHash;ExeSha256=$ExeHash;BuildResultSha256=$BuildHash;ApprovalReference=$request.ApprovalReference} $result.Before.Sid
            $owned=$true;$result.EvidenceDirectory=$directory
            $confirmation=Join-Path $directory 'confirmation.txt'
            Write-CSDV1NewBytes $confirmation ([Text.Encoding]::ASCII.GetBytes("A750 P0 COMMITTED SUPERVISOR DEATH V1 - ISOLATED VM ONLY`r`n"))
            $plan=@{CmdPath=Join-Path $directory 'execute.cmd';StdoutPath=Join-Path $directory 'candidate.stdout.txt';StderrPath=Join-Path $directory 'candidate.stderr.txt'}
            $lines=@('@echo off','setlocal','set "CNG_VM_LAB=I_ACKNOWLEDGE_ISOLATED_VM"',('set "CNG_COMMITTED_EXIT_EXE_SHA256={0}"' -f $ExeHash),('"{0}" --lab-apply --run-nonce {1} <"{2}"' -f $exe,$ExecNonce,$confirmation),'exit /b %ERRORLEVEL%')
            Write-CSDV1NewBytes $plan.CmdPath ([Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n"))
            $nativeInvoked=$true;$child=Invoke-DiagnosticChildJob $plan (Join-Path $env:SystemRoot 'System32\cmd.exe') (New-DiagnosticChildEnvironment) 180000
            $result.Command=ConvertTo-CSDV1CommandResult $child;$result.ExecutionCommandStarted=$child.Started
            $result.Classification=Get-CSDV1ExecutionDisposition $result.Command
            if($null -ne $child.PrimaryError){$result.PrimaryError=Limit-CSDV1Error $child.PrimaryError}
        }
    } catch {$result.PrimaryError=Limit-CSDV1Error $_.Exception.Message}
    finally {
        if($nativeInvoked -and ($null -eq $result.Command -or $result.Command.ContainmentVerified -isnot [bool] -or -not $result.Command.ContainmentVerified)){$result.RequiresExactVmEmergencyOff=$true}
        if($null -ne $result.Command){foreach($errorText in $result.Command.CleanupErrors){$cleanup.Add('NATIVE_JOB:'+ (Limit-CSDV1Error $errorText))}}
        if($null -ne $request) {
            try{$result.After=Get-DiagnosticGuestFacts;Assert-DiagnosticGuestFacts $result.After;$result.PostGuestGuardPassed=$true}catch{$cleanup.Add('GUEST_POST_GUARD:'+(Limit-CSDV1Error $_.Exception.Message))}
        }
        foreach($pin in $pins){try{$pin.Dispose()}catch{$cleanup.Add('PIN_DISPOSE:'+(Limit-CSDV1Error $_.Exception.Message))}}
        $names=@('build.stdout.txt','build.stderr.txt','writer-imports.txt','winsock-exports.txt');$limit=262144;$nonce=$result.BuildNonce
        if($Operation -ceq 'Execute'){$names=@('candidate.stdout.txt','candidate.stderr.txt');$limit=2097152;$nonce=$ExecNonce}
        $result.RawTextEvidence=Get-CSDV1RawEvidence $directory $names $limit $RequestHash $nonce $owned
        if($owned -and -not $result.RawTextEvidence.Complete){$cleanup.Add('RAW_TEXT_EVIDENCE_INCOMPLETE')}
        $result.CleanupErrors=@($cleanup.ToArray())
        if($result.RequiresExactVmEmergencyOff){$result.Classification='CONTAINMENT_UNVERIFIED'}
        if($owned){
            try{
                $resultPath=Join-Path $directory 'result.json'
                Write-DiagnosticNewJson $resultPath $result
                # Hash the already-written record. This outer return field is
                # null inside that file; no self-referential hash is claimed.
                $result.ResultFileIdentity=Get-DiagnosticFileIdentity $resultPath 'PersistedResult' 'Evidence'
            }catch{$result.CleanupErrors+=('RESULT_PERSIST:'+(Limit-CSDV1Error $_.Exception.Message))}
        }
    }
    # Complete bounded raw evidence travels in every returned result. A behavior
    # failure is data, not a throw which could erase a just-returned transcript.
    return $result
}
Invoke-CommittedSupervisorDeathV1Guest $Mode $RequestRoot $ExpectedRequestSha256 $ExecutionNonce $ExpectedExeSha256 $ExpectedBuildResultSha256
