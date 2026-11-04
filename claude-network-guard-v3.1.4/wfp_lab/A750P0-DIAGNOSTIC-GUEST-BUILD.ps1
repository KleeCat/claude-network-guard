# One explicitly approved, isolated Guest build. This entry never executes a
# diagnostic EXE, queries endpoint tables, or changes WFP/audit/VM state.
[CmdletBinding()]
param(
    [string]$PackageRoot = '',
    [string]$RunNonce = '',
    [string]$ApprovalReference = '',
    [string]$ExpectedPackageSha256 = '',
    [string]$OperationKind = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-DiagnosticSha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}
function Limit-DiagnosticError {
    param([string]$Message)
    if ($Message.Length -gt 512) { return $Message.Substring(0,498) + '...[truncated]' }
    return $Message
}
function Assert-DiagnosticArguments {
    param([string]$Nonce,[string]$Reference,[string]$PackageHash,[string]$Operation)
    if ($Nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $Reference -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}$' -or
        $PackageHash -cnotmatch '^[A-F0-9]{64}$' -or
        $Operation -cne 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION') { throw 'DIAGNOSTIC_BUILD_ARGUMENTS_INVALID' }
}
function Assert-DiagnosticLocalPath {
    param([string]$Path)
    # Only canonical local DOS paths can enter the fixed cmd files. Reject cmd
    # expansion/metacharacters, device/UNC paths, ADS and trailing-dot aliases.
    if ($Path -cnotmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or
        $Path -match '[%!^&|<>"\r\n]' -or $Path -match '[\\/](?:[ .]|[^\\/]*[ .])(?:[\\/]|$)') {
        throw 'DIAGNOSTIC_BUILD_LOCAL_PATH_INVALID'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [string]::Equals($Path.TrimEnd('\'),$full.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or
        $Path.Contains('/')) { throw 'DIAGNOSTIC_BUILD_PATH_NOT_CANONICAL' }
    $cursor = $full
    while (-not [string]::IsNullOrEmpty($cursor)) {
        if (Test-Path -LiteralPath $cursor) {
            if (((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'DIAGNOSTIC_BUILD_REPARSE_PATH_REJECTED'
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -ceq $cursor) { break }
        $cursor = $parent
    }
    return $full.TrimEnd('\')
}
function Get-DiagnosticSourceNames {
    return @(
        'a750p0_endpoint_snapshot_v1.hpp', 'a750p0_endpoint_snapshot_v1_test.cpp',
        'a750p0_endpoint_snapshot_v1_windows.hpp', 'a750p0_endpoint_snapshot_v1_windows_compile.cpp',
        'a750p0_endpoint_snapshot_v1_windows_test.cpp',
        'a750p0_probe_diagnostics_v2.hpp', 'a750p0_probe_diagnostics_v2_test.cpp',
        'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp', 'wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp'
    )
}
function Get-DiagnosticFileIdentity {
    param([string]$Path,[string]$Role = '',[string]$Kind = '')
    $null = Assert-DiagnosticLocalPath $Path
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'DIAGNOSTIC_BUILD_IDENTITY_NOT_FILE' }
    $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $length = $stream.Length
        $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')
        if ($length -ne $stream.Length) { throw 'DIAGNOSTIC_BUILD_IDENTITY_LENGTH_CHANGED' }
        return @{ Role=$Role; Kind=$Kind; Path=$Path; Bytes=[long]$length; Sha256=$hash }
    } finally { $sha.Dispose(); $stream.Dispose() }
}
function Assert-DiagnosticPackage {
    param([string]$Root,[string]$PackageHash,[string]$ReviewHash)
    $Root = Assert-DiagnosticLocalPath $Root
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { throw 'DIAGNOSTIC_BUILD_PACKAGE_MISSING' }
    $indexPath = Join-Path $Root 'package.json'
    if ((Get-DiagnosticFileIdentity $indexPath).Sha256 -cne $PackageHash) { throw 'DIAGNOSTIC_BUILD_PACKAGE_INDEX_CHANGED' }
    $index = [IO.File]::ReadAllText($indexPath) | ConvertFrom-Json
    $names = @(Get-DiagnosticSourceNames)
    $expected = @('package.json','a750p0_diagnostic_source_review.json') + $names
    if ($index.schema -cne 'CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1' -or
        $index.contains_executables -ne $false -or @($index.files.PSObject.Properties).Count -ne 10) {
        throw 'DIAGNOSTIC_BUILD_PACKAGE_SCHEMA'
    }
    $entries = @(Get-ChildItem -LiteralPath $Root -Recurse -Force)
    foreach ($entry in $entries) {
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'DIAGNOSTIC_BUILD_PACKAGE_REPARSE_ENTRY' }
    }
    $actual = @($entries | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
        $_.FullName.Substring($Root.Length + 1).Replace('\','/')
    })
    $directories = @($entries | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName.Substring($Root.Length + 1).Replace('\','/') })
    if ($actual.Count -ne 11 -or $directories.Count -ne 1 -or $directories[0] -cne 'wfp_lab') { throw 'DIAGNOSTIC_BUILD_PACKAGE_FILE_SET' }
    foreach ($name in $expected) {
        if ($actual -cnotcontains $name) { throw 'DIAGNOSTIC_BUILD_PACKAGE_FILE_SET' }
        if ($name -ceq 'package.json') { continue }
        if (@($index.files.PSObject.Properties.Name) -cnotcontains $name) { throw 'DIAGNOSTIC_BUILD_PACKAGE_SOURCE_SET' }
        $pin = $index.files.PSObject.Properties[$name].Value
        $identity = Get-DiagnosticFileIdentity (Join-Path $Root $name.Replace('/','\'))
        if ($pin.sha256 -cnotmatch '^[A-F0-9]{64}$' -or $pin.sha256 -cne $identity.Sha256 -or
            [long]$pin.bytes -ne $identity.Bytes) { throw ('DIAGNOSTIC_BUILD_PACKAGE_SOURCE_CHANGED:' + $name) }
    }
    $reviewPath = Join-Path $Root 'a750p0_diagnostic_source_review.json'
    if ((Get-DiagnosticFileIdentity $reviewPath).Sha256 -cne $ReviewHash) { throw 'DIAGNOSTIC_BUILD_SOURCE_REVIEW_CHANGED' }
    $review = [IO.File]::ReadAllText($reviewPath) | ConvertFrom-Json
    if ($review.schema -cne 'CNG_A750P0_DIAGNOSTIC_SOURCE_REVIEW_V1' -or
        @($review.sources.PSObject.Properties).Count -ne 9) { throw 'DIAGNOSTIC_BUILD_SOURCE_REVIEW_SCHEMA' }
    $records = New-Object 'Collections.Generic.List[object]'
    foreach ($name in $names) {
        if (@($review.sources.PSObject.Properties.Name) -cnotcontains $name) { throw 'DIAGNOSTIC_BUILD_SOURCE_REVIEW_SET' }
        $pin = $review.sources.PSObject.Properties[$name].Value
        $identity = Get-DiagnosticFileIdentity (Join-Path $Root $name.Replace('/','\')) $name 'Source'
        if ($pin.sha256 -cne $identity.Sha256 -or [long]$pin.bytes -ne $identity.Bytes) {
            throw ('DIAGNOSTIC_BUILD_REVIEW_SOURCE_CHANGED:' + $name)
        }
        $records.Add($identity)
    }
    # The proposal's historical NOT_GRANTED entries remain immutable evidence;
    # explicit invocation arguments record the subsequently granted build scope.
    return $records.ToArray()
}
function Get-DiagnosticGuestFacts {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return @{
        Manufacturer=[string]$system.Manufacturer; Model=[string]$system.Model
        ComputerName=[string]$env:COMPUTERNAME; Build=[string]$os.BuildNumber
        PhysicalNICs=@(Get-NetAdapter -Physical).Count
        IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        TimeZone=[TimeZoneInfo]::Local.Id; Sid=$identity.User.Value
        Utc=[DateTime]::UtcNow.ToString('o'); LocalTime=[DateTimeOffset]::Now.ToString('o')
    }
}
function Assert-DiagnosticGuestFacts {
    param($Facts)
    if ($Facts.Manufacturer -cne 'Microsoft Corporation' -or $Facts.Model -cne 'Virtual Machine' -or
        $Facts.ComputerName -cne 'DESKTOP-PKUS0NG' -or $Facts.Build -cne '26300' -or
        $Facts.PhysicalNICs -ne 0 -or $Facts.IsAdministrator -ne $true -or
        $Facts.TimeZone -cne 'China Standard Time') { throw 'DIAGNOSTIC_BUILD_NOT_EXACT_OFFLINE_GUEST' }
}
function Write-DiagnosticNewJson {
    param([string]$Path,$Value)
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($Value | ConvertTo-Json -Depth 24) + "`n")
    $stream = New-Object IO.FileStream($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush() } finally { $stream.Dispose() }
}
function New-DiagnosticOwnedDirectory {
    param([string]$Path,[string]$Nonce,[string]$Reference,[string]$PackageHash,[string]$Sid)
    $null = Assert-DiagnosticLocalPath $Path
    if (Test-Path -LiteralPath $Path) { throw 'DIAGNOSTIC_BUILD_RUN_EXISTS_NO_RETRY' }
    # Atomic CreateNew reservation prevents two callers from sharing the nonce.
    $reservation = $Path + '.reservation'
    $lock = New-Object IO.FileStream($reservation,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        if (Test-Path -LiteralPath $Path) { throw 'DIAGNOSTIC_BUILD_RUN_EXISTS_NO_RETRY' }
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $owner = New-Object Security.Principal.SecurityIdentifier($Sid)
        $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
        $acl.SetOwner($owner); $acl.SetAccessRuleProtection($true,$false)
        foreach ($principal in @($owner,$system)) {
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        [IO.Directory]::CreateDirectory($Path,$acl) | Out-Null
        Write-DiagnosticNewJson (Join-Path $Path 'owner.json') @{
            RunNonce=$Nonce; ApprovalReference=$Reference; PackageSha256=$PackageHash; Sid=$Sid
            OperationKind='ONE_BUILD_ONLY_NO_TOOL_EXECUTION'
        }
    } finally { $lock.Dispose() }
    # Keep the nonce reservation as evidence; a failed/successful nonce is never retried.
}
function Assert-DiagnosticOwner {
    param([string]$Directory,[string]$Nonce,[string]$Reference,[string]$PackageHash)
    $null = Assert-DiagnosticLocalPath $Directory
    if ([IO.Path]::GetFileName($Directory) -cne ('CNG-A750P0-Diagnostic-Preparation-' + $Nonce)) {
        throw 'DIAGNOSTIC_BUILD_OWNER_DIRECTORY'
    }
    $ownerPath = Join-Path $Directory 'owner.json'
    $identity = Get-DiagnosticFileIdentity $ownerPath
    if ($identity.Bytes -gt 4096) { throw 'DIAGNOSTIC_BUILD_OWNER_SIZE' }
    $owner = [IO.File]::ReadAllText($ownerPath) | ConvertFrom-Json
    if ($owner.RunNonce -cne $Nonce -or $owner.ApprovalReference -cne $Reference -or
        $owner.PackageSha256 -cne $PackageHash -or $owner.OperationKind -cne 'ONE_BUILD_ONLY_NO_TOOL_EXECUTION') {
        throw 'DIAGNOSTIC_BUILD_OWNER_BINDING'
    }
}
function Get-DiagnosticToolchain {
    $root = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
    $paths = @{
        VsDevCmd=Join-Path $root 'Common7\Tools\VsDevCmd.bat'
        Compiler=Join-Path $root 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe'
        Linker=Join-Path $root 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
        Dumpbin=Join-Path $root 'VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe'
        Cmd=Join-Path $env:SystemRoot 'System32\cmd.exe'
    }
    $records = New-Object 'Collections.Generic.List[object]'
    foreach ($name in @('VsDevCmd','Compiler','Linker','Dumpbin','Cmd')) {
        $identity = Get-DiagnosticFileIdentity $paths[$name] $name 'Toolchain'
        $identity.FileVersion = (Get-Item -LiteralPath $paths[$name]).VersionInfo.FileVersion
        $records.Add($identity)
    }
    foreach ($path in @('C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0','C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0')) {
        $null = Assert-DiagnosticLocalPath $path
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw 'DIAGNOSTIC_BUILD_EXACT_SDK_MISSING' }
    }
    # Record actual headers/libraries used by the diagnostic translation units.
    foreach ($relative in @('Include\10.0.26100.0\um\Windows.h','Include\10.0.26100.0\um\winsock2.h',
        'Include\10.0.26100.0\um\iphlpapi.h','Lib\10.0.26100.0\um\x64\Ws2_32.Lib',
        'Lib\10.0.26100.0\um\x64\Iphlpapi.Lib','Lib\10.0.26100.0\ucrt\x64\ucrt.lib')) {
        $records.Add((Get-DiagnosticFileIdentity (Join-Path 'C:\Program Files (x86)\Windows Kits\10' $relative) $relative 'WindowsSdk'))
    }
    return @{ Paths=$paths; Identities=@($records.ToArray()); Msvc='14.44.35207'; WindowsSdk='10.0.26100.0' }
}
function New-DiagnosticChildEnvironment {
    # Whitelist environment names; no tokens/credentials/custom compiler options
    # enter the compiler child. Never mutate the PowerShell process environment.
    $allowed = @('ALLUSERSPROFILE','APPDATA','COMPUTERNAME','HOMEDRIVE','HOMEPATH','LOCALAPPDATA',
        'NUMBER_OF_PROCESSORS','OS','PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER','PROCESSOR_LEVEL',
        'PROCESSOR_REVISION','ProgramData','ProgramFiles','ProgramFiles(x86)','ProgramW6432',
        'PUBLIC','SystemDrive','SystemRoot','TEMP','TMP','USERDOMAIN','USERNAME','USERPROFILE','windir')
    $values = New-Object 'Collections.Generic.SortedDictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $allowed) {
        $value = [Environment]::GetEnvironmentVariable($name,'Process')
        if (-not [string]::IsNullOrEmpty($value)) { $values[$name] = $value }
    }
    $values['PATH'] = (Join-Path $env:SystemRoot 'System32') + ';' + $env:SystemRoot
    $values['COMSPEC'] = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $values['VSCMD_SKIP_SENDTELEMETRY'] = '1'
    $values['VSCMD_SKIP_LOGO'] = '1'
    $builder = New-Object Text.StringBuilder
    foreach ($entry in $values.GetEnumerator()) { $null=$builder.Append($entry.Key).Append('=').Append($entry.Value).Append([char]0) }
    $null=$builder.Append([char]0)
    return $builder.ToString()
}
function Get-DiagnosticBuildPlans {
    param([string]$SourceRoot,[string]$BuildRoot,$Toolchain,[string]$WinsockPath)
    $plans = New-Object 'Collections.Generic.List[object]'
    foreach ($row in @(
        @('Target','CNG-LabProbe-Diagnostic-V2-Target','wfp_lab\CNG-LabProbe-Diagnostic-V2.cpp','/DCNG_DIAGNOSTIC_TARGET','target','Ws2_32.lib'),
        @('NonTarget','CNG-LabProbe-Diagnostic-V2-NonTarget','wfp_lab\CNG-LabProbe-Diagnostic-V2.cpp','/DCNG_DIAGNOSTIC_NONTARGET','nontarget','Ws2_32.lib'),
        @('Endpoint','CNG-EndpointSnapshot-Diagnostic-V1','wfp_lab\CNG-EndpointSnapshot-Diagnostic-V1.cpp','','endpoint','Iphlpapi.lib')
    )) {
        $exe=Join-Path $BuildRoot ($row[1]+'.exe'); $obj=Join-Path $BuildRoot ($row[1]+'.obj')
        $imports=Join-Path $BuildRoot ($row[4]+'-imports.txt')
        $lines = @(
            '@echo off','setlocal',
            'set "PATH=%SystemRoot%\System32;%SystemRoot%"',
            'set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
            ('call "{0}" -arch=x64 -host_arch=x64 -vcvars_ver=14.44.35207 -winsdk=10.0.26100.0 >nul' -f $Toolchain.Paths.VsDevCmd),
            'if errorlevel 1 exit /b 70',
            'if not "%VCToolsVersion%"=="14.44.35207" exit /b 75',
            'if not "%WindowsSDKVersion%"=="10.0.26100.0\" exit /b 76',
            'set "CL="','set "_CL_="','set "LINK="','set "_LINK_="',
            ('"{0}" /nologo /W4 /WX /O2 /MD /EHsc /std:c++17 /c {1} /Fo"{2}" "{3}"' -f $Toolchain.Paths.Compiler,$row[3],$obj,(Join-Path $SourceRoot $row[2])),
            'if errorlevel 1 exit /b 71',
            ('"{0}" /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /MANIFEST:EMBED /OUT:"{1}" "{2}" {3}' -f $Toolchain.Paths.Linker,$exe,$obj,$row[5]),
            'if errorlevel 1 exit /b 72',
            ('"{0}" /imports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$exe,$imports),
            'if errorlevel 1 exit /b 73'
        )
        if ($row[0] -ceq 'Endpoint') {
            $lines += ('"{0}" /exports "{1}" > "{2}"' -f $Toolchain.Paths.Dumpbin,$WinsockPath,(Join-Path $BuildRoot 'winsock-exports.txt'))
            $lines += 'if errorlevel 1 exit /b 74'
        }
        $lines += 'exit /b 0'
        $plans.Add(@{ Role=$row[0]; ExePath=$exe; ObjectPath=$obj; ImportsPath=$imports
            CmdPath=Join-Path $BuildRoot ('build-'+$row[4]+'.cmd')
            StdoutPath=Join-Path $BuildRoot ('build-'+$row[4]+'.stdout.txt')
            StderrPath=Join-Path $BuildRoot ('build-'+$row[4]+'.stderr.txt'); Lines=[string[]]$lines })
    }
    return $plans.ToArray()
}

function Initialize-DiagnosticNativeJob {
    if ($null -ne ('Cng.DiagnosticPreparation.NativeJob' -as [type])) { return }
    # Native code only supervises cmd/compiler/dumpbin children. Suspended spawn
    # plus a restricted handle list assigns the exact process tree before its
    # first instruction; KILL_ON_JOB_CLOSE also covers PowerShell interruption.
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
namespace Cng.DiagnosticPreparation {
 public sealed class JobProcessEvidence {
  public ulong ProcessId; public string State="Listed",ImagePath,Error;
  public bool? IsInOwnedJob; public long? CreationFileTime;
 }
 public sealed class JobResidualEvidence {
  public string Reason,CapturedUtc,Error; public int ProcessLimit=64,ImagePathLimitChars=1024;
  public uint? NumberOfAssignedProcesses,NumberOfProcessIdsInList; public int CapturedProcessCount;
  public bool Truncated; public int? QueryWin32Error;
  public List<JobProcessEvidence> Processes=new List<JobProcessEvidence>();
 }
 public sealed class JobResult {
  public bool Started, TimedOut, ContainmentVerified;
  public int ProcessId; public long CreationFileTime;
  public int? ExitCode; public string PrimaryError; public JobResidualEvidence ResidualProcesses;
  public List<string> CleanupErrors = new List<string>();
 }
 public static class NativeJob {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int Length; public IntPtr Descriptor; public int Inherit; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI {
   public int Size; public string Reserved, Desktop, Title; public int X,Y,XSize,YSize,XCount,YCount,Fill,Flags;
   public short Show, ReservedSize; public IntPtr ReservedData, Input, Output, Error;
  }
  [StructLayout(LayoutKind.Sequential)] struct SIX { public SI Info; public IntPtr Attributes; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr Process,Thread; public int ProcessId,ThreadId; }
  [StructLayout(LayoutKind.Sequential)] struct BASIC_LIMIT {
   public long ProcessTime,JobTime; public uint Flags; public UIntPtr MinWorking,MaxWorking; public uint ActiveLimit;
   public UIntPtr Affinity; public uint Priority,Scheduling;
  }
  [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes; }
  [StructLayout(LayoutKind.Sequential)] struct EXT_LIMIT {
   public BASIC_LIMIT Basic; public IO_COUNTERS Io; public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;
  }
  [StructLayout(LayoutKind.Sequential)] struct ACCOUNTING {
   public long User,Kernel,PeriodUser,PeriodKernel; public uint Faults,Total,Active,Terminated;
  }
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int type,ref EXT_LIMIT value,uint size);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,out ACCOUNTING value,uint size,IntPtr returned);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int type,[Out] byte[] value,uint size,out uint returned);
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint processId);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool result);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder name,ref uint size);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr process,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long creation,out long exit,out long kernel,out long user);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFileW(string name,uint access,uint share,ref SA attributes,uint disposition,uint flags,IntPtr template);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessW(string application,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr environment,string directory,ref SIX startup,out PI process);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr bytes);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr bytes,IntPtr previous,IntPtr returned);
  [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
  static void Check(bool ok,string operation) { if(!ok) throw new Win32Exception(Marshal.GetLastWin32Error(),operation); }
  static IntPtr File(string path,uint access,uint disposition) {
   SA sa=new SA(); sa.Length=Marshal.SizeOf(typeof(SA)); sa.Inherit=1;
   IntPtr h=CreateFileW(path,access,1,ref sa,disposition,0x80,IntPtr.Zero);
   if(h==new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(),"CreateOwnedCapture"); return h;
  }
  static uint Active(IntPtr job) {
   ACCOUNTING value; Check(QueryInformationJobObject(job,1,out value,(uint)Marshal.SizeOf(typeof(ACCOUNTING)),IntPtr.Zero),"QueryOwnedJob"); return value.Active;
  }
  static bool Drain(IntPtr job) {
   for(int i=0;i<60;i++) { if(Active(job)==0) return true; System.Threading.Thread.Sleep(50); } return Active(job)==0;
  }
  static string Bound(string message) { return message.Length>512 ? message.Substring(0,498)+"...[truncated]" : message; }
  // Pure decoder validates the bounded native list before any returned PID can
  // be opened. ERROR_MORE_DATA retains the supplied prefix, never grows/retries.
  static JobResidualEvidence DecodeProcessIdList(byte[] buffer,int pointerSize,bool succeeded,int error) {
   JobResidualEvidence evidence=new JobResidualEvidence();
   evidence.QueryWin32Error=succeeded ? (int?)null : error;
   if(!succeeded && error!=234) { evidence.Error="OWNED_JOB_PROCESS_LIST_QUERY_FAILED:"+error; return evidence; }
   if((pointerSize!=4 && pointerSize!=8) || buffer==null || buffer.Length!=8+64*pointerSize) {
    evidence.Error="OWNED_JOB_PROCESS_LIST_BUFFER_INVALID"; return evidence;
   }
   uint assigned=BitConverter.ToUInt32(buffer,0),listed=BitConverter.ToUInt32(buffer,4);
   evidence.NumberOfAssignedProcesses=assigned; evidence.NumberOfProcessIdsInList=listed;
   evidence.Truncated=assigned>listed || !succeeded;
   if(listed>64 || listed>assigned) { evidence.Error="OWNED_JOB_PROCESS_LIST_COUNTS_INVALID"; return evidence; }
   HashSet<ulong> seen=new HashSet<ulong>();
   for(int i=0;i<(int)listed;i++) {
    ulong id=pointerSize==8 ? BitConverter.ToUInt64(buffer,8+i*pointerSize) : BitConverter.ToUInt32(buffer,8+i*pointerSize);
    if(id==0 || id>uint.MaxValue || !seen.Add(id)) {
     evidence.Processes.Clear(); evidence.Error="OWNED_JOB_PROCESS_LIST_PID_INVALID"; return evidence;
    }
    JobProcessEvidence process=new JobProcessEvidence(); process.ProcessId=id; evidence.Processes.Add(process);
   }
   evidence.CapturedProcessCount=evidence.Processes.Count; return evidence;
  }
  static void AddIdentityError(JobProcessEvidence process,string error) {
   process.Error=Bound(process.Error==null ? error : process.Error+";"+error);
  }
  static JobResidualEvidence CaptureResidualProcesses(IntPtr job,string reason) {
   byte[] buffer=new byte[8+64*IntPtr.Size]; uint returned;
   bool ok=QueryInformationJobObject(job,3,buffer,(uint)buffer.Length,out returned);
   int error=ok ? 0 : Marshal.GetLastWin32Error();
   JobResidualEvidence evidence=DecodeProcessIdList(buffer,IntPtr.Size,ok,error);
   evidence.Reason=reason; evidence.CapturedUtc=DateTime.UtcNow.ToString("o");
   foreach(JobProcessEvidence process in evidence.Processes) {
    // QUERY_LIMITED_INFORMATION only. A reused PID must pass membership against
    // this exact still-open job before either creation time or image is read.
    IntPtr handle=OpenProcess(0x1000,false,(uint)process.ProcessId);
    if(handle==IntPtr.Zero) {
     int openError=Marshal.GetLastWin32Error(); process.State=(openError==87 || openError==1168) ? "ExitedBeforeOpen" : "OpenFailed";
     AddIdentityError(process,"OpenOwnedProcess:"+openError); continue;
    }
    try {
     bool owned;
     if(!IsProcessInJob(handle,job,out owned)) { process.State="OwnershipQueryFailed"; AddIdentityError(process,"IsProcessInOwnedJob:"+Marshal.GetLastWin32Error()); continue; }
     process.IsInOwnedJob=owned;
     if(!owned) { process.State="NoLongerOwned"; continue; }
     long creation,exit,kernel,user;
     if(GetProcessTimes(handle,out creation,out exit,out kernel,out user)) process.CreationFileTime=creation;
     else AddIdentityError(process,"OwnedProcessCreationTime:"+Marshal.GetLastWin32Error());
     StringBuilder image=new StringBuilder(1024); uint length=1024;
     if(QueryFullProcessImageNameW(handle,0,image,ref length)) {
      if(length<1024 && image.Length==(int)length) process.ImagePath=image.ToString();
      else AddIdentityError(process,"OwnedProcessImageLengthInvalid");
     } else AddIdentityError(process,"OwnedProcessImage:"+Marshal.GetLastWin32Error());
     process.State=process.Error==null ? "OwnedIdentityCaptured" : "OwnedIdentityPartial";
    } catch(Exception e) { process.State="IdentityCaptureFailed"; AddIdentityError(process,Bound(e.Message)); }
    finally { if(!CloseHandle(handle)) AddIdentityError(process,"OwnedQueryHandleClose:"+Marshal.GetLastWin32Error()); }
   }
   return evidence;
  }
  public static JobResult Run(string cmd,string command,string directory,string stdout,string stderr,string environment,int timeoutMs) {
   JobResult r=new JobResult(); PI pi=new PI(); bool assigned=false,attributesReady=false;
   System.Diagnostics.Stopwatch clock=System.Diagnostics.Stopwatch.StartNew();
   IntPtr job=IntPtr.Zero,outFile=IntPtr.Zero,errFile=IntPtr.Zero,input=IntPtr.Zero,attrs=IntPtr.Zero,handles=IntPtr.Zero,env=IntPtr.Zero;
   try {
    if(timeoutMs<1 || timeoutMs>180000) throw new ArgumentException("BUILD_BUDGET_INVALID");
    job=CreateJobObjectW(IntPtr.Zero,null); Check(job!=IntPtr.Zero,"CreateOwnedJob");
    EXT_LIMIT limit=new EXT_LIMIT(); limit.Basic.Flags=0x2000;
    Check(SetInformationJobObject(job,9,ref limit,(uint)Marshal.SizeOf(typeof(EXT_LIMIT))),"SetKillOnClose");
    outFile=File(stdout,0x40000000,1); errFile=File(stderr,0x40000000,1); input=File("NUL",0x80000000,3);
    IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
    attrs=Marshal.AllocHGlobal(size); Check(InitializeProcThreadAttributeList(attrs,1,0,ref size),"InitializeHandleList"); attributesReady=true;
    handles=Marshal.AllocHGlobal(IntPtr.Size*3);
    Marshal.WriteIntPtr(handles,0,input); Marshal.WriteIntPtr(handles,IntPtr.Size,outFile); Marshal.WriteIntPtr(handles,IntPtr.Size*2,errFile);
    Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"RestrictInheritedHandles");
    SIX startup=new SIX(); startup.Info.Size=Marshal.SizeOf(typeof(SIX)); startup.Info.Flags=0x100;
    startup.Info.Input=input; startup.Info.Output=outFile; startup.Info.Error=errFile; startup.Attributes=attrs;
    env=Marshal.StringToHGlobalUni(environment);
    // DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
    // | CREATE_SUSPENDED. Explicit capture handles remain in the restricted list.
    Check(CreateProcessW(cmd,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,true,0x0008040C,env,directory,ref startup,out pi),"CreateSuspendedCompiler");
    r.Started=true; r.ProcessId=pi.ProcessId;
    long exit,kernel,user; Check(GetProcessTimes(pi.Process,out r.CreationFileTime,out exit,out kernel,out user),"OwnedProcessIdentity");
    Check(AssignProcessToJobObject(job,pi.Process),"AssignSuspendedCompilerToJob"); assigned=true;
    Check(ResumeThread(pi.Thread)!=0xffffffff,"ResumeOwnedCompiler");
    int remaining=timeoutMs-(int)clock.ElapsedMilliseconds;
    uint wait=remaining>0 ? WaitForSingleObject(pi.Process,(uint)remaining) : 258;
    if(wait==258) { r.TimedOut=true; throw new TimeoutException("DIAGNOSTIC_BUILD_TIMEOUT_NO_RETRY"); }
    if(wait!=0) throw new Win32Exception(Marshal.GetLastWin32Error(),"WaitOwnedCompiler");
    uint code; Check(GetExitCodeProcess(pi.Process,out code),"OwnedCompilerExit"); r.ExitCode=unchecked((int)code);
    if(!Drain(job)) throw new InvalidOperationException("DIAGNOSTIC_BUILD_DESCENDANTS_REMAIN");
    r.ContainmentVerified=true;
   } catch(Exception e) {
    r.PrimaryError=Bound(e.Message);
    // Preserve failure first; diagnostic failures cannot skip exact-job cleanup
    // or replace the original timeout/drain error. Capture precedes termination.
    if(assigned) {
     try { r.ResidualProcesses=CaptureResidualProcesses(job,r.TimedOut ? "TimeoutBeforeTermination" : "FailureBeforeTermination"); }
     catch(Exception diagnosticError) {
      r.ResidualProcesses=new JobResidualEvidence(); r.ResidualProcesses.Reason="CaptureFailedBeforeTermination";
      r.ResidualProcesses.CapturedUtc=DateTime.UtcNow.ToString("o"); r.ResidualProcesses.Error=Bound(diagnosticError.Message);
     }
    }
   }
   finally {
    if(pi.Process!=IntPtr.Zero && !r.ContainmentVerified) {
     try {
      if(assigned) { Check(TerminateJobObject(job,124),"TerminateOwnedCompilerTree"); r.ContainmentVerified=Drain(job); }
      else { Check(TerminateProcess(pi.Process,124),"TerminateUnresumedCompiler"); r.ContainmentVerified=WaitForSingleObject(pi.Process,3000)==0; }
      if(!r.ContainmentVerified) r.CleanupErrors.Add("OWNED_COMPILER_TREE_EXIT_UNVERIFIED");
     } catch(Exception e) { r.CleanupErrors.Add(Bound(e.Message)); }
    }
    // Closing this job kills only its assigned compiler descendants.
    foreach(IntPtr h in new IntPtr[]{pi.Thread,pi.Process,job,input,outFile,errFile}) {
     if(h!=IntPtr.Zero && !CloseHandle(h)) r.CleanupErrors.Add("OWNED_HANDLE_CLOSE_FAILED:"+Marshal.GetLastWin32Error());
    }
    if(attributesReady) DeleteProcThreadAttributeList(attrs);
    if(attrs!=IntPtr.Zero) Marshal.FreeHGlobal(attrs);
    if(handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles);
    if(env!=IntPtr.Zero) Marshal.FreeHGlobal(env);
   }
   return r;
  }
 }
}
'@ -ErrorAction Stop | Out-Null
}
function Invoke-DiagnosticChildJob {
    param($Plan,[string]$Cmd,[string]$EnvironmentBlock,[int]$BudgetMs)
    $initialization=[Diagnostics.Stopwatch]::StartNew()
    Initialize-DiagnosticNativeJob
    $BudgetMs-=[int]$initialization.ElapsedMilliseconds; $initialization.Stop()
    if ($BudgetMs -le 0) { throw 'DIAGNOSTIC_BUILD_TIMEOUT_NO_RETRY' }
    $arguments='"'+$Cmd+'" /D /C ""'+$Plan.CmdPath+'""'
    return [Cng.DiagnosticPreparation.NativeJob]::Run($Cmd,$arguments,[IO.Path]::GetDirectoryName($Plan.CmdPath),
        $Plan.StdoutPath,$Plan.StderrPath,$EnvironmentBlock,$BudgetMs)
}
function ConvertTo-DiagnosticResidualRecord {
    param($Evidence)
    if ($null -eq $Evidence) { return $null }
    $processes=@($Evidence.Processes | ForEach-Object {
        @{ ProcessId=$_.ProcessId; State=$_.State; IsInOwnedJob=$_.IsInOwnedJob
            CreationFileTime=$_.CreationFileTime; ImagePath=$_.ImagePath; Error=$_.Error }
    })
    return @{ Reason=$Evidence.Reason; CapturedUtc=$Evidence.CapturedUtc; ProcessLimit=$Evidence.ProcessLimit
        ImagePathLimitChars=$Evidence.ImagePathLimitChars; NumberOfAssignedProcesses=$Evidence.NumberOfAssignedProcesses
        NumberOfProcessIdsInList=$Evidence.NumberOfProcessIdsInList; CapturedProcessCount=$Evidence.CapturedProcessCount
        Truncated=$Evidence.Truncated; QueryWin32Error=$Evidence.QueryWin32Error; Error=$Evidence.Error; Processes=$processes }
}
function Invoke-DiagnosticBuildCommands {
    param([object[]]$Plans,[string]$Cmd,[string]$EnvironmentBlock,$Records,$CleanupErrors)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($plan in $Plans) {
            $remaining=180000-[int]$clock.ElapsedMilliseconds
            if ($remaining -le 0) { throw 'DIAGNOSTIC_BUILD_TIMEOUT_NO_RETRY' }
            $child=Invoke-DiagnosticChildJob $plan $Cmd $EnvironmentBlock $remaining
            $record=@{ Role=$plan.Role; Started=$child.Started; ProcessId=$child.ProcessId; CreationFileTime=$child.CreationFileTime
                ExitCode=$child.ExitCode; TimedOut=$child.TimedOut; ContainmentVerified=$child.ContainmentVerified
                PrimaryError=$child.PrimaryError; BudgetMs=$remaining; ResidualProcesses=(ConvertTo-DiagnosticResidualRecord $child.ResidualProcesses) }
            $Records.Add($record)
            foreach ($message in $child.CleanupErrors) { $CleanupErrors.Add('BUILD_CHILD:'+ (Limit-DiagnosticError ([string]$message))) }
            if (-not [string]::IsNullOrEmpty($child.PrimaryError)) { throw $child.PrimaryError }
            if (-not $child.Started -or -not $child.ContainmentVerified) { throw 'DIAGNOSTIC_BUILD_CHILD_CONTAINMENT_UNVERIFIED' }
            if ($child.ExitCode -ne 0) { throw ('DIAGNOSTIC_BUILD_FAILED_NO_RETRY:'+$plan.Role+':'+$child.ExitCode) }
        }
    } finally { $clock.Stop() }
}
function Get-DiagnosticRawTextNames {
    return @('build-target.stdout.txt','build-target.stderr.txt','build-nontarget.stdout.txt','build-nontarget.stderr.txt',
        'build-endpoint.stdout.txt','build-endpoint.stderr.txt','target-imports.txt','nontarget-imports.txt','endpoint-imports.txt','winsock-exports.txt')
}
function Get-DiagnosticRawTextEvidence {
    param([string]$Directory,[string]$Nonce,[string]$Reference,[string]$PackageHash,[bool]$Owned)
    $files=New-Object 'Collections.Generic.List[object]'
    $failure=$null
    if ($Owned) {
        try { Assert-DiagnosticOwner $Directory $Nonce $Reference $PackageHash }
        catch { $failure=Limit-DiagnosticError ([string]$_.Exception.Message) }
    }
    foreach ($name in @(Get-DiagnosticRawTextNames)) {
        $record=@{ Name=$name; State='NotObserved'; ObservedBytes=$null; CapturedBytes=0
            CapturedSha256=$null; ContentBase64=$null; Truncated=$false; Error=$null }
        $stream=$null
        if ($Owned) {
            try {
                if ($null -ne $failure) { throw $failure }
                $path=Join-Path (Join-Path $Directory 'build') $name
                $null=Assert-DiagnosticLocalPath $path
                if (-not (Test-Path -LiteralPath $path)) { $record.State='Missing' }
                else {
                    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'DIAGNOSTIC_BUILD_RAW_TEXT_NOT_FILE' }
                    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                    $record.ObservedBytes=[long]$stream.Length
                    $count=[int][Math]::Min([long]262144,$stream.Length)
                    $bytes=New-Object byte[] $count; $offset=0
                    while ($offset -lt $count) {
                        $read=$stream.Read($bytes,$offset,$count-$offset)
                        if ($read -le 0) { throw 'DIAGNOSTIC_BUILD_RAW_TEXT_SHORT_READ' }; $offset+=$read
                    }
                    if ($stream.Length -ne $record.ObservedBytes) { throw 'DIAGNOSTIC_BUILD_RAW_TEXT_LENGTH_CHANGED' }
                    $record.CapturedSha256=Get-DiagnosticSha256 $bytes; $record.ContentBase64=[Convert]::ToBase64String($bytes)
                    $record.CapturedBytes=$count; $record.Truncated=($record.ObservedBytes -gt 262144)
                    $record.State=$(if ($record.Truncated) { 'Truncated' } else { 'Captured' })
                }
            } catch {
                $record.State='Error'; $record.CapturedBytes=0; $record.CapturedSha256=$null; $record.ContentBase64=$null; $record.Truncated=$false
                $record.Error=Limit-DiagnosticError ([string]$_.Exception.Message)
            } finally {
                if ($null -ne $stream) {
                    try { $stream.Dispose() } catch { $record.Error=Limit-DiagnosticError ('CAPTURE_DISPOSE:'+ [string]$_.Exception.Message) }
                }
            }
        }
        $files.Add($record)
    }
    $total=0; foreach ($record in $files) { $total+=$record.CapturedBytes }
    return @{ Schema='CNG_A750P0_DIAGNOSTIC_INLINE_TEXT_EVIDENCE_V1'; RunNonce=$Nonce; ApprovalReference=$Reference; PackageSha256=$PackageHash
        PerFileLimitBytes=262144; TotalLimitBytes=2621440; TotalCapturedBytes=$total
        Complete=(@($files | Where-Object { $_.State -cne 'Captured' -or $null -ne $_.Error }).Count -eq 0); Files=@($files.ToArray()) }
}
function Invoke-DiagnosticGuestBuild {
    param([string]$PackageRoot,[string]$RunNonce,[string]$ApprovalReference,[string]$ExpectedPackageSha256,[string]$OperationKind)
    $reviewHash='94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A'
    $result=@{
        Schema='CNG_A750P0_DIAGNOSTIC_GUEST_BUILD_RESULT_V1'; RunNonce=$RunNonce; ApprovalReference=$ApprovalReference
        OperationKind=$OperationKind; PackageSha256=$ExpectedPackageSha256; SourceReviewSha256=$reviewHash
        Success=$false; PrimaryError=$null; CleanupErrors=@(); BuildStarted=$false; BuildTimedOut=$false
        ContainmentUnverified=$false; EvidenceDirectory=$null; PackageRoot=$PackageRoot
        Before=$null; After=$null; PostGuestGuardPassed=$false; Toolchain=@(); Sources=@(); Artifacts=@(); Commands=@()
        WinsockBefore=$null; WinsockAfter=$null; RawTextEvidence=$null
        ToolExecutionCount=0; EndpointQueryCount=0; WfpChangeCount=0; AutomaticRetryCount=0
        DiagnosticToolsExecuted=$false; ExistingProbesModified=$false; ProductionAuthorized=$false
    }
    $cleanup=New-Object 'Collections.Generic.List[string]'; $commands=New-Object 'Collections.Generic.List[object]'
    $owned=$false; $directory=$null; $pins=New-Object 'Collections.Generic.List[object]'
    try {
        # Arguments and local path checks precede even the first Guest query.
        Assert-DiagnosticArguments $RunNonce $ApprovalReference $ExpectedPackageSha256 $OperationKind
        $PackageRoot=Assert-DiagnosticLocalPath $PackageRoot
        $local=Assert-DiagnosticLocalPath $env:LOCALAPPDATA
        $expectedRoot=Join-Path $local ('CNG-A750P0-Diagnostic-Package-'+$RunNonce)
        if (-not [string]::Equals($PackageRoot,$expectedRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'DIAGNOSTIC_BUILD_PACKAGE_DESTINATION_MISMATCH' }
        $result.PackageRoot=$PackageRoot
        $result.Sources=@(Assert-DiagnosticPackage $PackageRoot $ExpectedPackageSha256 $reviewHash)
        $result.Before=Get-DiagnosticGuestFacts; Assert-DiagnosticGuestFacts $result.Before
        $toolchain=Get-DiagnosticToolchain; $result.Toolchain=@($toolchain.Identities)
        $directory=Join-Path $local ('CNG-A750P0-Diagnostic-Preparation-'+$RunNonce)
        New-DiagnosticOwnedDirectory $directory $RunNonce $ApprovalReference $ExpectedPackageSha256 $result.Before.Sid
        $owned=$true; $result.EvidenceDirectory=$directory
        $sourceRoot=Join-Path $directory 'source'; $buildRoot=Join-Path $directory 'build'
        [IO.Directory]::CreateDirectory((Join-Path $sourceRoot 'wfp_lab')) | Out-Null
        [IO.Directory]::CreateDirectory($buildRoot) | Out-Null
        foreach ($record in $result.Sources) {
            $destination=Join-Path $sourceRoot $record.Role.Replace('/','\')
            $bytes=[IO.File]::ReadAllBytes($record.Path)
            if ((Get-DiagnosticSha256 $bytes) -cne $record.Sha256) { throw 'DIAGNOSTIC_BUILD_COPY_SOURCE_CHANGED' }
            $stream=New-Object IO.FileStream($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
            $pins.Add([IO.File]::Open($destination,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        }
        # Pin toolchain and DLL inputs read-only until all three commands finish.
        foreach ($record in $result.Toolchain) {
            $pins.Add([IO.File]::Open($record.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        }
        $winsockPath=Join-Path $env:SystemRoot 'System32\ws2_32.dll'
        $result.WinsockBefore=Get-DiagnosticFileIdentity $winsockPath 'Winsock' 'Dependency'
        $pins.Add([IO.File]::Open($winsockPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        $plans=@(Get-DiagnosticBuildPlans $sourceRoot $buildRoot $toolchain $winsockPath)
        foreach ($plan in $plans) {
            # Encoding.Default preserves Unicode Windows profile paths in cmd's
            # current ANSI code page; reject any lossy round-trip before spawn.
            $text=($plan.Lines -join "`r`n")+"`r`n"; $encoding=[Text.Encoding]::Default
            $bytes=$encoding.GetBytes($text)
            if ($encoding.GetString($bytes) -cne $text) { throw 'DIAGNOSTIC_BUILD_CMD_ENCODING_LOSS' }
            $stream=New-Object IO.FileStream($plan.CmdPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
            $pins.Add([IO.File]::Open($plan.CmdPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        }
        # Re-hash after acquiring read-only handles, closing the identity-to-pin
        # race before any compiler command can start.
        foreach ($record in $result.Toolchain) {
            if ((Get-DiagnosticFileIdentity $record.Path).Sha256 -cne $record.Sha256) { throw 'DIAGNOSTIC_BUILD_TOOLCHAIN_CHANGED_BEFORE_START' }
        }
        if ((Get-DiagnosticFileIdentity $winsockPath).Sha256 -cne $result.WinsockBefore.Sha256) { throw 'DIAGNOSTIC_BUILD_WINSOCK_CHANGED_BEFORE_START' }
        foreach ($record in $result.Sources) {
            $copied=Get-DiagnosticFileIdentity (Join-Path $sourceRoot $record.Role.Replace('/','\'))
            if ($record.Sha256 -cne $copied.Sha256 -or $record.Bytes -ne $copied.Bytes) { throw 'DIAGNOSTIC_BUILD_COPIED_SOURCE_CHANGED_BEFORE_START' }
        }
        Write-DiagnosticNewJson (Join-Path $directory 'operation.json') @{
            RunNonce=$RunNonce; ApprovalReference=$ApprovalReference; OperationKind=$OperationKind
            PackageSha256=$ExpectedPackageSha256; SourceReviewSha256=$reviewHash; BuildBudgetMs=180000
            Msvc=$toolchain.Msvc; WindowsSdk=$toolchain.WindowsSdk; ToolExecutionCount=0; Sources=$result.Sources; Toolchain=$result.Toolchain
        }
        Invoke-DiagnosticBuildCommands $plans $toolchain.Paths.Cmd (New-DiagnosticChildEnvironment) $commands $cleanup
        $result.WinsockAfter=Get-DiagnosticFileIdentity $winsockPath 'Winsock' 'Dependency'
        if ($result.WinsockBefore.Sha256 -cne $result.WinsockAfter.Sha256) { throw 'DIAGNOSTIC_BUILD_WINSOCK_CHANGED' }
        $null=Assert-DiagnosticPackage $PackageRoot $ExpectedPackageSha256 $reviewHash
        foreach ($record in $result.Sources) {
            $copied=Get-DiagnosticFileIdentity (Join-Path $sourceRoot $record.Role.Replace('/','\'))
            if ($record.Sha256 -cne $copied.Sha256 -or $record.Bytes -ne $copied.Bytes) { throw 'DIAGNOSTIC_BUILD_COPIED_SOURCE_CHANGED' }
        }
        foreach ($record in $result.Toolchain) {
            if ((Get-DiagnosticFileIdentity $record.Path).Sha256 -cne $record.Sha256) { throw 'DIAGNOSTIC_BUILD_TOOLCHAIN_CHANGED' }
        }
        $artifacts=New-Object 'Collections.Generic.List[object]'
        foreach ($plan in $plans) {
            $artifacts.Add((Get-DiagnosticFileIdentity $plan.ExePath $plan.Role 'Exe'))
            $artifacts.Add((Get-DiagnosticFileIdentity $plan.ObjectPath $plan.Role 'Object'))
            $artifacts.Add((Get-DiagnosticFileIdentity $plan.ImportsPath $plan.Role 'Imports'))
        }
        $artifacts.Add((Get-DiagnosticFileIdentity (Join-Path $buildRoot 'winsock-exports.txt') 'Winsock' 'Exports'))
        $result.Artifacts=@($artifacts.ToArray())
    } catch { $result.PrimaryError=Limit-DiagnosticError ([string]$_.Exception.Message) }
    finally {
        foreach ($pin in $pins) {
            try { $pin.Dispose() } catch { $cleanup.Add('INPUT_PIN_CLEANUP:'+(Limit-DiagnosticError ([string]$_.Exception.Message))) }
        }
        if ($owned) {
            try {
                Assert-DiagnosticOwner $directory $RunNonce $ApprovalReference $ExpectedPackageSha256
                $result.After=Get-DiagnosticGuestFacts; Assert-DiagnosticGuestFacts $result.After; $result.PostGuestGuardPassed=$true
            } catch { $cleanup.Add('GUEST_POST_GUARD:'+(Limit-DiagnosticError ([string]$_.Exception.Message))) }
        }
    }
    $result.Commands=@($commands.ToArray())
    $result.BuildStarted=(@($commands | Where-Object { $_.Started }).Count -gt 0)
    $result.BuildTimedOut=(@($commands | Where-Object { $_.TimedOut }).Count -gt 0 -or $result.PrimaryError -ceq 'DIAGNOSTIC_BUILD_TIMEOUT_NO_RETRY')
    $result.ContainmentUnverified=(@($commands | Where-Object { $_.Started -and -not $_.ContainmentVerified }).Count -gt 0)
    $result.RawTextEvidence=Get-DiagnosticRawTextEvidence $directory $RunNonce $ApprovalReference $ExpectedPackageSha256 $owned
    foreach ($record in $result.RawTextEvidence.Files) {
        if ($record.State -cin @('Error','Truncated') -or ($commands.Count -eq 3 -and $record.State -ceq 'Missing')) {
            $cleanup.Add('RAW_TEXT_EVIDENCE:'+$record.Name+':'+$record.State+':'+[string]$record.Error)
        }
    }
    $result.Success=($null -eq $result.PrimaryError -and $cleanup.Count -eq 0 -and $result.PostGuestGuardPassed -and $commands.Count -eq 3)
    $result.CleanupErrors=@($cleanup.ToArray())
    if ($owned) {
        try { Write-DiagnosticNewJson (Join-Path $directory 'guest-result.json') $result }
        catch {
            $cleanup.Add('RESULT_PRESERVATION:'+(Limit-DiagnosticError ([string]$_.Exception.Message)))
            $result.CleanupErrors=@($cleanup.ToArray()); $result.Success=$false
        }
    }
    return $result
}
# Single result object only. No policy change, retry, diagnostic invocation or
# external upload is part of this operation; versioned EXE/OBJ stay in Guest.
Invoke-DiagnosticGuestBuild $PackageRoot $RunNonce $ApprovalReference $ExpectedPackageSha256 $OperationKind
