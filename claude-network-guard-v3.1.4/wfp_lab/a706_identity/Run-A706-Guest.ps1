param(
    [Parameter(Mandatory)][ValidateSet('Inspect','Prepare','Run')][string]$Operation,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$Nonce,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$SHA256,
    [Parameter(Mandatory)][ValidateRange(1024,16777216)][long]$Bytes,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$UpgradeSHA256,
    [Parameter(Mandatory)][ValidateRange(1024,16777216)][long]$UpgradeBytes,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$OwnerNonce
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = 'C:\CNG-A706'
$run = Join-Path $root $Nonce
function Get-GuestScope {
    $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $os = Get-CimInstance Win32_OperatingSystem
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $addresses = @(Get-NetIPAddress | Where-Object { $_.IPAddress -notin @('127.0.0.1','::1') })
    $routes = @(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0'))
    if (-not [Environment]::Is64BitProcess -or $env:COMPUTERNAME -cne 'CNG-A706-LAB' -or -not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $os.BuildNumber -cne '26300' -or $physical.Count -ne 0 -or $routes.Count -ne 0 -or $addresses.Count -ne 0 -or (Get-Service BFE).Status -ne 'Running') { throw 'A706_GUEST_RUNTIME_SCOPE' }
    $cs=Get-CimInstance Win32_ComputerSystem
    $ownerPath='C:\Windows\Setup\Scripts\A706Owner.json'
    Assert-OrdinaryPath $ownerPath
    $owner=[IO.File]::ReadAllText($ownerPath)|ConvertFrom-Json
    if ($cs.Manufacturer -cne 'Microsoft Corporation' -or $cs.Model -cne 'Virtual Machine' -or $owner.Schema -cne 'CNG_A706_GUEST_OWNER_V1' -or $owner.Nonce -cne $OwnerNonce -or $owner.Hostname -cne 'CNG-A706-LAB' -or $owner.HostVMName -cne ('CNG-A706-Identity-'+$OwnerNonce.Substring(0,8))) {throw 'A706_GUEST_OWNER_SCOPE'}
    $ubr = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    return @{Hostname=$env:COMPUTERNAME;Build=$os.BuildNumber;UBR=$ubr;OwnerNonce=$owner.Nonce;HostVMName=$owner.HostVMName;Manufacturer=$cs.Manufacturer;Model=$cs.Model;PhysicalNICs=$physical.Count;NonLoopbackAddresses=$addresses.Count;DefaultRoutes=$routes.Count;BFE='Running';Admin=$true;UTC=[DateTime]::UtcNow.ToString('o')}
}
function Assert-OrdinaryPath([string]$Path) {
    $cursor=$Path
    while(-not [string]::IsNullOrEmpty($cursor)) {
        $item=Get-Item -LiteralPath $cursor -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'A706_GUEST_RUNTIME_REPARSE' }
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
}
function Initialize-Collection {
    if ('CngA706Collection.ReadWrite' -as [type]) {return}
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace CngA706Collection {
 public static class ReadWrite {
  [StructLayout(LayoutKind.Explicit,Size=16)] struct Value {
   [FieldOffset(0)] public uint Type;
   [FieldOffset(8)] public uint UInt32;
  }
  [DllImport("Fwpuclnt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
  static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern uint FwpmEngineClose0(IntPtr engine);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern uint FwpmEngineGetOption0(IntPtr engine,uint option,out IntPtr value);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern uint FwpmEngineSetOption0(IntPtr engine,uint option,ref Value value);
  [DllImport("Fwpuclnt.dll",ExactSpelling=true)] static extern void FwpmFreeMemory0(ref IntPtr memory);
  static void Check(uint status) {if(status!=0) throw new InvalidOperationException("A706_COLLECTION_API_"+status);}
  public static uint Get() {
   IntPtr engine=IntPtr.Zero,memory=IntPtr.Zero;
   try {
    Check(FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine));
    Check(FwpmEngineGetOption0(engine,0,out memory));
    if(memory==IntPtr.Zero) throw new InvalidOperationException("A706_COLLECTION_NULL");
    Value value=(Value)Marshal.PtrToStructure(memory,typeof(Value));
    if(value.Type!=3 || value.UInt32>1) throw new InvalidOperationException("A706_COLLECTION_TYPE");
    return value.UInt32;
   } finally {if(memory!=IntPtr.Zero) FwpmFreeMemory0(ref memory);if(engine!=IntPtr.Zero) Check(FwpmEngineClose0(engine));}
  }
  public static void Set(uint requested) {
   if(requested>1) throw new InvalidOperationException("A706_COLLECTION_BOUND");
   IntPtr engine=IntPtr.Zero;
   try {
    Check(FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine));
    Value value=new Value();value.Type=3;value.UInt32=requested;
    Check(FwpmEngineSetOption0(engine,0,ref value));
   } finally {if(engine!=IntPtr.Zero) Check(FwpmEngineClose0(engine));}
  }
 }
}
'@ -Language CSharp
}

$before = Get-GuestScope
if ($Operation -ceq 'Inspect') { return $before }
if ($Operation -ceq 'Prepare') {
    if (-not (Test-Path -LiteralPath $root)) { $null = New-Item -Path $root -ItemType Directory }
    Assert-OrdinaryPath $root
    if (Test-Path -LiteralPath $run) { throw 'A706_GUEST_RUNTIME_DIR_EXISTS' }
    $null = New-Item -Path $run -ItemType Directory
    return @{Scope=$before;Directory=$run}
}
Assert-OrdinaryPath $root
Assert-OrdinaryPath $run
$writer = Join-Path $run 'CNG-A706-Writer.exe'
$upgrade = Join-Path $run 'CNG-A706-Upgrade.exe'
function Get-Evidence([string]$Path) {
    Assert-OrdinaryPath $Path
    $info = Get-Item -LiteralPath $Path
    return @{Name=$info.Name;Bytes=[long]$info.Length;SHA256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
}
$inputs = @(Get-ChildItem -LiteralPath $run -Force)
if ($inputs.Count -ne 2 -or @($inputs.FullName|Where-Object {$_ -cnotin @($writer,$upgrade)}).Count) { throw 'A706_GUEST_WRITER_CONTENTS' }
$writerProof = Get-Evidence $writer
if ($writerProof.Bytes -ne $Bytes -or $writerProof.SHA256 -cne $SHA256) { throw 'A706_GUEST_WRITER_PIN' }
$upgradeProof = Get-Evidence $upgrade
if ($upgradeProof.Bytes -ne $UpgradeBytes -or $upgradeProof.SHA256 -cne $UpgradeSHA256 -or $UpgradeSHA256 -ceq $SHA256) {throw 'A706_GUEST_UPGRADE_PIN'}
$copies = @($writerProof,$upgradeProof)
foreach ($role in @('A','B','C')) {
    $copy = Join-Path $run "CNG-A706-$role.exe"
    Copy-Item -LiteralPath $writer -Destination $copy
    $proof = Get-Evidence $copy
    if ($proof.Bytes -ne $Bytes -or $proof.SHA256 -cne $SHA256) { throw 'A706_GUEST_ROLE_PIN' }
    $copies += $proof
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = $writer
$info.Arguments = "--run $Nonce"
$info.WorkingDirectory = $run
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.EnvironmentVariables['CNG_A706_GUEST'] = 'A706_ZERO_NIC_ISOLATED_GUEST'
$process = [Diagnostics.Process]::new()
$process.StartInfo = $info
$stdoutPath = Join-Path $run 'a706-native.stdout.txt'
$stderrPath = Join-Path $run 'a706-native.stderr.txt'
$stdoutFile = $null
$stderrFile = $null
$started = $false
$timedOut = $false
$exitCode = $null
$writerPID = $null
$failure = $null
$startedUtc = [DateTime]::UtcNow.ToString('o')
Initialize-Collection
$collectionOriginal = [CngA706Collection.ReadWrite]::Get()
if ($collectionOriginal -notin @(0,1)) {throw 'A706_GUEST_COLLECTION_VALUE'}
$collectionPrepared=$null
$collectionRestored=$null
try {
    if ($collectionOriginal -eq 0) {[CngA706Collection.ReadWrite]::Set(1)}
    $collectionPrepared=[CngA706Collection.ReadWrite]::Get()
    if ($collectionPrepared -ne 1) {throw 'A706_GUEST_COLLECTION_PREPARE'}
    $stdoutFile = [IO.File]::Open($stdoutPath,[IO.FileMode]::CreateNew)
    $stderrFile = [IO.File]::Open($stderrPath,[IO.FileMode]::CreateNew)
    if (-not $process.Start()) { throw 'A706_GUEST_WRITER_START' }
    $started = $true
    $writerPID = $process.Id
    $outCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdoutFile)
    $errCopy = $process.StandardError.BaseStream.CopyToAsync($stderrFile)
    $process.StandardInput.WriteLine('A706 APPID POLICY ISOLATED GUEST ONLY')
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(240000)) {
        $timedOut = $true
        $null = & "$env:SystemRoot\System32\taskkill.exe" /PID $writerPID /T /F
        if (-not $process.WaitForExit(10000)) { throw 'A706_GUEST_WRITER_TIMEOUT_TERMINATION' }
    }
    if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outCopy,$errCopy),10000)) { throw 'A706_GUEST_WRITER_CAPTURE_TIMEOUT' }
    $exitCode = $process.ExitCode
} catch {
    $failure = @{ErrorId=[string]$_.FullyQualifiedErrorId;Message=[string]$_.Exception.Message}
} finally {
    try {
        if ($started -and -not $process.HasExited) { $null = & "$env:SystemRoot\System32\taskkill.exe" /PID $writerPID /T /F }
        if ($null -ne $stdoutFile) { $stdoutFile.Dispose() }
        if ($null -ne $stderrFile) { $stderrFile.Dispose() }
        $process.Dispose()
    } finally {
        if ([CngA706Collection.ReadWrite]::Get() -ne $collectionOriginal) {[CngA706Collection.ReadWrite]::Set($collectionOriginal)}
        $collectionRestored=[CngA706Collection.ReadWrite]::Get()
        if ($collectionRestored -ne $collectionOriginal) {throw 'A706_GUEST_COLLECTION_RESTORE'}
    }
}
$after = Get-GuestScope
$finishedUtc = [DateTime]::UtcNow.ToString('o')
$info.Arguments = "--absence $Nonce"
$info.RedirectStandardInput = $true
$absence = [Diagnostics.Process]::new()
$absence.StartInfo = $info
$absencePath = Join-Path $run 'a706-absence.txt'
$absenceResult = $null
try {
    if (-not $absence.Start()) { throw 'A706_GUEST_ABSENCE_START' }
    $absence.StandardInput.Close()
    $absenceOut = $absence.StandardOutput.ReadToEndAsync()
    $absenceErr = $absence.StandardError.ReadToEndAsync()
    if (-not $absence.WaitForExit(12000)) { $absence.Kill(); throw 'A706_GUEST_ABSENCE_TIMEOUT' }
    if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($absenceOut,$absenceErr),2000)) { throw 'A706_GUEST_ABSENCE_CAPTURE_TIMEOUT' }
    $absenceExpected="A706 ABSENT stage=failure_recheck sublayer=1 filters=2 session=1`nA706 COLLECTION recheck=$collectionOriginal"
    $absenceResult = @{Pid=$absence.Id;ExitCode=$absence.ExitCode;Matches=($absenceOut.Result.TrimEnd().Replace("`r",'') -ceq $absenceExpected);EmptyStderr=($absenceErr.Result.Length -eq 0);CollectionOriginal=$collectionOriginal;CollectionPrepared=$collectionPrepared;CollectionRestored=$collectionRestored;IndependentCollectionMatches=($absenceOut.Result.TrimEnd().Replace("`r",'') -ceq $absenceExpected)}
    [IO.File]::WriteAllText($absencePath,($absenceOut.Result + $absenceErr.Result),[Text.ASCIIEncoding]::new())
} finally { $absence.Dispose() }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archivePath = Join-Path $run 'a706-child-receipts.zip'
$children = @(Get-ChildItem -LiteralPath $run -File|Where-Object {$_.Name -match '^(case|branch)-[0-9]+\.bin$'})
if ($children.Count -gt 29) { throw 'A706_GUEST_CHILD_RECEIPT_COUNT' }
$archive = [IO.Compression.ZipFile]::Open($archivePath,[IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($child in $children) {
        if ($child.Name -cnotmatch '^(case|branch)-(0|[1-9][0-9]{0,2})\.bin$' -or $child.Length -ne 128) { throw 'A706_GUEST_CHILD_RECEIPT_SHAPE' }
        Assert-OrdinaryPath $child.FullName
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$child.FullName,$child.Name)
    }
} finally { $archive.Dispose() }
return @{Nonce=$Nonce;Directory=$run;Before=$before;After=$after;Copies=$copies;WriterPID=$writerPID;StartedUTC=$startedUtc;FinishedUTC=$finishedUtc;TimedOut=$timedOut;ExitCode=$exitCode;Failure=$failure;Stdout=(Get-Evidence $stdoutPath);Stderr=(Get-Evidence $stderrPath);Absence=(Get-Evidence $absencePath);AbsenceResult=$absenceResult;ChildReceipts=(Get-Evidence $archivePath);ChildCount=$children.Count;CaseCount=@($children|Where-Object Name -like 'case-*').Count;BranchCount=@($children|Where-Object Name -like 'branch-*').Count;Collection=@{Original=$collectionOriginal;Prepared=$collectionPrepared;Restored=$collectionRestored};FinalCopies=@(Get-ChildItem -LiteralPath $run -Filter '*.exe' -File|ForEach-Object {Get-Evidence $_.FullName})}
