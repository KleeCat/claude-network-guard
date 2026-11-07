param(
    [Parameter(Mandatory)][ValidateSet('Inspect','Prepare','Run')][string]$Operation,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$Nonce,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$SHA256,
    [Parameter(Mandatory)][ValidateRange(1024,16777216)][long]$Bytes
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = 'C:\CNG-A704-Lab'
$run = Join-Path $root $Nonce
function Get-GuestScope {
    $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $os = Get-CimInstance Win32_OperatingSystem
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $addresses = @(Get-NetIPAddress | Where-Object { $_.IPAddress -notin @('127.0.0.1','::1') })
    $routes = @(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0'))
    if ($env:COMPUTERNAME -cne 'CNG-A704-IPC' -or -not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $os.BuildNumber -cne '26300' -or $physical.Count -ne 0 -or $routes.Count -ne 0 -or $addresses.Count -ne 0 -or (Get-Service BFE).Status -ne 'Running') { throw 'A704_GUEST_RUNTIME_SCOPE' }
    $ubr = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    return @{Hostname=$env:COMPUTERNAME;Build=$os.BuildNumber;UBR=$ubr;PhysicalNICs=$physical.Count;NonLoopbackAddresses=$addresses.Count;DefaultRoutes=$routes.Count;BFE='Running';Admin=$true;UTC=[DateTime]::UtcNow.ToString('o')}
}
function Assert-OrdinaryPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'A704_GUEST_RUNTIME_REPARSE' }
}
$before = Get-GuestScope
if ($Operation -ceq 'Inspect') { return $before }
if ($Operation -ceq 'Prepare') {
    if (-not (Test-Path -LiteralPath $root)) { $null = New-Item -Path $root -ItemType Directory }
    Assert-OrdinaryPath $root
    if (Test-Path -LiteralPath $run) { throw 'A704_GUEST_RUNTIME_DIR_EXISTS' }
    $null = New-Item -Path $run -ItemType Directory
    return @{Scope=$before;Directory=$run}
}
Assert-OrdinaryPath $root
Assert-OrdinaryPath $run
$writer = Join-Path $run 'CNG-A704-Writer.exe'
function Get-Evidence([string]$Path) {
    Assert-OrdinaryPath $Path
    $info = Get-Item -LiteralPath $Path
    return @{Name=$info.Name;Bytes=[long]$info.Length;SHA256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
}
$inputs = @(Get-ChildItem -LiteralPath $run -Force)
if ($inputs.Count -ne 1 -or $inputs[0].FullName -cne $writer) { throw 'A704_GUEST_WRITER_CONTENTS' }
$writerProof = Get-Evidence $writer
if ($writerProof.Bytes -ne $Bytes -or $writerProof.SHA256 -cne $SHA256) { throw 'A704_GUEST_WRITER_PIN' }
$copies = @($writerProof)
foreach ($role in @('Target','Cowork','Code','NonTarget')) {
    $copy = Join-Path $run "CNG-A704-$role.exe"
    Copy-Item -LiteralPath $writer -Destination $copy
    $proof = Get-Evidence $copy
    if ($proof.Bytes -ne $Bytes -or $proof.SHA256 -cne $SHA256) { throw 'A704_GUEST_ROLE_PIN' }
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
$info.EnvironmentVariables['CNG_A704_GUEST'] = 'A704_ZERO_NIC_ISOLATED_GUEST'
$process = [Diagnostics.Process]::new()
$process.StartInfo = $info
$stdoutPath = Join-Path $run 'a704-native.stdout.txt'
$stderrPath = Join-Path $run 'a704-native.stderr.txt'
$stdoutFile = $null
$stderrFile = $null
$started = $false
$timedOut = $false
$exitCode = $null
$writerPID = $null
$failure = $null
$startedUtc = [DateTime]::UtcNow.ToString('o')
try {
    $stdoutFile = [IO.File]::Open($stdoutPath,[IO.FileMode]::CreateNew)
    $stderrFile = [IO.File]::Open($stderrPath,[IO.FileMode]::CreateNew)
    if (-not $process.Start()) { throw 'A704_GUEST_WRITER_START' }
    $started = $true
    $writerPID = $process.Id
    $outCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdoutFile)
    $errCopy = $process.StandardError.BaseStream.CopyToAsync($stderrFile)
    $process.StandardInput.WriteLine('A704 TCP IPC ISOLATED GUEST ONLY')
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(240000)) {
        $timedOut = $true
        $null = & "$env:SystemRoot\System32\taskkill.exe" /PID $writerPID /T /F
        if (-not $process.WaitForExit(10000)) { throw 'A704_GUEST_WRITER_TIMEOUT_TERMINATION' }
    }
    if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outCopy,$errCopy),10000)) { throw 'A704_GUEST_WRITER_CAPTURE_TIMEOUT' }
    $exitCode = $process.ExitCode
} catch {
    $failure = @{ErrorId=[string]$_.FullyQualifiedErrorId;Message=[string]$_.Exception.Message}
} finally {
    if ($started -and -not $process.HasExited) { $null = & "$env:SystemRoot\System32\taskkill.exe" /PID $writerPID /T /F }
    if ($null -ne $stdoutFile) { $stdoutFile.Dispose() }
    if ($null -ne $stderrFile) { $stderrFile.Dispose() }
    $process.Dispose()
}
$after = Get-GuestScope
$finishedUtc = [DateTime]::UtcNow.ToString('o')
$info.Arguments = "--absence $Nonce"
$info.RedirectStandardInput = $false
$absence = [Diagnostics.Process]::new()
$absence.StartInfo = $info
$absencePath = Join-Path $run 'a704-absence.txt'
$absenceResult = $null
try {
    if (-not $absence.Start()) { throw 'A704_GUEST_ABSENCE_START' }
    $absenceOut = $absence.StandardOutput.ReadToEndAsync()
    $absenceErr = $absence.StandardError.ReadToEndAsync()
    if (-not $absence.WaitForExit(12000)) { $absence.Kill(); throw 'A704_GUEST_ABSENCE_TIMEOUT' }
    if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($absenceOut,$absenceErr),2000)) { throw 'A704_GUEST_ABSENCE_CAPTURE_TIMEOUT' }
    $absenceResult = @{ExitCode=$absence.ExitCode;Matches=($absenceOut.Result.TrimEnd() -ceq 'A704 ABSENT stage=failure_recheck sublayer=1 filters=18');EmptyStderr=($absenceErr.Result.Length -eq 0)}
    [IO.File]::WriteAllText($absencePath,($absenceOut.Result + $absenceErr.Result),[Text.ASCIIEncoding]::new())
} finally { $absence.Dispose() }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archivePath = Join-Path $run 'a704-child-receipts.zip'
$children = @(Get-ChildItem -LiteralPath $run -Filter 'case-*.bin' -File)
if ($children.Count -gt 112) { throw 'A704_GUEST_CHILD_RECEIPT_COUNT' }
$archive = [IO.Compression.ZipFile]::Open($archivePath,[IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($child in $children) {
        if ($child.Name -cnotmatch '^case-(0|[1-9][0-9]{0,2})\.bin$' -or $child.Length -ne 40) { throw 'A704_GUEST_CHILD_RECEIPT_SHAPE' }
        Assert-OrdinaryPath $child.FullName
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$child.FullName,$child.Name)
    }
} finally { $archive.Dispose() }
return @{Nonce=$Nonce;Directory=$run;Before=$before;After=$after;Copies=$copies;WriterPID=$writerPID;StartedUTC=$startedUtc;FinishedUTC=$finishedUtc;TimedOut=$timedOut;ExitCode=$exitCode;Failure=$failure;Stdout=(Get-Evidence $stdoutPath);Stderr=(Get-Evidence $stderrPath);Absence=(Get-Evidence $absencePath);AbsenceResult=$absenceResult;ChildReceipts=(Get-Evidence $archivePath);ChildCount=$children.Count}
