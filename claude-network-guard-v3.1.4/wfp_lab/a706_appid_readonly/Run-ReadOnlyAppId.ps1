# Reads AppID bytes for fresh fictional EXEs. No WFP engine or network changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{32}$')][string]$Nonce,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedProbeSourceSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSupervisorSourceSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedRunnerSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$utf8=New-Object Text.UTF8Encoding($false,$true)
$sourceRoot=Split-Path -Parent $MyInvocation.MyCommand.Path
$runRoot='C:\CDKTemp\CNG-A706-ReadOnly-'+$Nonce
$runtime=Join-Path $runRoot 'runtime'
$artifacts=Join-Path $runRoot 'artifacts'
$events=$null
$ownedRun=$false
$result=[ordered]@{
    Schema='CNG_A706_READONLY_RESULT_V1';Nonce=$Nonce;RunRoot=$runRoot;Success=$false
    PrimaryError=$null;RuntimeRemoved=$false;WfpEngineOpenCount=0;WfpChangeCount=0
    NetworkOperationCount=0;ProductionAuthorized=$false;ActualWfpPolicyValidated=$false
    SignatureTrustValidated=$false;Executions=0;NativeAppIdQueries=0;Semantics=$null
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Assert-LocalPath {
    param([string]$Path)
    if ($Path -cnotmatch '^C:\\CDKTemp(?:\\|$)' -or $Path -match '[\x00-\x1f"%!^&|<>]' -or
        $Path.Contains('/') -or [IO.Path]::GetFullPath($Path) -cne $Path -or $Path.Substring(2).Contains(':')) {
        throw 'LOCAL_CANONICAL_CDKTEMP_PATH_REQUIRED'
    }
    $cursor=$Path
    while (-not [string]::IsNullOrEmpty($cursor)) {
        if ((Test-Path -LiteralPath $cursor) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'REPARSE_POINT_REFUSED'
        }
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
}
function Write-Event {
    param([string]$Type,$Data)
    $row=[ordered]@{type=$Type;utc=[DateTime]::UtcNow.ToString('o');nonce=$Nonce;data=$Data}
    $script:events.WriteLine(($row|ConvertTo-Json -Depth 24 -Compress))
    $script:events.Flush()
}
function Read-PeCertificateDirectory {
    param([string]$Path)
    $raw=[IO.File]::ReadAllBytes($Path)
    if ($raw.Length -lt 256 -or $raw[0] -ne 77 -or $raw[1] -ne 90) {throw 'PE_DOS_HEADER'}
    $pe=[BitConverter]::ToUInt32($raw,60)
    if ($pe+264 -gt $raw.Length -or [BitConverter]::ToUInt32($raw,[int]$pe) -ne 17744) {throw 'PE_HEADER'}
    $optional=[int]$pe+24
    $magic=[BitConverter]::ToUInt16($raw,$optional)
    if ($magic -eq 267) {$directory=$optional+96} elseif ($magic -eq 523) {$directory=$optional+112} else {throw 'PE_OPTIONAL_MAGIC'}
    $offset=[BitConverter]::ToUInt32($raw,$directory+32)
    $size=[BitConverter]::ToUInt32($raw,$directory+36)
    return [ordered]@{SecurityDirectoryOffset=[long]$offset;SecurityDirectoryBytes=[long]$size;EmbeddedCertificateTablePresent=($offset -ne 0 -or $size -ne 0);AuthenticodeTrustChecked=$false}
}
function File-Snapshot {
    param([string]$Path,[string]$Label)
    Assert-LocalPath $Path
    $file=Get-Item -LiteralPath $Path
    $snapshot=[ordered]@{Label=$Label;Path=$Path;Bytes=$file.Length;Sha256=(Get-Sha256 $Path);CertificateDirectory=(Read-PeCertificateDirectory $Path)}
    Write-Event 'file_snapshot' $snapshot
    return $snapshot
}
function Invoke-Probe {
    param([string]$Case,[string]$Image,[string[]]$ProbeArguments,[int]$ExpectedProcesses)
    Assert-LocalPath $Image
    $before=File-Snapshot $Image ($Case+'-before')
    $execution=[CngA706Runtime.JobSupervisor]::Run($Image,$ProbeArguments,$Nonce,10000)
    $stdoutPath=Join-Path $runRoot ($Case+'.stdout.txt')
    $stderrPath=Join-Path $runRoot ($Case+'.stderr.txt')
    [IO.File]::WriteAllText($stdoutPath,[string]$execution.Stdout,$utf8)
    [IO.File]::WriteAllText($stderrPath,[string]$execution.Stderr,$utf8)
    $after=File-Snapshot $Image ($Case+'-after')
    $row=[ordered]@{Case=$Case;Image=$Image;Arguments=$ProbeArguments;Before=$before;After=$after;Supervisor=$execution
        StdoutPath=$stdoutPath;StdoutSha256=(Get-Sha256 $stdoutPath);StderrPath=$stderrPath;StderrSha256=(Get-Sha256 $stderrPath)}
    Write-Event 'execution' $row
    $script:result.Executions++
    if (-not $execution.Success -or -not $execution.JobAssigned -or -not $execution.ExactJobMembership -or
        -not $execution.JobClosed -or -not $execution.ParentExited -or -not $execution.ActiveProcessesZero -or
        $execution.ForcedTermination -or $execution.ActiveProcesses -ne 0 -or $execution.TotalProcesses -ne $ExpectedProcesses -or
        $execution.ExitCode -ne 0 -or $before.Sha256 -cne $after.Sha256) {throw ('EXECUTION_NOT_VERIFIED:'+ $Case)}
    $parsed=@()
    foreach($line in ([string]$execution.Stdout -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) {continue}
        $value=$line|ConvertFrom-Json
        if ($value.nonce -cne $Nonce) {throw 'OUTPUT_NONCE'}
        $parsed+=,$value
        if ($value.schema -ceq 'CNG_A706_APPID_ROW_V1') {
            if ($value.pid -ne $execution.Pid -or $value.api_status -ne 0 -or
                $value.appid_bytes -lt 2 -or $value.appid_bytes -gt 8192 -or
                $value.appid_hex.Length -ne (2*$value.appid_bytes)) {throw 'APPID_ROW_BINDING'}
            $script:result.NativeAppIdQueries++
        }
        elseif ($value.schema -ceq 'CNG_A706_CHILD_RESULT_V1') {
            if ($value.parent_pid -ne $execution.Pid -or $value.exit -ne 0) {throw 'CHILD_EXIT_BINDING'}
            $childText=$utf8.GetString([Convert]::FromBase64String($value.stdout_base64))
            $childError=$utf8.GetString([Convert]::FromBase64String($value.stderr_base64))
            if ($childError.Length -ne 0) {throw 'CHILD_STDERR'}
            $childRows=@($childText -split "`r?`n"|Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
            if ($childRows.Count -ne 1) {throw 'CHILD_OUTPUT_ROWS'}
            $child=$childRows[0]|ConvertFrom-Json
            if ($child.schema -cne 'CNG_A706_APPID_ROW_V1' -or $child.nonce -cne $Nonce -or
                $child.pid -ne $value.child_pid -or $child.api_status -ne 0) {throw 'CHILD_APPID_BINDING'}
            $script:result.NativeAppIdQueries++
            Write-Event 'child_output' ([ordered]@{Case=$Case;ParentPid=$execution.Pid;ChildPid=$value.child_pid;RawStdoutBase64=$value.stdout_base64;Row=$child})
        }
        elseif ($value.schema -cne 'CNG_A706_CHILD_START_V1') {throw 'UNEXPECTED_OUTPUT_SCHEMA'}
    }
    Write-Event 'parsed_output' ([ordered]@{Case=$Case;Rows=$parsed})
    return ,$parsed
}

try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {throw 'WINDOWS_X64_REQUIRED'}
    Assert-LocalPath $runRoot
    if (Test-Path -LiteralPath $runRoot) {throw 'FRESH_RUNTIME_ROOT_REQUIRED'}
    $probeSource=Join-Path $sourceRoot 'IdentityProbe.cs'
    $supervisorSource=Join-Path $sourceRoot 'JobSupervisor.cs'
    if ((Get-Sha256 $probeSource) -cne $ExpectedProbeSourceSha256 -or
        (Get-Sha256 $supervisorSource) -cne $ExpectedSupervisorSourceSha256 -or
        (Get-Sha256 $MyInvocation.MyCommand.Path) -cne $ExpectedRunnerSha256) {throw 'SOURCE_HASH_MISMATCH'}
    [IO.Directory]::CreateDirectory($runRoot)|Out-Null
    $ownedRun=$true
    [IO.Directory]::CreateDirectory($artifacts)|Out-Null
    [IO.Directory]::CreateDirectory((Join-Path $runtime 'A'))|Out-Null
    [IO.Directory]::CreateDirectory((Join-Path $runtime 'B'))|Out-Null
    $events=New-Object IO.StreamWriter((Join-Path $runRoot 'events.jsonl'),$false,$utf8)
    Write-Event 'scope' ([ordered]@{RunRoot=$runRoot;OS=[Environment]::OSVersion.VersionString;ProcessId=$PID
        SourcePins=@{Probe=$ExpectedProbeSourceSha256;Supervisor=$ExpectedSupervisorSourceSha256;Runner=$ExpectedRunnerSha256}
        WfpApis=@('FwpmGetAppIdFromFileName0','FwpmFreeMemory0');WfpEngineOrRuleWrites=$false;NetworkCalls=$false
        SignatureTrustChecked=$false;PolicyInheritanceValidated=$false;ProductionAuthorized=$false})
    Copy-Item -LiteralPath $probeSource -Destination (Join-Path $artifacts 'IdentityProbe.cs')
    Copy-Item -LiteralPath $supervisorSource -Destination (Join-Path $artifacts 'JobSupervisor.cs')
    Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination (Join-Path $artifacts 'Run-ReadOnlyAppId.ps1')
    Add-Type -TypeDefinition ([IO.File]::ReadAllText($supervisorSource,$utf8)) -Language CSharp
    $template=[IO.File]::ReadAllText($probeSource,$utf8)
    if (($template.Split([string[]]@('__VERSION__'),[StringSplitOptions]::None)).Count -ne 2) {throw 'VERSION_TEMPLATE_COUNT'}
    foreach($version in @('V1','V2')) {
        $compiled=Join-Path $artifacts ('identity-'+$version+'.exe')
        $versionSource=$template.Replace('__VERSION__',$version).Replace('namespace CngA706 {',('namespace CngA706'+$version+' {'))
        $versionSourcePath=Join-Path $artifacts ('identity-'+$version+'.cs')
        [IO.File]::WriteAllText($versionSourcePath,$versionSource,$utf8)
        Write-Event 'build_source' ([ordered]@{Version=$version;Path=$versionSourcePath;Sha256=(Get-Sha256 $versionSourcePath)})
        $compilerParameters=New-Object CodeDom.Compiler.CompilerParameters
        $compilerParameters.CompilerOptions='/platform:x64 /optimize+ /target:winexe'
        $compilerParameters.GenerateExecutable=$true
        $compilerParameters.GenerateInMemory=$false
        $compilerParameters.OutputAssembly=$compiled
        $compilerParameters.ReferencedAssemblies.Add('System.dll')|Out-Null
        Add-Type -TypeDefinition $versionSource -Language CSharp -CompilerParameters $compilerParameters
        $snapshot=File-Snapshot $compiled ('build-'+$version)
        if ($snapshot.CertificateDirectory.EmbeddedCertificateTablePresent) {throw 'GENERATED_PE_UNEXPECTED_CERTIFICATE_TABLE'}
    }
    $a=Join-Path $runtime 'A\probe.exe';$b=Join-Path $runtime 'B\probe.exe'
    Copy-Item -LiteralPath (Join-Path $artifacts 'identity-V1.exe') -Destination $a
    Copy-Item -LiteralPath (Join-Path $artifacts 'identity-V1.exe') -Destination $b
    $r1=Invoke-Probe 'R01' $a @('--self',$Nonce,$runRoot) 1
    $r2=Invoke-Probe 'R02' $b @('--self',$Nonce,$runRoot) 1
    $r3=Invoke-Probe 'R03' $a @('--query',$Nonce,$runRoot,$b) 1
    $r4=Invoke-Probe 'R04' $a @('--child',$Nonce,$runRoot,$b) 2
    Write-Event 'before_update' (File-Snapshot $b 'B-before-update')
    Copy-Item -LiteralPath (Join-Path $artifacts 'identity-V2.exe') -Destination $b -Force
    Write-Event 'after_update' (File-Snapshot $b 'B-after-update')
    $r5=Invoke-Probe 'R05' $b @('--self',$Nonce,$runRoot) 1
    $r6=Invoke-Probe 'R06' $a @('--query',$Nonce,$runRoot,$b) 1
    $r7=Invoke-Probe 'R07' $a @('--child',$Nonce,$runRoot,$b) 2
    $result.Semantics=[ordered]@{
        SameBytesDifferentPaths_AppIdEqual=($r1[0].appid_hex -ceq $r2[0].appid_hex)
        SamePathAfterUpdate_BytesChanged=($r2[0].query_file_sha256 -cne $r5[0].query_file_sha256)
        SamePathAfterUpdate_AppIdEqual=($r2[0].appid_hex -ceq $r5[0].appid_hex)
        QueryMatchesSelfBeforeUpdate=($r3[0].appid_hex -ceq $r2[0].appid_hex)
        QueryMatchesSelfAfterUpdate=($r6[0].appid_hex -ceq $r5[0].appid_hex)
        Note='Measured comparisons only; no WFP policy inheritance or signature trust assertion'
    }
    if ($result.Executions -ne 7 -or $result.NativeAppIdQueries -ne 9) {throw 'FIXED_MATRIX_INCOMPLETE'}
    $result.Success=$true
} catch {
    $result.PrimaryError=[string]$_.Exception.Message
    $result.Success=$false
    if ($null -ne $events) {Write-Event 'failure' ([ordered]@{Error=$result.PrimaryError})}
} finally {
    if ($ownedRun -and (Test-Path -LiteralPath $runtime)) {
        try {
            Assert-LocalPath $runtime
            Remove-Item -LiteralPath $runtime -Recurse -Force
            $result.RuntimeRemoved=(-not (Test-Path -LiteralPath $runtime))
        } catch {$result.Success=$false;$result.PrimaryError=([string]$result.PrimaryError+';runtime-cleanup:'+ $_.Exception.Message)}
    }
    if ($null -ne $events) {
        Write-Event 'result' $result
        $events.Dispose()
        [IO.File]::WriteAllText((Join-Path $runRoot 'result.json'),($result|ConvertTo-Json -Depth 16),$utf8)
    }
}
$result|ConvertTo-Json -Depth 16 -Compress
if (-not $result.Success) {exit 1}
