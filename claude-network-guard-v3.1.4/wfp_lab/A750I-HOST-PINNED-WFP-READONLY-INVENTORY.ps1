# A.7.50I - prepared HOST entrypoint, not executed.
# Read-only WFP ALE filter-count inventory in exact offline zero-NIC disposable VM.
# NEVER add/delete/disable filters, alter WFP options, start capture or netevents,
# connect a NIC, change Windows Firewall, or invoke any WFP writer.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$expectedDisk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baseline = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBaseline = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$hostStage = 'D:\VSBT22\A750I-WFP-ReadOnly'
$guestStageName = 'CNG-A750I-WFP-ReadOnly'
$srcName = 'A750I-WFP-ALE-READONLY-INVENTORY.cpp'
$sourceBlob = '58a9a171dfae8ce46d918bf895d00947f4f1e3c4'
$sourceSha = '1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B'

function Assert-A750IHostGuard {
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $disks=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $cp=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $original=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $ocp=@(Get-VMSnapshot -VM $original -ErrorAction Stop)
    $oldNIC=@(Get-VMNetworkAdapter -VM $original -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
       [string]$v.State -ne 'Running' -or
       @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
       $disks.Count -ne 1 -or
       -not [string]::Equals([string]$disks[0].Path,$expectedDisk,[StringComparison]::OrdinalIgnoreCase) -or
       -not (Test-Path -LiteralPath $expectedDisk -PathType Leaf) -or
       $dvd.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
       $cp.Count -ne 1 -or [string]$cp[0].Id -ne $baseline -or
       $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
       [string]$original.State -ne 'Off' -or
       $ocp.Count -ne 1 -or [string]$ocp[0].Id -ne $originalBaseline -or
       $oldNIC.Count -ne 0){throw 'A750I_ABORT_HOST_IDENTITY_OR_ISOLATION'}
}
Assert-A750IHostGuard
Write-Host 'A750I_HOST_PREFLIGHT_PASSED=True'
$gh=(Get-Command gh.exe -ErrorAction Stop).Source
$repoVisibility=@(& $gh api 'repos/KleeCat/claude-network-guard' --jq '.private')
if($LASTEXITCODE -ne 0 -or $repoVisibility.Count -ne 1 -or [string]$repoVisibility[0] -cne 'true'){
    throw 'A750I_ABORT_PRIVATE_REPOSITORY_ACCESS'
}
$api='repos/KleeCat/claude-network-guard/contents/claude-network-guard-v3.1.4/wfp_lab/'+$srcName
$raw=@(& $gh api $api)
if($LASTEXITCODE -ne 0 -or $raw.Count -eq 0){throw 'A750I_ABORT_GITHUB_SOURCE_UNAVAILABLE'}
$entry=[string]::Join([Environment]::NewLine,[string[]]$raw) | ConvertFrom-Json -ErrorAction Stop
if($entry.type -cne 'file' -or $entry.encoding -cne 'base64' -or
   [string]$entry.sha -cne $sourceBlob -or [string]::IsNullOrWhiteSpace([string]$entry.content)){
    throw 'A750I_ABORT_GITHUB_BLOB_MISMATCH'
}
$bytes=[Convert]::FromBase64String([string]$entry.content)
$shaObj=[Security.Cryptography.SHA256]::Create()
try{$digest=[BitConverter]::ToString($shaObj.ComputeHash($bytes)).Replace('-','')}
finally{$shaObj.Dispose()}
if($digest -cne $sourceSha){throw 'A750I_ABORT_GITHUB_SOURCE_SHA256'}
if(Test-Path -LiteralPath $hostStage){throw 'A750I_ABORT_HOST_STAGE_ALREADY_EXISTS'}
New-Item -ItemType Directory -Path $hostStage -ErrorAction Stop | Out-Null
$hostSrc=Join-Path $hostStage $srcName
[IO.File]::WriteAllBytes($hostSrc,$bytes)
if((Get-FileHash -LiteralPath $hostSrc -Algorithm SHA256 -ErrorAction Stop).Hash -cne $sourceSha){
    throw 'A750I_ABORT_STAGED_SOURCE_SHA256'
}
Write-Host 'A750I_HOST_PINNED_READONLY_SOURCE_VERIFIED=True'
Assert-A750IHostGuard

$cred=Get-Credential -Message 'Disposable offline Guest local administrator'
$session=$null
try{
    $session=New-PSSession -VMId $vmId -Credential $cred -ErrorAction Stop
    $guestDir=Invoke-Command -Session $session -ArgumentList $guestStageName -ErrorAction Stop -ScriptBlock {
        param([string]$stageName)
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        $dir=Join-Path $env:LOCALAPPDATA $stageName
        $dev='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat'
        $hdr='C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\fwpmu.h'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
           (Get-Volume -DriveLetter C -ErrorAction Stop).SizeRemaining -lt 5GB -or
           (Test-Path -LiteralPath $dir) -or
           -not (Test-Path -LiteralPath $dev -PathType Leaf) -or
           -not (Test-Path -LiteralPath $hdr -PathType Leaf)){
            throw 'A750I_ABORT_GUEST_PREFLIGHT'
        }
        New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
        $dir
    }
    Write-Host 'A750I_GUEST_PREFLIGHT_PASSED=True'
    Copy-Item -LiteralPath $hostSrc -Destination $guestDir -ToSession $session -ErrorAction Stop
    $result=Invoke-Command -Session $session -ArgumentList $guestDir,$srcName,$sourceSha -ErrorAction Stop -ScriptBlock {
        param([string]$dir,[string]$name,[string]$expectedSha)
        $ErrorActionPreference='Stop'
        $src=Join-Path $dir $name
        if((Get-FileHash -LiteralPath $src -Algorithm SHA256 -ErrorAction Stop).Hash -cne $expectedSha -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750I_ABORT_GUEST_SOURCE_HASH_OR_ISOLATION'
        }
        Write-Host 'A750I_GUEST_SOURCE_SHA256_VERIFIED=True'
        $dev='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat'
        $exe=Join-Path $dir 'A750I-WFP-READONLY.exe'
        $obj=Join-Path $dir 'A750I-WFP-READONLY.obj'
        $imp=Join-Path $dir 'imports.txt'
        $bat=Join-Path $dir 'build-readonly.cmd'
        $lines=@(
           '@echo off',
           'setlocal',
           'set "CL="',
           'set "_CL_="',
           ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $dev),
           'if errorlevel 1 exit /b 70',
           ('cl /nologo /EHsc /std:c++17 /W4 /utf-8 /Fe:"{0}" /Fo:"{1}" "{2}"' -f $exe,$obj,$src),
           'if errorlevel 1 exit /b 71',
           ('dumpbin /imports "{0}" > "{1}"' -f $exe,$imp),
           'if errorlevel 1 exit /b 72',
           'exit /b 0'
        )
        [IO.File]::WriteAllLines($bat,[string[]]$lines,[Text.Encoding]::ASCII)
        Write-Host 'A750I_GUEST_READONLY_COMPILATION_STARTED=True'
        # Native compiler stdout (e.g., the source filename) is success-stream
        # data. Capture it locally so Invoke-Command emits ONLY the final
        # structured readback object; otherwise HOST `$result` becomes an array.
        $compilerOutput=@(& $env:ComSpec /D /C $bat)
        $compilerExit=$LASTEXITCODE
        Write-Host ('A750I_COMPILE_EXIT_CODE='+$compilerExit)
        if($compilerExit -ne 0 -or
            -not(Test-Path -LiteralPath $exe -PathType Leaf) -or
            -not(Test-Path -LiteralPath $imp -PathType Leaf)){
            $compilerOutput | Select-Object -Last 12 | ForEach-Object {Write-Host ('A750I_COMPILE_DIAG='+[string]$_)}
            throw 'A750I_ABORT_GUEST_COMPILER_FAILED_NO_RETRY'
        }
        $symbols=@([regex]::Matches(
            [IO.File]::ReadAllText($imp), '\bFwpm[A-Za-z0-9_]+\b') |
            ForEach-Object {$_.Value} | Sort-Object -Unique)
        $allowed=@('FwpmEngineOpen0','FwpmEngineClose0','FwpmFilterCreateEnumHandle0',
            'FwpmFilterEnum0','FwpmFilterDestroyEnumHandle0','FwpmFreeMemory0')
        $unexpected=@($symbols | Where-Object { $allowed -notcontains $_ })
        if($unexpected.Count -ne 0 -or
            @($allowed | Where-Object {$symbols -notcontains $_}).Count -ne 0){
            throw 'A750I_ABORT_WFP_IMPORT_ALLOWLIST_NOT_READONLY'
        }
        Write-Host 'A750I_ONLY_SIX_WFP_READONLY_IMPORTS_VERIFIED=True'

        $psi=New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName=$exe
        $psi.UseShellExecute=$false
        $psi.CreateNoWindow=$true
        $psi.RedirectStandardOutput=$true
        $psi.RedirectStandardError=$true
        $p=New-Object System.Diagnostics.Process
        $p.StartInfo=$psi
        $started=$false
        try{
            if(@(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
                throw 'A750I_ABORT_NETWORK_BEFORE_READONLY_ENUM'
            }
            $started=$p.Start()
            if(-not $started){throw 'A750I_ABORT_PROCESS_START'}
            if(-not $p.WaitForExit(15000)){
                try{$p.Kill()}catch{}
                try{[void]$p.WaitForExit(2000)}catch{}
                throw 'A750I_ABORT_READONLY_ENUM_TIMEOUT'
            }
            $output=$p.StandardOutput.ReadToEnd()
            $errors=$p.StandardError.ReadToEnd()
            $rc=$p.ExitCode
        }
        finally {
            if($started){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
            $p.Dispose()
        }
        Write-Host ('A750I_ENUM_EXIT_CODE='+$rc)
        if($rc -ne 0){
            if($errors.Length -gt 500){$errors=$errors.Substring(0,500)}
            Write-Host ('A750I_ENUM_ERROR='+$errors)
            throw 'A750I_ABORT_READONLY_ENUM_NONZERO_NO_RETRY'
        }
        $enumLines=@($output -split '[\r\n]+' | Where-Object {$_})
        $cases=@($enumLines | Where-Object {
            $_ -match '^A750I_ALE_AUTH_CONNECT_V[46]_READABLE=\d+;BLOCK=\d+;PERMIT=\d+;OTHER=\d+$'
        })
        if($cases.Count -ne 2 -or
            $enumLines -notcontains 'A750I_READONLY_WFP_ENUM_COMPLETE=True' -or
            $enumLines -notcontains 'A750I_NO_FILTER_WRITES_OR_NETWORK_PROBES=True' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750I_ABORT_ENUM_OUTPUT_OR_NETWORK_POSTCHECK'
        }
        foreach($line in $cases){Write-Host $line}
        [pscustomobject]@{
            CompilerExitCode=$compilerExit
            EnumExitCode=$rc
            ReadOnlyExeSHA256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256 -ErrorAction Stop).Hash
            LayerCountSummaries=$cases
            GuestPhysicalNICs=0
            WfpWriteApiImportsAbsent=$true
            NoWfpWriterOrNetworkProbeExecuted=$true
        }
    }
    # Defensive type/shape selection: even if future native tools emit to
    # the success stream, never access properties on a mixed output array.
    $summaryCandidates=@($result | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['CompilerExitCode'] -and
        $null -ne $_.PSObject.Properties['EnumExitCode'] -and
        $null -ne $_.PSObject.Properties['LayerCountSummaries']
    })
    if($summaryCandidates.Count -ne 1){throw 'A750I_ABORT_STRUCTURED_RESULT_COUNT'}
    $summary=$summaryCandidates[0]
    Write-Host 'A750I_GUEST_READONLY_RESULT_BEGIN'
    $summary | ConvertTo-Json -Depth 4
    Write-Host 'A750I_GUEST_READONLY_RESULT_END'
    if($summary.CompilerExitCode -ne 0 -or $summary.EnumExitCode -ne 0 -or
        $summary.GuestPhysicalNICs -ne 0 -or
        -not $summary.WfpWriteApiImportsAbsent -or
        @($summary.LayerCountSummaries).Count -ne 2){
        throw 'A750I_ABORT_FINAL_GUEST_READBACK'
    }
    Assert-A750IHostGuard
    Write-Host 'A750I_READONLY_GUEST_WFP_ALE_INVENTORY_VERIFIED=True'
    Write-Host 'A750I_VM_ISOLATION_UNCHANGED=True'
    Write-Host 'A750I_WFP_WRITER_NOT_BUILT_OR_RUN=True'
    Write-Host 'A750I_NO_WFP_FILTER_WRITES_BY_THIS_STAGE=True'
    Write-Host 'A750I_PRODUCTION_NO_GO=True'
}
finally{
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
