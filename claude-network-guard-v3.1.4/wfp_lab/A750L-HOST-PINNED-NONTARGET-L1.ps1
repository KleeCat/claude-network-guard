# A.7.50L - user-authorized new non-target local-loopback L1 baseline.
# PREPARED, NOT RUN. HOST administrator PowerShell 5.1 only.
# Fetch and pin exactly TWO files; copy via PowerShell Direct into exact
# zero-NIC disposable Guest, build & test a distinct synthetic probe there.
# No WFP calls, writer/apply, network adapter/switch, firewall, proxy, real account.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$activeDisk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baseId='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBaseId='ab477f2d-9128-49e1-925b-4986a78e5d5b'
$hostDir='D:\VSBT22\A750L-NonTarget-L1-Sources'
$guestStageName='CNG-A750L-NonTarget-L1'
$runner='A750L-GUEST-NONTARGET-L1-LOOPBACK-ONLY.ps1'
$nonTargetName='A750L-NonTargetLoopbackProbe.cpp'

function Assert-A750LHostIsolation {
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $hd=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dv=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $cp=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $original=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $ocp=@(Get-VMSnapshot -VM $original -ErrorAction Stop)
    $oldSwitch=@(Get-VMNetworkAdapter -VM $original -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
       [string]$v.State -ne 'Running' -or
       @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
       $hd.Count -ne 1 -or
       -not [string]::Equals([string]$hd[0].Path,$activeDisk,[StringComparison]::OrdinalIgnoreCase) -or
       -not (Test-Path -LiteralPath $activeDisk -PathType Leaf) -or
       $dv.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dv[0].Path) -or
       $cp.Count -ne 1 -or [string]$cp[0].Id -ne $baseId -or
       $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
       [string]$original.State -ne 'Off' -or
       $ocp.Count -ne 1 -or [string]$ocp[0].Id -ne $originalBaseId -or
       $oldSwitch.Count -ne 0){throw 'A750L_ABORT_HOST_VM_ISOLATION'}
}
Assert-A750LHostIsolation
Write-Host 'A750L_HOST_PREFLIGHT_PASSED=True'
$gh=(Get-Command gh.exe -ErrorAction Stop).Source
$private=@(& $gh api 'repos/KleeCat/claude-network-guard' --jq '.private')
if($LASTEXITCODE -ne 0 -or $private.Count -ne 1 -or [string]$private[0] -cne 'true'){
    throw 'A750L_ABORT_AUTHENTICATED_PRIVATE_REPO'
}
$manifest=@(
    [pscustomobject]@{
        Name='A750L-NonTargetLoopbackProbe.cpp'
        Blob='092426ca076a479e38ad2078cf36af1c927230bf'
        Sha256='2E3E0842C01458AA22C24E230CE238CA5ABA75497F1286419EC897D0ABF31D76'
    },
    [pscustomobject]@{
        Name='A750L-GUEST-NONTARGET-L1-LOOPBACK-ONLY.ps1'
        Blob='2ca211536869f8152aefe84269c5fa49c4b66a5b'
        Sha256='3205C8A749D4187E8998903A1A0BFE2CD1D6150AB1CFEC72AD4756DF0CB7552B'
    }
)
if(Test-Path -LiteralPath $hostDir){throw 'A750L_ABORT_HOST_STAGE_EXISTS_DO_NOT_RETRY'}
New-Item -ItemType Directory -Path $hostDir -ErrorAction Stop | Out-Null
foreach($entry in $manifest){
    $api='repos/KleeCat/claude-network-guard/contents/claude-network-guard-v3.1.4/wfp_lab/'+$entry.Name
    $lines=@(& $gh api $api)
    if($LASTEXITCODE -ne 0 -or $lines.Count -eq 0){
        throw ('A750L_ABORT_FETCH_'+$entry.Name)
    }
    $data=[string]::Join([Environment]::NewLine,[string[]]$lines) |
        ConvertFrom-Json -ErrorAction Stop
    if($data.type -cne 'file' -or $data.encoding -cne 'base64' -or
       [string]$data.sha -cne $entry.Blob -or
       [string]::IsNullOrWhiteSpace([string]$data.content)){
        throw ('A750L_ABORT_PINNED_BLOB_'+$entry.Name)
    }
    $raw=[Convert]::FromBase64String([string]$data.content)
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try{$rawHash=[BitConverter]::ToString($algorithm.ComputeHash($raw)).Replace('-','')}
    finally{$algorithm.Dispose()}
    if($rawHash -cne $entry.Sha256){throw ('A750L_ABORT_GITHUB_SHA256_'+$entry.Name)}
    $dest=Join-Path $hostDir $entry.Name
    [IO.File]::WriteAllBytes($dest,$raw)
    if((Get-FileHash -LiteralPath $dest -Algorithm SHA256 -ErrorAction Stop).Hash -cne $entry.Sha256){
        throw ('A750L_ABORT_HOST_DISK_HASH_'+$entry.Name)
    }
    Write-Host ('A750L_HOST_PINNED_FILE_VERIFIED='+$entry.Name)
}
Assert-A750LHostIsolation
Write-Host 'A750L_HOST_TWO_SOURCES_VERIFIED=True'

$cred=Get-Credential -Message 'New disposable offline Guest local administrator credentials'
$session=$null
try{
    $session=New-PSSession -VMId $vmId -Credential $cred -ErrorAction Stop
    $guestDir=Invoke-Command -Session $session -ArgumentList $guestStageName -ErrorAction Stop -ScriptBlock {
        param([string]$stageName)
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        $dest=Join-Path $env:LOCALAPPDATA $stageName
        $originalProbe=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
        $dev='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat'
        $tc=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Where-Object {$_.LocalPort -eq 7898 -or $_.LocalPort -eq 7899})
        $uc=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
            Where-Object {$_.LocalPort -eq 7898})
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
           (Get-Volume -DriveLetter C -ErrorAction Stop).SizeRemaining -lt 5GB -or
           (Test-Path -LiteralPath $dest) -or
           -not (Test-Path -LiteralPath $dev -PathType Leaf) -or
           -not (Test-Path -LiteralPath $originalProbe -PathType Leaf) -or
           (Get-FileHash -LiteralPath $originalProbe -Algorithm SHA256 -ErrorAction Stop).Hash -cne
           '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF' -or
           ($tc.Count + $uc.Count) -ne 0 -or
           @(Get-Process -Name 'CNG-NonTargetProbe' -ErrorAction SilentlyContinue).Count -ne 0){
            throw 'A750L_ABORT_GUEST_IDENTITY_ISOLATION_OR_PORTS'
        }
        New-Item -ItemType Directory -Path $dest -ErrorAction Stop | Out-Null
        $dest
    }
    Write-Host 'A750L_GUEST_PREFLIGHT_PASSED=True'
    Assert-A750LHostIsolation
    foreach($entry in $manifest){
        $hostFile=Join-Path $hostDir $entry.Name
        if((Get-FileHash -LiteralPath $hostFile -Algorithm SHA256 -ErrorAction Stop).Hash -cne $entry.Sha256){
            throw ('A750L_ABORT_HOST_SOURCE_CHANGED_'+$entry.Name)
        }
        Copy-Item -LiteralPath $hostFile -Destination $guestDir -ToSession $session -ErrorAction Stop
    }
    $read=Invoke-Command -Session $session -ArgumentList $guestDir -ErrorAction Stop -ScriptBlock {
        param([string]$dir)
        $ErrorActionPreference='Stop'
        $expected=@{
            'A750L-NonTargetLoopbackProbe.cpp'='2E3E0842C01458AA22C24E230CE238CA5ABA75497F1286419EC897D0ABF31D76'
            'A750L-GUEST-NONTARGET-L1-LOOPBACK-ONLY.ps1'='3205C8A749D4187E8998903A1A0BFE2CD1D6150AB1CFEC72AD4756DF0CB7552B'
        }
        if(@(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop).Count -ne 2 -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750L_ABORT_GUEST_TRANSFER_CARDINALITY_OR_NIC'
        }
        foreach($name in $expected.Keys){
            $p=Join-Path $dir $name
            if((Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash -cne $expected[$name]){
                throw 'A750L_ABORT_GUEST_TRANSFER_HASH'
            }
        }
        [pscustomobject]@{FilesVerified=2;GuestPhysicalNICs=0}
    }
    if($read.FilesVerified -ne 2 -or $read.GuestPhysicalNICs -ne 0){
        throw 'A750L_ABORT_GUEST_HASH_READBACK'
    }
    Write-Host 'A750L_GUEST_TWO_SOURCE_HASHES_VERIFIED=True'
    Assert-A750LHostIsolation

    $result=Invoke-Command -Session $session -ArgumentList $guestDir,$runner -ErrorAction Stop -ScriptBlock {
        param([string]$dir,[string]$name)
        $ErrorActionPreference='Stop'
        $script=Join-Path $dir $name
        $origProbe=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
        $nonTarget=Join-Path $dir 'CNG-NonTargetProbe.exe'
        if((Get-FileHash -LiteralPath $script -Algorithm SHA256 -ErrorAction Stop).Hash -cne
           '3205C8A749D4187E8998903A1A0BFE2CD1D6150AB1CFEC72AD4756DF0CB7552B' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750L_ABORT_GUEST_PIN_BEFORE_L1'
        }
        Write-Host 'A750L_GUEST_NEW_NONTARGET_TEST_STARTED=True'
        $child=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        # Direct child invocation, never Start-Process -Wait.
        $output=@(& $child -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $script)
        $code=$LASTEXITCODE
        foreach($line in $output){
            if([string]$line -match '^A750L_'){Write-Host ([string]$line)}
        }
        Write-Host ('A750L_GUEST_SCRIPT_EXIT_CODE='+$code)
        $expected=@(
            'A750L_CASE=TCP4-7898;EXIT=0;SUCCESS=True',
            'A750L_CASE=TCP4-7899;EXIT=0;SUCCESS=True',
            'A750L_CASE=UDP4-7898;EXIT=0;SUCCESS=True',
            'A750L_CASE=TCP6-7898;EXIT=0;SUCCESS=True',
            'A750L_CASE=UDP6-7898;EXIT=0;SUCCESS=True'
        )
        $actual=@($output | Where-Object { [string]$_ -match '^A750L_CASE=' })
        $missing=@($expected | Where-Object {$actual -notcontains $_})
        $tc=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Where-Object {$_.LocalPort -eq 7898 -or $_.LocalPort -eq 7899})
        $uc=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
            Where-Object {$_.LocalPort -eq 7898})
        if($code -ne 0 -or $actual.Count -ne 5 -or $missing.Count -ne 0 -or
           $output -notcontains 'A750L_TEST_SERVER_STOPPED=True' -or
           $output -notcontains 'A750L_TEST_PORTS_STILL_BOUND=0' -or
           $output -notcontains 'A750L_NON_TARGET_L1_FIVE_LOOPBACK_CASES_PASSED=True' -or
           $output -notcontains 'A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True' -or
           -not (Test-Path -LiteralPath $nonTarget -PathType Leaf) -or
           (Get-FileHash -LiteralPath $origProbe -Algorithm SHA256 -ErrorAction Stop).Hash -cne
           '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF' -or
           ($tc.Count + $uc.Count) -ne 0 -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           @(Get-Process -Name 'CNG-NonTargetProbe' -ErrorAction SilentlyContinue).Count -ne 0){
            Write-Host 'A750L_ABORT_TEST_FAILED_NO_AUTOMATIC_RETRY=True'
            throw 'A750L_ABORT_NONTARGET_POSTCHECK'
        }
        $newSha=(Get-FileHash -LiteralPath $nonTarget -Algorithm SHA256 -ErrorAction Stop).Hash
        $oldSha=(Get-FileHash -LiteralPath $origProbe -Algorithm SHA256 -ErrorAction Stop).Hash
        if($newSha -ceq $oldSha -or
           @($output | Where-Object { [string]$_ -eq ('A750L_NON_TARGET_EXE_SHA256='+$newSha) }).Count -ne 1){
            throw 'A750L_ABORT_DISTINCT_BINARY_OR_HASH_READBACK'
        }
        [pscustomobject]@{
            ProgramExitCode=$code
            ActualNonTargetCases=$actual
            GuestPhysicalNICs=0
            PortsLeftBound=0
            ServerStopped=$true
            NewNonTargetExeSHA256=$newSha
            OldTargetProbeSHA256=$oldSha
            NonTargetExecutableBytes=(Get-Item -LiteralPath $nonTarget).Length
            DistinctBinaryAndPath=$true
            WfpWriterOrApplyNotRun=$true
        }
    }
    Write-Host 'A750L_GUEST_NONTARGET_RESULTS_BEGIN'
    $result | ConvertTo-Json -Depth 4
    Write-Host 'A750L_GUEST_NONTARGET_RESULTS_END'
    if($result.ProgramExitCode -ne 0 -or
       @($result.ActualNonTargetCases).Count -ne 5 -or
       $result.GuestPhysicalNICs -ne 0 -or
       $result.PortsLeftBound -ne 0 -or
       -not $result.DistinctBinaryAndPath -or
       -not $result.WfpWriterOrApplyNotRun){
        throw 'A750L_ABORT_FINAL_RESULT_SHAPE'
    }
    Assert-A750LHostIsolation
    Write-Host 'A750L_NONTARGET_L1_BASELINE_5_OF_5_VERIFIED=True'
    Write-Host 'A750L_NEW_AND_ORIGINAL_VM_ISOLATION_UNCHANGED=True'
    Write-Host 'A750L_TEST_ONLY_PORTS_CLOSED=True'
    Write-Host 'A750L_NO_WFP_WRITER_FILTER_OR_HOST_NETWORK_CHANGES=True'
    Write-Host 'A750L_PRODUCTION_NO_GO=True'
}
finally{
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
