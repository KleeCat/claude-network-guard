# A.7.50H Host entrypoint. Prepared, NOT EXECUTED. Operator review required.
# Exactly one authenticated GitHub script is pinned, copied through PowerShell
# Direct to the zero-NIC disposable Guest and run there. No WFP API, writer,
# --lab-apply, external network path, firewall, or VM configuration mutations.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vm=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$expectedDisk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$cleanCheckpoint='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalCheckpoint='ab477f2d-9128-49e1-925b-4986a78e5d5b'
$scriptName='A750H-GUEST-L1-LOOPBACK-BASELINE-ONLY-PREPARED.ps1'
$scriptBlob='d622bf74305c0931fdd0f8da31e2249d9aa6a8e2'
$scriptSha256='625DF830B297D147196121DED667B2D66A50A75FB52A1EDFA26B07107650CB66'
$hostDir='D:\VSBT22\A750H-L1-Baseline'
$guestStageName='CNG-A750H-L1-Only'

function Assert-A750HHostIsolation {
    $v=Get-VM -Id $vm -ErrorAction Stop
    $disks=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $c=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $original=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oc=@(Get-VMSnapshot -VM $original -ErrorAction Stop)
    $connected=@(Get-VMNetworkAdapter -VM $original -ErrorAction Stop |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) })
    if($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$v.State -ne 'Running' -or
        @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
        $disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path,$expectedDisk,[StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $expectedDisk -PathType Leaf) -or
        $dvd.Count -ne 1 -or
        -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
        $c.Count -ne 1 -or [string]$c[0].Id -ne $cleanCheckpoint -or
        $c[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
        [string]$original.State -ne 'Off' -or
        $oc.Count -ne 1 -or [string]$oc[0].Id -ne $originalCheckpoint -or
        $connected.Count -ne 0){
        throw 'A750H_ABORT_HOST_ISOLATION'
    }
}
Assert-A750HHostIsolation
Write-Host 'A750H_HOST_PREFLIGHT_PASSED=True'

$gh=(Get-Command gh.exe -ErrorAction Stop).Source
$repoPrivate=@(& $gh api 'repos/KleeCat/claude-network-guard' --jq '.private')
if($LASTEXITCODE -ne 0 -or $repoPrivate.Count -ne 1 -or [string]$repoPrivate[0] -cne 'true'){
    throw 'A750H_ABORT_PRIVATE_REPO_ACCESS'
}
$endpoint='repos/KleeCat/claude-network-guard/contents/claude-network-guard-v3.1.4/wfp_lab/'+$scriptName
$apiResult=@(& $gh api $endpoint)
if($LASTEXITCODE -ne 0 -or $apiResult.Count -eq 0){throw 'A750H_ABORT_SOURCE_FETCH'}
$json=[string]::Join([Environment]::NewLine,[string[]]$apiResult) | ConvertFrom-Json -ErrorAction Stop
if($json.type -cne 'file' -or $json.encoding -cne 'base64' -or
    [string]$json.sha -cne $scriptBlob -or
    [string]::IsNullOrWhiteSpace([string]$json.content)){
    throw 'A750H_ABORT_SCRIPT_GITHUB_BLOB'
}
$bytes=[Convert]::FromBase64String([string]$json.content)
$sha=[Security.Cryptography.SHA256]::Create()
try{$expectedSha=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')}
finally{$sha.Dispose()}
if($expectedSha -cne $scriptSha256){throw 'A750H_ABORT_SCRIPT_SHA256_PIN_MISMATCH'}
if(Test-Path -LiteralPath $hostDir){throw 'A750H_ABORT_HOST_STAGE_ALREADY_EXISTS'}
New-Item -ItemType Directory -Path $hostDir -ErrorAction Stop | Out-Null
$hostScript=Join-Path $hostDir $scriptName
[IO.File]::WriteAllBytes($hostScript,$bytes)
if((Get-FileHash -LiteralPath $hostScript -Algorithm SHA256 -ErrorAction Stop).Hash -cne $expectedSha){
    throw 'A750H_ABORT_HOST_SCRIPT_DISK_SHA256'
}
Write-Host 'A750H_GITHUB_BLOB_PINNED_SCRIPT_VERIFIED=True'
Write-Host ('A750H_SCRIPT_SHA256='+$expectedSha)
Assert-A750HHostIsolation

$cred=Get-Credential -Message 'Disposable offline Guest admin credentials'
$session=$null
try{
    $session=New-PSSession -VMId $vm -Credential $cred -ErrorAction Stop
    $guestDir=Invoke-Command -Session $session -ArgumentList $guestStageName -ErrorAction Stop -ScriptBlock {
        param([string]$stageName)
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        $dir=Join-Path $env:LOCALAPPDATA $stageName
        $probe=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
            $cs.Manufacturer -cne 'Microsoft Corporation' -or
            $cs.Model -cne 'Virtual Machine' -or
            [string]$os.BuildNumber -ne '26300' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
            -not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            (Test-Path -LiteralPath $dir) -or
            -not (Test-Path -LiteralPath $probe -PathType Leaf) -or
            (Get-FileHash -LiteralPath $probe -Algorithm SHA256 -ErrorAction Stop).Hash -cne
            '9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF' -or
            @(Get-Process -Name 'CNG-LabProbe' -ErrorAction SilentlyContinue).Count -ne 0){
            throw 'A750H_ABORT_GUEST_PREFLIGHT'
        }
        New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
        $dir
    }
    Write-Host 'A750H_GUEST_PREFLIGHT_PASSED=True'
    Copy-Item -LiteralPath $hostScript -Destination $guestDir -ToSession $session -ErrorAction Stop
    $read=Invoke-Command -Session $session -ArgumentList $guestDir,$scriptName,$expectedSha -ErrorAction Stop -ScriptBlock {
        param([string]$folder,[string]$name,[string]$sha)
        $ErrorActionPreference='Stop'
        $p=Join-Path $folder $name
        if(@(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop).Count -ne 1 -or
            (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash -cne $sha -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750H_ABORT_GUEST_SCRIPT_HASH_OR_NETWORK'
        }
        [pscustomobject]@{GuestScriptSHA256=$sha;GuestPhysicalNICs=0}
    }
    if($read.GuestScriptSHA256 -cne $expectedSha -or $read.GuestPhysicalNICs -ne 0){
        throw 'A750H_ABORT_TRANSFER_READBACK'
    }
    Write-Host 'A750H_GUEST_SCRIPT_TRANSFER_VERIFIED=True'
    Assert-A750HHostIsolation

    $result=Invoke-Command -Session $session -ArgumentList $guestDir,$scriptName,$expectedSha -ErrorAction Stop -ScriptBlock {
        param([string]$dir,[string]$name,[string]$sha)
        $ErrorActionPreference='Stop'
        $file=Join-Path $dir $name
        if((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -cne $sha -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            throw 'A750H_ABORT_ENTRYPOINT'
        }
        $ps=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Write-Host 'A750H_GUEST_LOOPBACK_BASELINE_STARTED=True'
        $lines=@(& $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $file)
        $exit=$LASTEXITCODE
        foreach($line in $lines){
            if([string]$line -match '^A750H_'){Write-Host ([string]$line)}
        }
        $cases=@($lines | Where-Object { [string]$_ -match '^A750H_CASE=' })
        Write-Host ('A750H_GUEST_SCRIPT_EXIT_CODE='+$exit)
        if($exit -ne 0 -or $cases.Count -ne 5 -or
            @($cases | Where-Object {[string]$_ -notmatch ';EXIT=0;SUCCESS=True$'}).Count -ne 0 -or
            $lines -notcontains 'A750H_TEST_SERVER_STOPPED=True' -or
            $lines -notcontains 'A750H_TEST_PORTS_STILL_BOUND=0' -or
            $lines -notcontains 'A750H_L1_FIVE_LOOPBACK_BASELINE_CASES_PASSED=True' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0){
            Write-Host 'A750H_GUEST_BASELINE_FAILED_NO_AUTOMATIC_RETRY=True'
            throw 'A750H_ABORT_BASELINE_READBACK'
        }
        [pscustomobject]@{ProgramExitCode=$exit;Cases=$cases;GuestPhysicalNICs=0;ServerClosed=$true;NoWfpAction=$true}
    }
    Write-Host 'A750H_L1_RESULT_BEGIN'
    $result | ConvertTo-Json -Depth 4
    Write-Host 'A750H_L1_RESULT_END'
    Assert-A750HHostIsolation
    Write-Host 'A750H_FIVE_BASELINE_CASES_VERIFIED=True'
    Write-Host 'A750H_HOST_GUEST_VM_ISOLATION_UNCHANGED=True'
    Write-Host 'A750H_WFP_WRITER_NOT_RUN=True'
    Write-Host 'A750H_WFP_FILTERS_NOT_MODIFIED=True'
    Write-Host 'A750H_PRODUCTION_NO_GO=True'
}
finally{
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
