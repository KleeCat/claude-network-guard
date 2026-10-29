# A.7.50O: two-snapshot stability check for read-only WFP state baseline.
# PREPARED, NOT RUN. This writes only XML evidence files inside the disposable
# Guest; it does NOT write/change WFP policy, options, filters, NICs, or VM config.
# Raw WFP/IPsec XML remains in Guest. HOST receives hashes, sizes and counts only.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$base='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBase='ab477f2d-9128-49e1-925b-4986a78e5d5b'

function Assert-A750OHostGuard {
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $h=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dv=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $cp=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $old=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oc=@(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $sw=@(Get-VMNetworkAdapter -VM $old -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    if($v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
       [string]$v.State -ne 'Running' -or
       @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop).Count -ne 0 -or
       $h.Count -ne 1 -or
       -not [string]::Equals([string]$h[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
       -not (Test-Path -LiteralPath $disk -PathType Leaf) -or
       $dv.Count -ne 1 -or
       -not [string]::IsNullOrWhiteSpace([string]$dv[0].Path) -or
       $cp.Count -ne 1 -or [string]$cp[0].Id -ne $base -or
       $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
       [string]$old.State -ne 'Off' -or
       $oc.Count -ne 1 -or [string]$oc[0].Id -ne $originalBase -or
       $sw.Count -ne 0){
        throw 'A750O_ABORT_HOST_VM_ISOLATION'
    }
}
Assert-A750OHostGuard
Write-Host 'A750O_HOST_PREFLIGHT_PASSED=True'

$credential=Get-Credential -Message 'Disposable offline Guest local administrator (read-only WFP state snapshot)'
$session=$null
try{
    $session=New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $result=Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $stage=Join-Path $env:LOCALAPPDATA 'CNG-A750O-WfpStateStability'
        $netsh=Join-Path $env:WINDIR 'System32\netsh.exe'
        if($cs.Name -cne 'DESKTOP-PKUS0NG' -or
           $cs.Manufacturer -cne 'Microsoft Corporation' -or
           $cs.Model -cne 'Virtual Machine' -or
           [string]$os.BuildNumber -ne '26300' -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
           -not (Test-Path -LiteralPath $netsh -PathType Leaf) -or
           (Test-Path -LiteralPath $stage)){
            throw 'A750O_ABORT_GUEST_PREFLIGHT_OR_STAGE_EXISTS'
        }
        New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null

        function Get-WfpOptionsFingerprint {
            $lines=@(& $netsh wfp show options optionsfor=netevents 2>&1)
            $code=$LASTEXITCODE
            if($code -ne 0){throw 'A750O_ABORT_NETEVENTS_OPTION_READ'}
            $text=[string]::Join([Environment]::NewLine,[string[]]$lines)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$hash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','')}
            finally{$sha.Dispose()}
            [pscustomobject]@{ExitCode=$code;OutputSHA256=$hash}
        }

        function Get-WfpSnapshot([string]$file){
            $lines=@(& $netsh wfp show state ('file='+$file) 2>&1)
            $code=$LASTEXITCODE
            if($code -ne 0 -or -not (Test-Path -LiteralPath $file -PathType Leaf)){
                throw 'A750O_ABORT_NETSH_WFP_STATE_READ'
            }
            $item=Get-Item -LiteralPath $file -ErrorAction Stop
            $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
            $doc=New-Object System.Xml.XmlDocument
            $doc.PreserveWhitespace=$false
            $doc.Load($file)
            $nodes=@($doc.SelectNodes('//*'))
            $filterCount=@($nodes | Where-Object {$_.LocalName -ieq 'filter'}).Count
            $providerCount=@($nodes | Where-Object {$_.LocalName -ieq 'provider'}).Count
            $sublayerCount=@($nodes | Where-Object {$_.LocalName -ieq 'sublayer'}).Count
            $calloutCount=@($nodes | Where-Object {$_.LocalName -ieq 'callout'}).Count
            if($filterCount -le 0){throw 'A750O_ABORT_WFP_STATE_FILTER_PARSE'}
            [pscustomobject]@{
                FileName=[IO.Path]::GetFileName($file)
                SHA256=$hash
                Bytes=[long]$item.Length
                FilterElementCount=$filterCount
                ProviderElementCount=$providerCount
                SublayerElementCount=$sublayerCount
                CalloutElementCount=$calloutCount
            }
        }

        $optBefore=Get-WfpOptionsFingerprint
        $one=Get-WfpSnapshot (Join-Path $stage 'wfpstate-01.xml')
        Start-Sleep -Seconds 3
        $two=Get-WfpSnapshot (Join-Path $stage 'wfpstate-02.xml')
        $optAfter=Get-WfpOptionsFingerprint
        $nic=@(Get-NetAdapter -Physical -ErrorAction Stop).Count
        if($nic -ne 0 -or $optBefore.OutputSHA256 -cne $optAfter.OutputSHA256){
            throw 'A750O_ABORT_GUEST_NIC_OR_NETEVENTS_OPTIONS_CHANGED'
        }
        [pscustomobject]@{
            GuestBuild=$os.BuildNumber
            GuestPhysicalNICs=$nic
            SnapshotOne=$one
            SnapshotTwo=$two
            RawStateHashesEqual=($one.SHA256 -ceq $two.SHA256)
            FilterElementCountsEqual=($one.FilterElementCount -eq $two.FilterElementCount)
            ProviderElementCountsEqual=($one.ProviderElementCount -eq $two.ProviderElementCount)
            SublayerElementCountsEqual=($one.SublayerElementCount -eq $two.SublayerElementCount)
            CalloutElementCountsEqual=($one.CalloutElementCount -eq $two.CalloutElementCount)
            NetEventsOptionReadSucceeded=$true
            NetEventsOptionFingerprintUnchanged=($optBefore.OutputSHA256 -ceq $optAfter.OutputSHA256)
            NetEventsOptionFingerprint=$optAfter.OutputSHA256
            RawXmlKeptInsideGuest=$true
            WfpPolicyWritesByThisScript=0
            WfpOptionWritesByThisScript=0
            NetworkProbesByThisScript=0
        }
    }
    $candidates=@($result | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['SnapshotOne'] -and
        $null -ne $_.PSObject.Properties['SnapshotTwo'] -and
        $null -ne $_.PSObject.Properties['RawStateHashesEqual']
    })
    if($candidates.Count -ne 1){throw 'A750O_ABORT_GUEST_RESULT_SHAPE'}
    $r=$candidates[0]
    Write-Host 'A750O_READONLY_STATE_STABILITY_BEGIN'
    $r | ConvertTo-Json -Depth 5
    Write-Host 'A750O_READONLY_STATE_STABILITY_END'
    if($r.GuestPhysicalNICs -ne 0 -or
       -not $r.NetEventsOptionReadSucceeded -or
       -not $r.NetEventsOptionFingerprintUnchanged -or
       $r.WfpPolicyWritesByThisScript -ne 0 -or
       $r.WfpOptionWritesByThisScript -ne 0 -or
       $r.NetworkProbesByThisScript -ne 0){
        throw 'A750O_ABORT_FINAL_READONLY_GUEST_CHECK'
    }
    Assert-A750OHostGuard
    Write-Host 'A750O_HOST_GUEST_ISOLATION_UNCHANGED=True'
    Write-Host 'A750O_NO_WFP_POLICY_OR_OPTION_WRITES=True'
    Write-Host 'A750O_NO_NETWORK_PROBES=True'
    Write-Host ('A750O_RAW_WFP_STATE_HASH_STABLE='+[string]$r.RawStateHashesEqual)
    Write-Host 'A750O_PRODUCTION_NO_GO=True'
}
finally{
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
