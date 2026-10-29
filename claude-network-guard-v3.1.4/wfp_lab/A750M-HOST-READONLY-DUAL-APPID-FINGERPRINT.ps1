# A.7.50M: READ-ONLY synthetic target/non-target WFP AppID fingerprints.
# PREPARED, NOT RUN. Only exact zero-NIC disposable Hyper-V Guest.
# This stage does NOT compile source, enumerate/change WFP filters, open
# a WFP engine session, alter firewall/NICs, or run any network probe.
# Only uses FwpmGetAppIdFromFileName0 + FwpmFreeMemory0 on two pinned EXEs.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop

$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$base='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalBase='ab477f2d-9128-49e1-925b-4986a78e5d5b'

function Assert-A750MHostGuard {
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
       $cp.Count -ne 1 -or
       [string]$cp[0].Id -ne $base -or
       $cp[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
       [string]$old.State -ne 'Off' -or
       $oc.Count -ne 1 -or
       [string]$oc[0].Id -ne $originalBase -or
       $sw.Count -ne 0){
        throw 'A750M_ABORT_HOST_ISOLATION'
    }
}
Assert-A750MHostGuard
Write-Host 'A750M_HOST_PREFLIGHT_PASSED=True'

$credential=Get-Credential -Message 'Disposable offline Guest local administrator (read-only AppID)'
$session=$null
try {
    $session=New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $result=Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $target=Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'
        $nonTarget=Join-Path $env:LOCALAPPDATA 'CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe'
        $targetExpected='9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF'
        $nonTargetExpected='E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE'

        if ($cs.Name -cne 'DESKTOP-PKUS0NG' -or
            $cs.Manufacturer -cne 'Microsoft Corporation' -or
            $cs.Model -cne 'Virtual Machine' -or
            [string]$os.BuildNumber -ne '26300' -or
            @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0 -or
            -not (Test-Path -LiteralPath $target -PathType Leaf) -or
            -not (Test-Path -LiteralPath $nonTarget -PathType Leaf) -or
            -not [string]::Equals($target,$target.Trim(),[StringComparison]::Ordinal) -or
            [string]::Equals($target,$nonTarget,[StringComparison]::OrdinalIgnoreCase) -or
            (Get-FileHash -LiteralPath $target -Algorithm SHA256 -ErrorAction Stop).Hash -cne $targetExpected -or
            (Get-FileHash -LiteralPath $nonTarget -Algorithm SHA256 -ErrorAction Stop).Hash -cne $nonTargetExpected -or
            @(Get-Process -Name 'CNG-LabProbe','CNG-NonTargetProbe' -ErrorAction SilentlyContinue).Count -ne 0) {
            throw 'A750M_ABORT_GUEST_IDENTITY_BINARY_OR_NIC'
        }
        Write-Host 'A750M_GUEST_TWO_EXE_HASHES_VERIFIED=True'
        # P/Invoke signatures are the documented Fwpuclnt user-mode API.
        # No engine opening, filter enumeration or policy write is performed.
        $typeDefinition=@'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
public static class A750MAppId {
    [StructLayout(LayoutKind.Sequential)]
    struct FWP_BYTE_BLOB {
        public uint size;
        public IntPtr data;
    }
    [DllImport("Fwpuclnt.dll", EntryPoint="FwpmGetAppIdFromFileName0",
               ExactSpelling=true, CharSet=CharSet.Unicode)]
    static extern uint GetAppId([MarshalAs(UnmanagedType.LPWStr)] string fileName,
                                out IntPtr blob);
    [DllImport("Fwpuclnt.dll", EntryPoint="FwpmFreeMemory0", ExactSpelling=true)]
    static extern void FreeBlob(ref IntPtr blob);

    public static string HashAppId(string fileName, out int byteCount) {
        byteCount = 0;
        IntPtr p = IntPtr.Zero;
        uint status = GetAppId(fileName, out p);
        try {
            if(status != 0) throw new InvalidOperationException(
                "APPID_READ_ERROR_0x" + status.ToString("X8"));
            if(p == IntPtr.Zero) throw new InvalidOperationException("APPID_NULL_BLOB");
            FWP_BYTE_BLOB b=(FWP_BYTE_BLOB)Marshal.PtrToStructure(
                p, typeof(FWP_BYTE_BLOB));
            if(b.size == 0 || b.size > 65536 || b.data == IntPtr.Zero)
                throw new InvalidOperationException("APPID_INVALID_BLOB");
            byte[] bytes=new byte[checked((int)b.size)];
            Marshal.Copy(b.data, bytes, 0, bytes.Length);
            byteCount=bytes.Length;
            using(SHA256 sha=SHA256.Create()) {
                byte[] hashed=sha.ComputeHash(bytes);
                return BitConverter.ToString(hashed).Replace("-", "");
            }
        } finally {
            if(p != IntPtr.Zero) FreeBlob(ref p);
        }
    }
}
'@
        Add-Type -TypeDefinition $typeDefinition -Language CSharp -ErrorAction Stop
        $targetLen=0
        $nonTargetLen=0
        $targetAppId=[A750MAppId]::HashAppId($target,[ref]$targetLen)
        $nonTargetAppId=[A750MAppId]::HashAppId($nonTarget,[ref]$nonTargetLen)
        if($targetAppId -notmatch '^[A-F0-9]{64}$' -or
           $nonTargetAppId -notmatch '^[A-F0-9]{64}$' -or
           $targetAppId -ceq $nonTargetAppId -or
           $targetLen -le 0 -or $nonTargetLen -le 0 -or
           @(Get-NetAdapter -Physical -ErrorAction Stop).Count -ne 0) {
            throw 'A750M_ABORT_APPID_HASHES_NOT_DISTINCT_OR_GUEST_NIC'
        }
        Write-Host 'A750M_READONLY_APPID_API_QUERIES_COMPLETED=True'
        [pscustomobject]@{
            TargetExeSHA256=$targetExpected
            NonTargetExeSHA256=$nonTargetExpected
            TargetAppIdSHA256=$targetAppId
            NonTargetAppIdSHA256=$nonTargetAppId
            TargetAppIdBytes=$targetLen
            NonTargetAppIdBytes=$nonTargetLen
            WfpAppIdHashesDistinct=$true
            GuestPhysicalNICs=0
            WfpFilterWrites=0
            WfpFilterEnumerationCalls=0
            NetworkProbeExecutions=0
        }
    }
    $candidates=@($result | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['TargetAppIdSHA256'] -and
        $null -ne $_.PSObject.Properties['NonTargetAppIdSHA256'] -and
        $null -ne $_.PSObject.Properties['WfpAppIdHashesDistinct']
    })
    if($candidates.Count -ne 1){throw 'A750M_ABORT_STRUCTURED_GUEST_READBACK'}
    $r=$candidates[0]
    Write-Host 'A750M_READONLY_APPID_READBACK_BEGIN'
    $r | ConvertTo-Json -Depth 3
    Write-Host 'A750M_READONLY_APPID_READBACK_END'
    if($r.TargetAppIdSHA256 -eq $r.NonTargetAppIdSHA256 -or
       -not $r.WfpAppIdHashesDistinct -or
       $r.TargetAppIdBytes -le 0 -or $r.NonTargetAppIdBytes -le 0 -or
       $r.GuestPhysicalNICs -ne 0 -or $r.WfpFilterWrites -ne 0 -or
       $r.NetworkProbeExecutions -ne 0){
        throw 'A750M_ABORT_APPID_RESULT_POSTCHECK'
    }
    Assert-A750MHostGuard
    Write-Host 'A750M_TWO_WFP_APPID_HASHES_DISTINCT_VERIFIED=True'
    Write-Host 'A750M_HOST_GUEST_VM_ISOLATION_UNCHANGED=True'
    Write-Host 'A750M_WFP_WRITER_NOT_BUILT_OR_RUN=True'
    Write-Host 'A750M_NO_FILTER_WRITES_OR_NETWORK_PROBES=True'
    Write-Host 'A750M_PRODUCTION_NO_GO=True'
}
finally {
    if($null -ne $session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}
}
