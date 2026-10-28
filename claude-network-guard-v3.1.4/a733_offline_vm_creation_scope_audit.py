"""A7.33 exact-source, read-only audit of a local-only Hyper-V VM creator.

No subprocess or PowerShell execution; CI may PARSE script but never run it.
The host's old CNG-WFP-Lab and its Before-WFP-Lab snapshot must remain intact.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

SOURCE = Path(__file__).with_name("a733_prepare_separate_offline_hyperv_vm.ps1")
SOURCE_SHA256 = "48F9FE81A834746B01AEC29C17D1699F022DC4AC905FEECCA014A9D9433C3E43"

REQUIRED = (
    "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
    "[switch] $Create",
    "$NewVMName = 'CNG-A7-Disposable-Offline-20261028'",
    "$OldVMName = 'CNG-WFP-Lab'",
    "$OldSnapshotName = 'Before-WFP-Lab'",
    "$MemoryBytes = 4GB",
    "$DiskBytes = 64GB",
    "$MinimumFreeBytes = 80GB",
    "[Security.Principal.WindowsPrincipal]::new($identity)",
    "Import-Module Hyper-V -ErrorAction Stop",
    "function CheckOldLab([guid] $ExpectedVMId, [guid] $ExpectedSnapshotId)",
    "Get-VMNetworkAdapter -VMName $OldVMName",
    "Get-VMSnapshot -VMName $OldVMName",
    "Fail 'OLD_LAB_MUST_REMAIN_OFF'",
    "Fail 'OLD_LAB_MUST_HAVE_NO_CONNECTED_VSWITCH'",
    "Fail 'OLD_LAB_CHECKPOINT_NOT_UNCHANGED'",
    "CheckOldLab -ExpectedVMId $oldId -ExpectedSnapshotId $oldSnapshotId",
    "Fail 'NEW_VM_NAME_ALREADY_EXISTS_NO_OVERWRITE'",
    "$vmHostInfo.VirtualMachinePath",
    "Get-CimInstance Win32_LogicalDisk",
    "$volume.DriveType -ne 3",
    "$volume.FreeSpace -lt [UInt64] $MinimumFreeBytes",
    "Fail 'TARGET_FOLDER_OR_VHDX_EXISTS_NO_OVERWRITE'",
    "Get-VMHardDiskDrive -VMName $OldVMName",
    "if (-not $Create)",
    "A733_PREVIEW_ONLY=True",
    "A733_VM_NOT_CREATED=True",
    "$PSCmdlet.ShouldProcess($NewVMName",
    "A733_CREATION_DECLINED_OR_WHATIF=True",
    "New-Item -ItemType Directory -Path $newRoot",
    "New-Item -ItemType Directory -Path $newDiskDir",
    "NewVHDPath = $newDiskPath",
    "NewVHDSizeBytes = $DiskBytes",
    "New-VM @vmParams",
    "Set-VM -VM $created -ProcessorCount 2",
    "-AutomaticStartAction Nothing",
    "-AutomaticCheckpointsEnabled $false",
    "Set-VMFirmware -VM $created -EnableSecureBoot On",
    "Get-VMNetworkAdapter -VM $created",
    "$newAdapters | Remove-VMNetworkAdapter -Confirm:$false",
    "$verifiedAdapters.Count -ne 0",
    "Get-VMHardDiskDrive -VM $verified",
    "[string] $verified.State -ne 'Off'",
    "A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True",
    "A733_ORIGINAL_LAB_UNCHANGED_CHECKS_PASSED=True",
    "A733_GUEST_WINDOWS_NOT_INSTALLED_YET=True",
    "A733_WFP_EXECUTION_AUTHORIZED=False",
    "A733_PRODUCTION_AUTHORIZED=False",
)
FORBIDDEN = (
    "Start-VM", "Stop-VM", "Restart-VM", "New-VMSwitch",
    "Connect-VMNetworkAdapter", "Add-VMNetworkAdapter",
    "Set-VMNetworkAdapter", "Remove-VMSwitch", "Set-VMSwitch",
    "Remove-VM ", "Remove-Item", "Restore-VMSnapshot",
    "Checkpoint-VM", "Remove-VMSnapshot", "Set-VMComPort",
    "Mount-VHD", "Format-Volume", "Initialize-Disk",
    "Set-VMDvdDrive", "Add-VMDvdDrive", "New-VHD ",
    "Set-NetFirewall", "New-NetFirewallRule", "netsh ",
    "Fwpm", "Fwpuclnt", "WFP_WRITER", "WSAStartup",
    "AdjustTokenPrivileges", "Invoke-Expression", "Invoke-Command",
    "New-PSSession", "Enter-PSSession", "Start-Process",
    "Invoke-WebRequest", "Invoke-RestMethod",
    "-SwitchName ", "-Switch ",
)
SITES = {
    "New-VM @vmParams": 1,
    "New-Item -ItemType Directory": 2,
    "Set-VM -VM $created": 1,
    "Set-VMFirmware -VM $created": 1,
    "Remove-VMNetworkAdapter": 1,
    "Get-VM -Name $OldVMName": 2,
    "Get-VMSnapshot -VMName $OldVMName": 2,
    "CheckOldLab -ExpectedVMId $oldId -ExpectedSnapshotId $oldSnapshotId": 2,
    "A733_WFP_EXECUTION_AUTHORIZED=False": 2,
    "A733_PRODUCTION_AUTHORIZED=False": 2,
}
def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()

def verify_scope(script: str) -> None:
    for marker in REQUIRED:
        if marker not in script:
            raise ValueError("A733_REQUIRED_SAFETY_GATE_MISSING_"+marker)
    for bad in FORBIDDEN:
        if bad in script:
            raise ValueError("A733_FORBIDDEN_VM_NETWORK_HOST_WFP_ACTION_"+bad)
    for marker, count in SITES.items():
        if script.count(marker) != count:
            raise ValueError("A733_UNREVIEWED_VM_COMMAND_SITE_"+marker)
    preview = script.index("if (-not $Create)")
    confirmation = script.index("$PSCmdlet.ShouldProcess($NewVMName")
    create_folder = script.index("New-Item -ItemType Directory -Path $newRoot")
    create_vm = script.index("New-VM @vmParams")
    verified = script.index("A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True")
    if not preview < confirmation < create_folder < create_vm < verified:
        raise ValueError("A733_DRY_RUN_CONFIRM_MUTATION_ORDER_INVALID")
    if script.index("Get-VMNetworkAdapter -VM $created") < create_vm:
        raise ValueError("A733_ADAPTER_MUST_BELONG_TO_NEW_VM")
    if script.rfind("CheckOldLab -ExpectedVMId") < create_vm:
        raise ValueError("A733_ORIGINAL_VM_POSTCHECK_REQUIRED")
    if script.index("A733_CREATED_VM_STATE=") < create_vm:
        raise ValueError("A733_CLAIM_OF_CREATED_VM_BEFORE_CREATION")

def audit(data: bytes) -> None:
    if digest(data) != SOURCE_SHA256:
        raise ValueError("A733_PINNED_PS1_SHA256_CHANGED")
    verify_scope(data.decode("ascii"))

def main() -> None:
    audit(SOURCE.read_bytes())
    print("A733_PINNED_PS1_SHA256="+SOURCE_SHA256)
    print("A733_ONLY_STATIC_VM_CREATOR_AUDITED")
    print("A733_NO_HYPERV_OR_WFP_EXECUTION")
    print("A733_VM_NOT_CREATED_BY_CI=True")
    print("A733_PRODUCTION_AUTHORIZED=False")

if __name__ == "__main__":
    main()
