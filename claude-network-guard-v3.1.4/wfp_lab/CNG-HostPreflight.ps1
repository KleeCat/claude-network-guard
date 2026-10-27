# READ-ONLY: run in the HOST Administrator PowerShell (not inside guest).
# Explicit VM isolation and checkpoint verification before any lab writer test.
$ErrorActionPreference = 'Stop'
$name = 'CNG-WFP-Lab'
$lab = Get-VM -Name $name -ErrorAction Stop
$links = @(Get-VMNetworkAdapter -VMName $name -ErrorAction Stop |
    Where-Object { -not [string]::IsNullOrEmpty($_.SwitchName) })
$checkpoint = @(Get-VMSnapshot -VMName $name -ErrorAction Stop |
    Where-Object { $_.Name -eq 'Before-WFP-Lab' })
Write-Host '===== CNG HOST READ-ONLY SAFETY PREFLIGHT ====='
Write-Host 'LabName:' $lab.Name
Write-Host 'LabState:' $lab.State
Write-Host 'ConnectedSwitches:' $links.Count
Write-Host 'Before-WFP-Lab checkpoint:' ($checkpoint.Count -gt 0)
if ($lab.State -ne 'Running') { throw 'Lab VM must be Running' }
if ($links.Count -ne 0) { throw 'Refused: VM attached to a virtual switch' }
if ($checkpoint.Count -eq 0) { throw 'Refused: no Before-WFP-Lab checkpoint' }
Write-Host 'HOST_SAFETY_PREFLIGHT_PASSED'
Write-Host 'This does not prove the WFP program is safe; do not run on the host.'
