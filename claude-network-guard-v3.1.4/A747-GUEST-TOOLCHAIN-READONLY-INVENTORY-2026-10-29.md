# A.7.47 — Guest toolchain read-only inventory

**2026-10-29 JST; actual PowerShell Direct readback; no changes; WFP NOT RUN; production NO-GO.**

## Actual user HOST output

The first attempt failed at PowerShell Direct authentication with `凭据无效 / PSDirectException`; it did not change the Guest. The user's immediate retry with the correct local Guest credential succeeded and returned:

```json
{
  "WindowsEdition": "Microsoft Windows 11 专业版",
  "BuildNumber": "26300",
  "ClOnCurrentPath": false,
  "ClPath": "",
  "VisualStudioInstallPath": "",
  "FoundClPaths": [],
  "WindowsSDKIncludeVersions": [],
  "WindowsSDKLibVersions": [],
  "CngLabTempDirectoryExists": false,
  "CngLabExistingFiles": [],
  "GuestPhysicalAdapterCount": 0
}
```

The VM is the exact disposable Guest `CNG-A7-Disposable-Offline-20261028`, UUID `4fd64c9b-5e10-401a-a834-d3996200e315`; baseline checkpoint `A7-Clean-Win11-Offline-Baseline`, UUID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`; end-to-end marker restore test passed in A.7.46. Guest has zero physical adapters and Hyper-V VM has zero virtual network adapters. The Guest lacks `cl.exe`, a discovered Visual Studio installation, Windows SDK Include/Lib directories, and `%TEMP%\CNG-Lab` build outputs.

## Next step

Do **not** run `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` yet: its `Get-Command cl.exe -ErrorAction Stop` will fail without MSVC. Keep the Guest zero-NIC. First do a read-only HOST inventory of MSVC/Visual Studio/Windows SDK and available storage. If the HOST lacks a suitable toolchain, use Microsoft's documented **network layout/offline installation** workflow to download a minimal Build Tools layout on the HOST and transfer it into the isolated Guest through a deliberately scoped temporary media/drive-sharing path. Do not enable Guest networking to install packages. Microsoft documents `Microsoft.VisualStudio.Workload.VCTools` and Windows 11 SDK components for C++ Build Tools, and the offline layout flow uses `--layout`, `--add`, and `--noWeb` for installation from local packages. See:
- https://learn.microsoft.com/en-us/visualstudio/install/create-an-offline-installation-of-visual-studio
- https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools

No WFP writer has been authorized. The repository's `BUILD-AND-DRYRUN-VM-ONLY.ps1` compiles the default read-only executable and loopback-only probe, compiles the WFP write path only into a non-executable `.obj`, then runs only the harmless default dry-run. Actual compile/dry-run is not yet performed because the toolchain is absent. Any later WFP apply/runtime test requires separate approval.

**Current status:** `A746_RESTORE_DRILL_VERIFIED=True`; `A747_GUEST_TOOLCHAIN_ABSENT=True`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.
