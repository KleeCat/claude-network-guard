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

## HOST toolchain inventory — actual result (2026-10-29 JST)

User executed the read-only host inventory. Actual result:

```json
{
  "HostClOnPath": false,
  "HostClPath": "",
  "VisualStudioInstallations": [],
  "FoundMSVCCompilerPaths": [],
  "WindowsSDKIncludeVersions": [],
  "WindowsSDKLibVersions": [],
  "DDriveFreeGiB": 340.95,
  "CDriveFreeGiB": 38.96
}
```

Neither the host nor Guest currently has the compiler/SDK. Host D: has ample space for a partial official Build Tools offline layout; host C: is much tighter, so layout must be placed on D:. Before copying/installing, check Guest C: free space through PowerShell Direct. Do not install Visual Studio/Build Tools onto the HOST. Proposed next workflow: download official VS 2022 Build Tools bootstrapper from `https://aka.ms/vs/17/release/vs_buildtools.exe`, verify Authenticode signature, create a minimal local layout under `D:\VSBT22` using `Microsoft.VisualStudio.Workload.VCTools`, `--includeRecommended`, `--lang en-US`; then transfer the layout into the disconnected Guest through PowerShell Direct file copy, install with `--noWeb`, verify compiler/SDK, and run the repo's `BUILD-AND-DRYRUN-VM-ONLY.ps1`. No `--lab-apply`; no WFP writer execution; Guest stays zero-NIC. This workflow requires a read-only Guest free-space gate first and should not run if available space is insufficient.

Microsoft references: `https://learn.microsoft.com/en-us/visualstudio/install/create-an-offline-installation-of-visual-studio`; `https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools`; Build Tools 2022 evergreen bootstrapper is `https://aka.ms/vs/17/release/vs_buildtools.exe`.

## A.7.47B — Guest C: free-space readback (actual HOST result)

User's actual read-only HOST/PowerShell Direct output:

```json
{
  "WindowsEdition": "Microsoft Windows 11 专业版",
  "BuildNumber": "26300",
  "GuestCDriveSizeGiB": 62.85,
  "GuestCDriveFreeGiB": 39.02,
  "GuestPhysicalAdapterCount": 0,
  "HostDFreeGiB": 340.92
}
```

Both host and Guest lack MSVC/Windows SDK. Space is adequate for a minimal VS 2022 Build Tools layout on host D: and a later guest-side offline installation, but exact layout size must be measured before transfer. Host bootstrapper must be Authenticode-verified (Status Valid and Microsoft Corporation signer) before execution. Use only the official VS 2022 Build Tools bootstrapper `https://aka.ms/vs/17/release/vs_buildtools.exe`; create a partial layout on D: with `Microsoft.VisualStudio.Workload.VCTools`, `Microsoft.VisualStudio.Component.VC.Tools.x86.x64`, `Microsoft.VisualStudio.Component.Windows11SDK.26100`, `--lang en-US`, no optional components. The guest stays zero-NIC. Do not install tools on the HOST, and do not run any WFP writer or `--lab-apply`.

## A.7.47C — real HOST offline-layout creation result (2026-10-29 JST)

The user's actual Windows HOST administrator PowerShell execution downloaded Microsoft's VS 2022 Build Tools bootstrapper from the official `aka.ms/vs/17/release/vs_buildtools.exe` redirect and created a **download-only** C++ toolchain layout using `--layout`, `Microsoft.VisualStudio.Workload.VCTools`, `Microsoft.VisualStudio.Component.VC.Tools.x86.x64`, `Microsoft.VisualStudio.Component.Windows11SDK.26100`, `--lang en-US`, `--passive`, `--wait`.

```text
A747C_BOOTSTRAPPER_SIGNATURE_VALID=True
A747C_BOOTSTRAPPER_SHA256=4AAD1082E180F558598C346EB105B465B4908148CB9F7F0511AA1105620E0C30
A747C_LAYOUT_DOWNLOAD_STARTED=True
A747C_LAYOUT_EXIT_CODE=0
{
  "SignatureStatus": "Valid",
  "Signer": "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
  "BootstrapperSHA256": "4AAD1082E180F558598C346EB105B465B4908148CB9F7F0511AA1105620E0C30",
  "LayoutPath": "D:\\VSBT22\\layout",
  "LayoutFileCount": 669,
  "LayoutSizeGiB": 2.3,
  "LayoutBootstrapperPresent": true
}
A747C_LAYOUT_READY=True
A747C_MSVC_NOT_INSTALLED_ON_HOST=True
A747C_GUEST_NETWORK_UNCHANGED=True
A747C_WFP_NOT_RUN=True
```

Interpretation: Microsoft signer verified, download process ExitCode=0, initial file-count and byte-size checks pass. **Do not yet equate those checks with package integrity:** perform the official nonrepairing `--verify` against the existing layout, and ensure exit code 0. Do not use `--fix` unless an explicit repair plan is reviewed, and do not run the installer without `--layout` on the HOST. Host D: free was 340.92GiB and Guest C: free was 39.02GiB on the latest readbacks. No Guest install or file transfer has been performed. Next after verify: transfer only from the verified layout into the zero-NIC disposable VM (PowerShell Direct or bounded transport image); then run the offline installer only in Guest with `--noWeb` and the same requested components.

Official Microsoft references: https://learn.microsoft.com/en-us/visualstudio/install/create-a-network-installation-of-visual-studio#verify-a-layout and https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct .

## A.7.47D — complete VS Build Tools layout integrity verification (actual HOST output)

User's actual HOST PowerShell output after the Microsoft Visual Studio Setup Layout Tool exited:

```text
A747D_PREFLIGHT_PASSED=True
A747D_VERIFY_EXIT_CODE=0
A747D_LAYOUT_VERIFIED=True
A747D_HOST_COMPILER_NOT_INSTALLED_BY_THIS_COMMAND=True
A747D_GUEST_NETWORK_UNCHANGED=True
A747D_WFP_NOT_RUN=True
```

User also supplied the tool's verbose verification log concluding `Verification completed. No problem was found.`; the PowerShell exit code 0 removes the earlier ambiguity when the verifier was waiting for a keypress. This is verified HOST-source layout `D:\VSBT22\layout`, previously read back as 669 files / 2.3GiB, signed by Microsoft and bootstrapper SHA-256 `4AAD1082E180F558598C346EB105B465B4908148CB9F7F0511AA1105620E0C30`.

Status: `HOST_OFFLINE_LAYOUT_VERIFIED=True`; `GUEST_TRANSFER_NOT_RUN`; `GUEST_TOOLCHAIN_NOT_INSTALLED`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`. Subsequent transfer must target only the UUID-pinned zero-NIC disposable Guest through PowerShell Direct, verify all relative filenames, byte counts and SHA-256 values, and never re-run blindly on a partial target.
