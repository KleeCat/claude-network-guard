# A.7.49 — Offline MSVC and Windows 11 SDK install in disposable zero-NIC Guest only

**2026-10-29 JST. PREPARED / NOT EXECUTED.** WFP writer and `--lab-apply` remain NOT APPROVED/NOT RUN; production NO-GO.

## Verified inputs

- A.7.46 checkpoint rollback rehearsal PASS. New VM `CNG-A7-Disposable-Offline-20261028` ID `4fd64c9b-5e10-401a-a834-d3996200e315` is Running, zero Hyper-V network adapters and zero Guest physical NICs, with a preserved Standard baseline checkpoint `A7-Clean-Win11-Offline-Baseline` ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`. Original `CNG-WFP-Lab` remains Off and its `Before-WFP-Lab` checkpoint ID `ab477f2d-9128-49e1-925b-4986a78e5d5b` is unchanged.
- Microsoft official VS 2022 Build Tools 2022 bootstrapper was downloaded to the HOST and signed Valid by Microsoft Corporation; SHA-256 `4AAD1082E180F558598C346EB105B465B4908148CB9F7F0511AA1105620E0C30`. Official `--verify` returned exit code 0.
- Host layout `D:\VSBT22\layout` copied over PowerShell Direct to Guest `C:\Users\Kleecat\AppData\Local\CNG-A748-VSBT22` with 669/669 matching files, entire deterministic per-file SHA-256 manifest `162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642`. No Guest install yet.
- Previous Guest C free 39.02 GiB BEFORE transfer (after transfer subtract ~2.3 GiB; re-read before installer).

## Approved preparatory scope and execution gates

Proposed Host administrator PowerShell code must pin exact Hyper-V VM UUID/name/Running/zero NICs/restored `_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx`, ejected DVD, sole baseline checkpoint identity and old VM invariants. It then creates a PowerShell Direct session using locally entered Guest credentials (do not output them). Guest gates: Build 26300, no physical NICs, C: free >= 16 GiB, elevated administrator token, absence of existing VS Build Tools instance/install root, exact copied layout path, count 669 and deterministic SHA-256 manifest match, Guest bootstrapper Authenticode `Valid` Microsoft signer and exact SHA-256. Fail closed if unexpected.

Once all gates pass, launch Guest-local layout bootstrapper to install only `Microsoft.VisualStudio.Workload.VCTools`, `Microsoft.VisualStudio.Component.VC.Tools.x86.x64`, and `Microsoft.VisualStudio.Component.Windows11SDK.26100`, with `--addProductLang en-US --noWeb --quiet --wait --norestart --installPath "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"`. Do not ask Guest for external network, do not install on HOST, do not modify BitLocker/vTPM, host networking/WSL/Claude/Clash, original lab or any WFP/Firewall objects. A nonzero exit code (including 3010 reboot required), failed compiler/SDK readback, unexpected shutdown/reboot or failure mid-install are not PASS; do not blindly rerun. Inspect read-only installer logs/status before any recovery action.

After installer exit 0, use Guest read-only `vswhere.exe` to verify MSVC x64 `cl.exe`, Windows SDK Include/Lib `10.0.26100.*`, compare VM identity/Guest + HOST zero NICs/checkpoint and original Lab unchanged. `cl.exe` is not expected on a default PowerShell session PATH; use Developer Command Prompt or VsDevCmd later for compile-only operations. No WFP writer is authorized.

Microsoft command references: https://learn.microsoft.com/en-us/visualstudio/install/use-command-line-parameters-to-install-visual-studio?view=visualstudio and https://learn.microsoft.com/en-us/visualstudio/install/create-an-offline-installation-of-visual-studio .
