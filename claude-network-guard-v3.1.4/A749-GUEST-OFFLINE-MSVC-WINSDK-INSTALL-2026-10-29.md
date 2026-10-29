# A.7.49 — Offline MSVC and Windows 11 SDK install in disposable zero-NIC Guest only

**2026-10-29 JST. ACTUAL GUEST INSTALL ATTEMPTED / FAILED WITH 5003; post-install unverified.** WFP writer and `--lab-apply` remain NOT APPROVED/NOT RUN; production NO-GO.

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

## Actual HOST result — A.7.49 installer exited 5003 (not a PASS)

User attached real PowerShell transcript of the exact A.7.49 command:

```text
A749_HOST_PREFLIGHT_PASSED=True
A749_GUEST_PREFLIGHT_BEGIN
{
  "GuestUser": "DESKTOP-PKUS0NG\\Kleecat",
  "GuestBuild": "26300",
  "GuestFreeGiB": 36.71,
  "AdministratorToken": true,
  "GuestPhysicalAdapterCount": 0,
  "LayoutFileCount": 669,
  "LayoutManifestSHA256": "162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642",
  "BootstrapperSignature": "Valid"
}
A749_GUEST_PREFLIGHT_END
A749_GUEST_PREFLIGHT_PASSED=True
A749_GUEST_INSTALL_STARTED=True
A749_INSTALL_EXIT_CODE=5003
A749_ABORT_INSTALL_EXIT_NONZERO_INSPECT_BEFORE_RETRY
```

**Grounded conclusion:** preflight passed (Guest zero NIC, admin, space, copied layout authentic); the installer executable ran and returned 5003. No post-install readback was executed after the abort, so MSVC/SDK state is UNKNOWN, and no pass is claimed. Microsoft documents exit code 5003 as `Bootstrapper failed to download installer`, despite `--noWeb` being supplied to this attempt (not a proven cause of why the bootstrapper needed an installer download). Link: https://learn.microsoft.com/en-us/visualstudio/install/use-command-line-parameters-to-install-visual-studio?view=visualstudio .

Do not rerun A.7.49 blindly, add networking to Guest, modify the layout, delete partial installed files or restore the snapshot. Next is read-only Guest inventory of VS installer files, vswhere instance status, relevant local layout bootstrap/installer payloads, latest dd_bootstrapper/dd_client/dd_setup logs, and current zero NIC/VM/checkpoint/original Lab. Avoid uploading raw logs without checking for sensitive paths, account names, or tokens; present only diagnostic redacted lines. Investigate why the bootstrapper required an installer download offline and design a separately gated remediation if warranted.

State: `A749_PREFLIGHT_PASS=True`; `A749_INSTALLER_EXIT_CODE=5003`; `A749_INSTALL_STATUS=UNKNOWN_PARTIAL_OR_FAILED`; `A749_POSTINSTALL_NOT_RUN`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.

## A.7.49D actual read-only Guest diagnosis — trust-chain failure identified

Actual Guest HOST PowerShell Direct inventory confirmed identity/zero NIC/checkpoint/original-Lab guard before querying installer state:

```text
A749D_HOST_PREFLIGHT_PASSED=True
GuestPhysicalAdapterCount: 0
GuestFreeGiB: 36.68
LayoutExists: true
LayoutOpcFiles: [vs_installer.opc]
InstallerDirectoryExists: false
InstallerSetupExists: false
VswhereExists: false
BuildToolsInstallDirectoryExists: false
VisualStudioInstances: []
CompilerPaths: []
SDKIncludeVersions: []
SDKLibVersions: []
InstallerRelatedProcesses: []
```

The sole relevant `dd_bootstrapper_20261029100637.log`, at 2026-10-29 10:06:38 (machine local), reported:

```text
NoWeb or OfflineFilePath specified, skipping latest installer feed check.
Existing client is unsupported: C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe does not exist.
Using Offline package: [USER_PROFILE]\AppData\Local\CNG-A748-VSBT22\vs_installer.opc
Certificate is invalid: [USER_PROFILE]\AppData\Local\CNG-A748-VSBT22\vs_installer.opc
Error: Unable to verify the certificate: InvalidCertificate
Error 0x80131509: Signature verification failed. Error: Unable to verify the integrity of the installation files: the certificate could not be verified.
Bootstrapper failed with known error.
```

**Root-cause class confirmed:** offline installer certificate/signature validation failed for the local `vs_installer.opc`. The log does not show a missing C++ compiler package or an actual fetch attempt; instead it explicitly skipped the feed, selected the local OPC, and rejected its certificate. The VS installer is not yet installed and there is no partially installed MSVC or SDK.

**Official Microsoft remediation guidance**: [Install certificates required for Visual Studio offline installation](https://learn.microsoft.com/en-us/visualstudio/install/install-certificates-for-visual-studio-offline?view=visualstudio) states offline Windows machines may lack up-to-date Microsoft root/intermediate trust. A Visual Studio layout has `certificates` containing `manifestRootCertificate.cer` (Microsoft Root Certificate Authority 2011), `manifestCounterSignRootCertificate.cer` and `vs_installer_opc.RootCertificate.cer` (Microsoft Root Certificate Authority 2010); supported offline setup can import vetted layout certificates into LocalMachine Root, using e.g. `certutil -addstore -f Root <file>`. This changes the **Guest machine-wide root trust store**, so DO NOT blindly import until confirming the Guest clock, exact certificates' issuer/subject/thumbprints, validity dates and which roots are missing, plus the layout copy's integrity. No certificate import has been executed.

Next is a read-only PowerShell Direct compare of Guest wall/UTC clock, the `certificates` folder cert metadata, Guest machine Root and CA trust-store membership by exact thumbprint, the original `vs_installer.opc` presence, and zero Guest/HOST VM NIC/unchanged checkpoint and original Lab. Avoid disabling certificate signature checks, broad trust-store edits, Guest networking, repeated installers or snapshot restore. If root trust is missing, present an explicitly scoped and verifiable Guest-only import plan for only official layout roots; then independently recheck trust and only later retry the guest installer with preflight.

Current: `A749_CERT_INVALID_OFFLINE_OPC=True`; `A749_TOOLCHAIN_NOT_INSTALLED`; `A749D_READONLY_PASS`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.
