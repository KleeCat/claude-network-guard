# A.7.49 — Offline MSVC and Windows 11 SDK install in disposable zero-NIC Guest only

**2026-10-29 JST. A.7.49H OFFLINE INSTALL VERIFIED PASS; WFP NOT RUN; production NO-GO.** Historical first attempt failed 5003, subsequently resolved with the verified PCA 2024 intermediate certificate.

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

## A.7.49E actual Guest clock and root-store readback; missing 2024 PCA hypothesis

Actual HOST/Guest read-only PowerShell Direct output:

```text
A749E_HOST_PREFLIGHT_PASSED=True
A749E_HOST_UTC=2026-10-29T02:13:46.6304252Z
A749E_GUEST_UTC=2026-10-29T02:14:22.8362508Z
A749E_GUEST_TIMEZONE=China Standard Time
A749E_GUEST_BUILD=26300
A749E_GUEST_PHYSICAL_ADAPTERS=0
A749E_LAYOUT_CERTIFICATES_FOLDER_EXISTS=True
A749E_OPC_EXISTS=True
A749E_INSTALLER_SETUP_EXISTS=False
```

Three layout certificates were found. `manifestRootCertificate.cer`: Microsoft Root Certificate Authority 2011, SHA-1 thumbprint `8F43288AD272F3103B6FB1428485EA3014C0BCFE`, present in Guest LocalMachine Root, valid until 2036-03-22. `manifestCounterSignRootCertificate.cer` and `vs_installer_opc.RootCertificate.cer`: identical Microsoft Root Certificate Authority 2010, SHA-1 thumbprint `3B1EFD3A66EA28B16697394703A72CA340A05BD5`, present in Guest LocalMachine Root, valid until 2035-06-23. All three files are present, the fingerprints and hashes read cleanly. Guest UTC is ~36 seconds later than HOST; timezone offset (+08:00) is not a trust issue.

**Conclusion:** DO NOT reimport the two already-present roots: this is not an absent 2010/2011-root issue. More precise research identified Microsoft Japan Developer Support Core Team's 2025-07-29 report covering the **exact** `vs_installer.opc / InvalidCertificate / 0x80131509` failure under Visual Studio 2017/2019/2022. It attributes the failure to absence of the **Microsoft Windows Code Signing PCA 2024** intermediate and recommends installing that Microsoft-issued certificate in offline clients. Their primary official host is `https://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crt`; evidence at `https://jpdscore.github.io/blog/vs/vs-offline-install-certificate-error/` and Microsoft Learn at `https://learn.microsoft.com/en-us/ssms/install/install-certificates` (the latter includes `certutil.exe -addstore CA ...` guidance).

Next A.7.49F must first **READ ONLY** check Guest LocalMachine and CurrentUser Intermediate Certification Authorities (`Cert:\LocalMachine\CA`, `Cert:\CurrentUser\CA`), Disallowed (`Cert:\LocalMachine\Disallowed`), and HOST intermediate CA stores for the exact Microsoft Windows Code Signing PCA 2024, not a similarly named Microsoft Code Signing PCA 2024. If absent, prepare a separately guarded Guest-only certificate import with a Microsoft-authoritative download, integrity/issuer/chain checks and visible warning about machine-wide CA store mutation. Do not automatically import any root, disable verification, connect the Guest network or retry the failed installer.

Current: `ROOT_2010_AND_2011_PRESENT=True`; `CLOCK_DRIFT_SMALL`; `MS_WINDOWS_CODE_SIGNING_PCA_2024_UNCHECKED`; `INSTALLER_EXIT_5003`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.

## A.7.49F actual read-only 2024 intermediate CA absence — exact missing trust link

Actual 2026-10-29 HOST/Guest PowerShell Direct output:

```text
A749F_HOST_PREFLIGHT_PASSED=True
A749F_HOST_PCA2024_MACHINE_CA_COUNT=0
GuestBuild=26300
GuestPhysicalAdapterCount=0
MicrosoftRoot2010Present=true
Guest Cert:\LocalMachine\CA: Microsoft Windows Code Signing PCA 2024 count=0
Guest Cert:\CurrentUser\CA: count=0
Guest Cert:\LocalMachine\Root: count=0
Guest Cert:\LocalMachine\Disallowed: count=0
OfflineOpcExists=true
InstallerSetupExists=false
A749F_NO_CERTIFICATE_CHANGES=True
A749F_NO_INSTALL_OR_NETWORK_CHANGES=True
A749F_WFP_NOT_RUN=True
```

Host and Guest have no Microsoft Windows Code Signing PCA 2024 intermediary; Guest Microsoft Root Certificate Authority 2010 already exists. This confirms an exact gap matching Microsoft's Visual Studio certificate installation troubleshooting, without independently proving it is the only cause of OPC InvalidCertificate. Microsoft Learn official troubleshooting 2026-01-20: https://learn.microsoft.com/en-us/troubleshoot/developer/visualstudio/installation/install-failure-2017-later-versions . Microsoft lists direct certificate URI `https://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crt` and CLI command `CertUtil -addStore CA ...`. Note the page's heading describes Trusted Root store, but the command uses `CA` (Intermediate Certification Authorities), which is the correct store for a non-self-signed intermediate; do **not** install it into Guest Root and do not touch HOST cert stores.

Current next proposal: Host download official CRT into isolated D: staging folder and require certificate subject CN=Microsoft Windows Code Signing PCA 2024, issuer Microsoft Root Certificate Authority 2010, thumbprint `D30F05F637E605239C0070D1EA9860D434AC2A94` and validity. Transfer via PowerShell Direct to zero-NIC Guest, verify exact Guest cert fingerprint + SHA256 bytes, then import just that intermediate to `Cert:\LocalMachine\CA`. Verify exact imported thumbprint, Guest/HOST NIC=0, baseline checkpoint and original Lab unchanged. Separate from any installer retry. Expected outcome: trust-chain remediation, NOT MSVC installation. Never bypass signature validation or connect Guest NIC.

## A.7.49G actual PASS — Microsoft Windows Code Signing PCA 2024 imported into Guest CA

Actual HOST Windows PowerShell output of A.7.49G1 and G2, 2026-10-29 JST:

```text
A749G1_CERT_SHA256=FE229EFC927F6D77B738896752A21803A59736BAA17BF5BE9A50C72E219CBCD2
A749G1_OFFICIAL_CERT_VERIFIED=True
A749G2_HOST_PREFLIGHT_PASSED=True
A749G2_GUEST_IMPORT_STARTED=True
ImportedThumbprint=D30F05F637E605239C0070D1EA9860D434AC2A94
ImportedStore=LocalMachine\CA
CertificateSHA256=FE229EFC927F6D77B738896752A21803A59736BAA17BF5BE9A50C72E219CBCD2
RootStoreUnchanged=True
GuestPhysicalAdapterCount=0
A749G2_GUEST_PCA2024_IMPORT_VERIFIED=True
A749G2_INSTALLER_NOT_RETRIED=True
A749G2_WFP_NOT_RUN=True
```

Official cert was downloaded to HOST `D:\VSBT22\A749G-PCA2024\Microsoft Windows Code Signing PCA 2024.crt` and its exact thumbprint and SHA-256 verified; transferred as cert bytes via PowerShell Direct and imported ONLY to the disposable Guest's `Cert:\LocalMachine\CA` (no `Root` modification). No Guest network card added. A.7.49H may now reattempt the previously failed install **once** with `--noWeb --quiet --wait --norestart`, after checking original isolation, exact installed certificate, layout integrity, MSVC/SDK absence and Guest free space. Never run WFP writers or touch the HOST's certificate store.

**Status:** `A749G_PCA2024_GUEST_CA_IMPORT_PASS=True`; `A749H_INSTALL_RETRY_NOT_YET_RUN`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.

## A.7.49H actual PASS — Guest-only offline MSVC and SDK install verified

**Grounded in the actual attached HOST PowerShell Direct transcript from the user.** The exact Host and Guest isolation preflight passed (VM ID pinned, zero NICs, original lab Off, baseline checkpoint unchanged). The layout files remained exactly 669 with manifest hash `162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642`; Guest LocalMachine\CA contained precisely the Microsoft Windows Code Signing PCA 2024 cert thumbprint `D30F05F637E605239C0070D1EA9860D434AC2A94`; installer ran once with `--noWeb --quiet --wait --norestart` and returned 0.

```text
A749H_HOST_PREFLIGHT_PASSED=True
A749H_GUEST_PREFLIGHT_PASSED=True
GuestBuild=26300
GuestFreeGiB_before=36.68
GuestPhysicalAdapterCount_before=0
CertificateThumbprint=D30F05F637E605239C0070D1EA9860D434AC2A94
LayoutFileCount=669
LayoutManifestSHA256=162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642
AdministratorToken=true
A749H_GUEST_OFFLINE_INSTALL_STARTED=True
A749H_INSTALL_EXIT_CODE=0
VisualStudioInstallPath=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools
CompilerPaths=[C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe]
SDKIncludeVersions=[10.0.26100.0]
SDKLibVersions=[10.0.26100.0]
GuestFreeGiB_after=30.13
GuestPhysicalAdapterCount_after=0
ToolchainVerified=true
A749H_GUEST_MSVC_AND_SDK_INSTALLED=True
A749H_OFFLINE_INSTALL_VERIFIED=True
A749H_ISOLATION_AND_ORIGINAL_VM_UNCHANGED=True
A749H_WFP_NOT_RUN=True
```

**A.7.49H PASS:** MSVC 14.44.35207 x64 compiler, Windows SDK 10.0.26100.0 Include & Lib installed inside Guest. No compiler/SDK installation on HOST. Original Lab, checkpoint, no-network invariants unchanged. No WFP writer compiled or executed. This supersedes historical A.7.49 initial failure and earlier 'not installed' notes.

**Next A.7.50:** Run a minimal stand-alone MSVC/SDK compiler smoke test entirely in the disposable Guest with no WFP sources or writes, by invoking `VsDevCmd.bat` or `vcvars64.bat` in a Guest `cmd.exe` process. Independently audit the repository build script. The existing `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` is **NOT SAFE/READY AS-WRITTEN** for the present stage: it assumes `cl.exe` is already on PATH (false for a normal PowerShell Direct session) and compiles the WFP writer path using `/DCNG_ENABLE_LAB_APPLY /c` but the source currently requires the additional `CNG_ACK_LAB_BUILD` macro and this stage forbids writer-path builds. Do not execute that script unmodified. Require an explicitly constrained read-only build variant with no opt-in WFP macros and no writer object, and preserve the host zero NIC/preflight before any Guest source execution.

State: `A749H_TOOLCHAIN_INSTALL_PASS=True`; `A750_COMPILER_SMOKE_NOT_YET_RUN`; `WFP_WRITER_NOT_APPROVED`; `PRODUCTION_NO_GO`.
