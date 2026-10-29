# A.7.48 — Verified VS 2022 Build Tools layout transfer to zero-NIC disposable Guest

**2026-10-29 JST; ACTUAL TRANSFER PASS; WFP NOT RUN; production NO-GO.**

## Actual source evidence

HOST layout: `D:\VSBT22\layout`, 669 files, 2.3 GiB. Microsoft Authenticode valid; `vs_buildtools.exe` SHA-256 `4AAD1082E180F558598C346EB105B465B4908148CB9F7F0511AA1105620E0C30`. User actually ran `--layout "D:\VSBT22\layout" --verify --wait` and received `A747D_VERIFY_EXIT_CODE=0`, `A747D_LAYOUT_VERIFIED=True`. Microsoft Layout Tool log: `Verification completed. No problem was found.` Guest Windows 11 Pro build 26300, C: 39.02GiB free; host D: ~340.92GiB free.

## Transfer boundary and gates

- Exact HOST Hyper-V VM GUID `4fd64c9b-5e10-401a-a834-d3996200e315`, name `CNG-A7-Disposable-Offline-20261028`, state Running, zero NICs, restored active differencing disk `_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx`, empty DVD.
- Exactly one restored baseline Standard checkpoint `A7-Clean-Win11-Offline-Baseline` UUID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`; original `CNG-WFP-Lab` Off, sole `Before-WFP-Lab` checkpoint UUID `ab477f2d-9128-49e1-925b-4986a78e5d5b`, no connected switch.
- HOST source bootstrapper signature/hash and source file inventory must be re-read before copying; Guest OS/build, zero physical NICs and free space checked via PowerShell Direct.
- Copy only verified layout bytes through `New-PSSession -VMId` and `Copy-Item -ToSession`; no Guest NIC/vSwitch, no source or HOST software installation, no WFP API or filter use. Guest destination is a new uniquely scoped `CNG-A748-VSBT22` directory beneath the Guest credential's LocalAppData. Refuse if destination exists; never overwrite unexpected contents.
- After copying, compute a deterministic SHA-256 file manifest from relative names, lengths and each individual file SHA-256 on both HOST and Guest; compare file counts, total bytes and manifest digest. Copy completion alone is not PASS. On failure leave partial files untouched, perform read-only diagnostics, do not rerun full transfer blindly.

## Following stage (not executed)

Guest-only offline setup from the verified copy with `--noWeb`, exact Workload.VCTools, VC.Tools.x86.x64 and Windows11SDK.26100 components and English locale. Check C: free space, elevation, signed installer, exit code, MSVC and SDK detection before claiming installation; do not modify HOST, BitLocker, original VM, network or WFP.

Microsoft reference: https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct ; https://learn.microsoft.com/en-us/visualstudio/install/create-an-offline-installation-of-visual-studio .

## Actual HOST result — Guest layout transferred and per-file hash verified (2026-10-29 JST)

User actually executed the UUID-pinned HOST administrator PowerShell script. The source was read back as exactly 669 files. Via PowerShell Direct, it copied the layout to Guest user profile and computed SHA-256 of each file on each side, then compared the deterministic manifest digest:

```text
A748_HOST_PREFLIGHT_PASSED=True
A748_SOURCE_FILES=669
A748_SOURCE_MANIFEST_SHA256=162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642
A748_GUEST_DESTINATION=C:\Users\Kleecat\AppData\Local\CNG-A748-VSBT22
A748_COPY_STARTED=True
A748_COPY_RETURNED=True
A748_GUEST_FILES=669
A748_GUEST_MANIFEST_SHA256=162FE5EC1FB8C9FEC1B1F7605D4F9CE303DB4703BE168FDE6981A1DF74771642
A748_GUEST_LAYOUT_VERIFIED=True
A748_HOST_AND_GUEST_NETWORK_ADAPTERS=0
A748_BASELINE_CHECKPOINT_UNCHANGED=True
A748_ORIGINAL_LAB_UNCHANGED=True
A748_NO_INSTALL_PERFORMED=True
A748_WFP_NOT_RUN=True
```

**A.7.48 PASS:** all 669 files transferred intact, source/Guest SHA-256 manifests identical. Guest destination is exactly `C:\Users\Kleecat\AppData\Local\CNG-A748-VSBT22`. User provided no Guest installer output: **toolchain not yet installed**. Guest remains Running, zero NIC, and one baseline checkpoint; original `CNG-WFP-Lab` remains Off/unchanged.

Next A.7.49: before install, check Guest elevated PowerShell Direct token, layout bootstraper Microsoft signature and matching hash, Guest free space, zero NIC, exact VM UUID/active AVHDX/checkpoint ID and old Lab. With strong preflight satisfied, install Guest-only from existing layout using `--noWeb` with exact component IDs and `--addProductLang en-US`, without enabling network. Verify exit code/VSWhere compiler/SDK; NEVER run WFP writer or `--lab-apply`. Any error or pending reboot requires read-only status inventory, not blind rerun.
