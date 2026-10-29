# A.7.48 — Verified VS 2022 Build Tools layout transfer to zero-NIC disposable Guest

**2026-10-29 JST; PREPARED ONLY / NOT EXECUTED. WFP NOT RUN; production NO-GO.**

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
