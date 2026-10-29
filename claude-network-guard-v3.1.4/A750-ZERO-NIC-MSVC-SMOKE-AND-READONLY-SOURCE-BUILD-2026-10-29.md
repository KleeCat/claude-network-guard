# A.7.50 — Compiler smoke and strict read-only CNG source build in zero-NIC Guest

**2026-10-29 JST; PREPARED ONLY, NOT EXECUTED. WFP WRITER NOT APPROVED. PRODUCTION NO-GO.**

## Grounded prerequisite evidence

A.7.49H actual HOST PowerShell Direct outcome: `A749H_INSTALL_EXIT_CODE=0`; `A749H_GUEST_MSVC_AND_SDK_INSTALLED=True`; compiler `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe`; Windows SDK Include and Lib `10.0.26100.0`; Guest Build `26300`, Guest free space `30.13GiB`, zero physical NIC and zero Hyper-V virtual NIC; only clean baseline checkpoint unchanged and original `CNG-WFP-Lab` remains Off/unchanged. Certificate workaround `Microsoft Windows Code Signing PCA 2024` imported into Guest **Intermediate CA** only; HOST certs untouched.

## Safety decision for build

Existing `wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` must not be executed as written: assumes `cl.exe` is directly on PATH and compiles the lab WFP-writer branch to `.obj` using `/DCNG_ENABLE_LAB_APPLY /c`, which current C++ also guards by requiring `/DCNG_ACK_LAB_BUILD`. This stage prohibits even compiling the unapproved write branch; this old script is retained as a historical artifact, not an approved current command.

Added `wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1` (GitHub commit `bbd613229610e2ed9164db81b56f7dc5a6fbb3cc`) which pins canonical UTF-8/LF source hashes, checks precise Guest OS / BIOS identity / computer name and zero physical NIC, initializes Guest-only `VsDevCmd.bat` x64 environment, clears CL/_CL_ macro injection, compiles *only* default `CNG-WfpLab.cpp` (compile-time WFP write path removed) and loopback-only `CNG-LabProbe.cpp`, checks compiled import list for WFP engine symbols, executes only no-argument default dry-run and probe `--help`, then prints SHA-256 and zero-NIC. **No WFP writer object, no --lab-apply, no actual WFP intercept tests.** This new script is STATIC REVIEW ONLY; there is no actual Windows Guest compilation evidence yet.

Pin of canonical source (UTF-8, normalize CRLF to LF; stripped UTF-8 BOM if present):

```text
wfp_lab/CNG-WfpLab.cpp SHA-256: 144C57D9333EA2C119EAA193F8149FDD216132C4BC4DA0BFB66D052B54ABC8D6
wfp_lab/CNG-LabProbe.cpp SHA-256: 96597FD3DC16DDB04777DD41C620041134A99527FF0FE4C6E4E5CA1A6B80E135
```

## Next host-intervention boundary

1. Run one HOST-pinned Hyper-V identity/Guest-zero-NIC preflight and a **Guest-only compiler smoke test** using a minimal Windows SDK C++ console program with no WFP and no networking; stage only under Guest `%LOCALAPPDATA%\CNG-A750-Smoke`, never install or compile anything on HOST. The smoke checks `VsDevCmd`/`cl.exe`/linker/SDK integration and executes harmless probe.
2. In same HOST step report whether `git.exe` and `gh.exe` exist, and any known private-repository clone path. No authenticated GitHub CLI state or clone path was established in past evidence. Do not guess.
3. Once smoke passes and source-provisioning path is known, obtain pinned repository sources on HOST (no unauthenticated private repo fallback), transfer to Guest via PowerShell Direct with hashes, then run the new writer-free script. Never run the deprecated builder.
4. All stages retain and re-check exact Guest UUID `4fd64c9b-5e10-401a-a834-d3996200e315`, active `.avhdx` suffix `_842B8615-6AFA-4820-B9CE-032C39EDB1D1`, baseline checkpoint UUID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`, original `CNG-WFP-Lab` Off, original checkpoint UUID `ab477f2d-9128-49e1-925b-4986a78e5d5b`, and zero network adapters. Do not touch root certificates, HOST networking, real Claude/Clash/WSL, or WFP.

**Current state:** `A749H_INSTALL_PASS`; `A750_SAFE_SCRIPT_PREPARED_ONLY`; `A750_GUEST_SMOKE_NOT_RUN`; `A750_SOURCE_TRANSFER_NOT_RUN`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.
