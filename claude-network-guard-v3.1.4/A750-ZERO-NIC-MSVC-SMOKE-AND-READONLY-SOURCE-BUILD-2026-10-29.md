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

## A.7.50 HOST live observation — compilation started, completion unobserved

The user pasted an actual HOST administrator PowerShell transcript executing the A750 smoke command:

```text
A750_HOST_PREFLIGHT_PASSED=True
A750_HOST_GIT_AVAILABLE=True
A750_HOST_GH_AVAILABLE=True
A750_GUEST_SMOKE_COMPILE_STARTED=True
```

**No subsequent compiler exit code, program output, PASS or failure is yet provided.** The host PowerShell is still blocked after `Start-Process` with `-Wait` in a PowerShell Direct Guest invocation. The smoke compile itself is simple Win32 `GetCurrentProcessId()` and is intended to be non-WFP and non-network. This is *IN PROGRESS / STALLED*, not PASS. The HOST Git and GitHub CLI executables are present, but authenticated repository access and clone path remain unverified.

**Safe immediate next:** Do not reexecute A750 smoke, restore the checkpoint, forcibly stop the VM, or terminate the first shell. Open a SECOND HOST administrator PowerShell, perform pinned original VM/zero-NIC read-only guard, and use a separate PowerShell Direct connection to read the exact `CNG-A750-Compiler-Smoke\build_stdout.txt`/`build_stderr.txt`, `smoke.exe`, `smoke.obj`, `build.cmd` sizes and timestamps, plus `cmd/cl/link` process names, PIDs and start times. This distinguishes a healthy long-running init from a blocked `Start-Process -Wait` tree or an actual compiler error. Only after real diagnostics can recovery be decided.

**Safety:** WFP writer has not run; no evidence of network modification or source build. `A750_COMPILER_SMOKE_STATUS=STARTED_NO_COMPLETION_EVIDENCE`.

## A.7.50D actual second-session diagnostics — smoke.exe built; original wait did not return

User ran SECOND HOST administrator PowerShell while the first HOST PowerShell remained blocked at `A750_GUEST_SMOKE_COMPILE_STARTED=True`. Second-session read-only HOST preflight passed with exact zero-NIC Guest ID and unchanged original VM/baseline. Actual output:

```text
A750D_HOST_GUARD_PASSED=True
GuestTime=2026-10-29T10:49:25
GuestPhysicalAdapterCount=0
StageDirectoryExists=true
build.cmd exists, 489 bytes, modified 2026-10-29 10:41:23
smoke.cpp exists, 135 bytes, modified 2026-10-29 10:41:23
smoke.obj exists, 1278 bytes, modified 2026-10-29 10:41:27
smoke.exe exists, 111104 bytes, modified 2026-10-29 10:41:27
build_stdout.txt exists, 11 bytes, content: smoke.cpp
build_stderr.txt exists, 0 bytes
CompilerProcesses=[] (cmd.exe, cl.exe, link.exe, mspdbsrv.exe none running)
A750D_NO_CHANGES_PERFORMED=True
```

**Interpretation:** the source was compiled and linked to a non-empty 111104-byte executable by 10:41:27, and none of the listed compiler processes were running eight minutes later. There are no stderr diagnostics. However the ORIGINAL PowerShell Direct `Start-Process -Wait` still has not emitted its exit code or program success marker as of the user's last update. This is NOT a PASS: exit code and smoke.exe runtime output are not yet verified. The remaining hang may be Start-Process process-tree or PowerShell Direct wait behavior; not proven.

**Next read-only A.7.50E:** In second HOST admin PowerShell perform exact host/Guest isolation preflight; use another PowerShell Direct invocation to check stored `smoke.cpp` content and its compiled `smoke.exe` SHA256, run ONLY the known trivial smoke.exe (no WFP or network APIs), verify stdout `A750_MSVC_SDK_SMOKE_OK` / exit code 0 and return host invariants. If second session passes, the first shell's stuck wait can be interrupted via Ctrl+C only after checking no live compiler processes. Avoid rerun/recreate the smoke stage. Do not run WFP/writer or modify network/VM. On failure, diagnose without deleting artifacts.

## A.7.50 safe build script remediation — avoid repeating smoke wait pattern

Based on the real second-session smoke evidence (non-empty exe + no active cmd/cl/link processes, yet first `Start-Process -Wait` never returned), the **prepared and still unexecuted** writer-free `wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1` was updated in commit `fb713f091b52b3529c09495d376a3a426495fa9f`. It now invokes its pinned Guest-local `build-readonly.cmd` directly with `& $env:ComSpec /D /C $cmd`, reads `$LASTEXITCODE`, and avoids `Start-Process -Wait`/process-tree wait. No WFP writer is built, macro enabled, or apply executed.

HOST `git.exe` and `gh.exe` availability both actually confirmed `True` during initial smoke preflight, but **private-repository CLI authentication** has NOT been verified. A.7.50E may read the existing smoke output/execute the exact trivial program with second Guest PowerShell Direct session; a HOST `gh api repos/KleeCat/claude-network-guard --jq .private` read-only query can test CLI access without exposing tokens. Once evidence returns, prepare pinned-source transfer into Guest.

## A.7.50E actual smoke PASS

Actual HOST PowerShell Direct readback (2026-10-29):

```text
A750E_HOST_GUARD_PASSED=True
SourceVerified=True
ExecutableBytes=111104
ExecutableSHA256=2AEC571D0EE6DB0E4F8AEE14A05371DC850CE56B69CAEA6F357542101619CB58
ProgramOutput=A750_MSVC_SDK_SMOKE_OK
ProgramExitCode=0
CompilerProcessCount=0
GuestPhysicalAdapterCount=0
A750E_MSVC_SDK_SMOKE_VERIFIED=True
A750E_GITHUB_CLI_PRIVATE_REPO_READ_OK=True
A750E_WFP_NOT_RUN=True
A750E_NETWORK_UNCHANGED=True
```

The C++ smoke compiler/linker/SDK runtime **passed**. Host `gh` has read access to the private source repository. Next step is preparing a narrowly scoped source transfer and no-writer build in Guest. A750 CNG source build is NOT RUN yet.

## A.7.50F actual PASS — hash-pinned source transfer + writer-free build and default dry-run

**Actual 2026-10-29 user HOST administrator PowerShell transcript.** This supersedes all earlier stage-planning and unverified-status statements above.

```text
A750F_HOST_GUARD_PASSED=True
A750F_HOST_VERIFIED=CNG-WfpLab.cpp
A750F_HOST_VERIFIED=CNG-LabProbe.cpp
A750F_HOST_VERIFIED=A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1
A750F_HOST_ALL_SOURCES_VERIFIED=True
A750F_GUEST_PREFLIGHT_PASSED=True
A750F_GUEST_SOURCE_HASHES_VERIFIED=True
A750F_READONLY_BUILD_STARTED=True
A750_GUEST_VM_IDENTITY_AND_ZERO_PHYSICAL_NIC_PASSED=True
A750_HOST_ZERO_HYPERV_NIC_VERIFICATION_REQUIRED_EXTERNALLY=True
A750_PINNED_READONLY_SOURCES_VERIFIED=True
A750_READONLY_COMPILE_STARTED=True
A750_COMPILER_EXIT_CODE=0
A750_NO_WFP_ENGINE_IMPORTS_IN_DEFAULT_BINARY=True
A750_DEFAULT_DRYRUN_PASSED=True
A750_PROBE_HELP_ONLY_PASSED=True
A750_READONLY_EXE_SHA256=0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A
A750_PROBE_EXE_SHA256=9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF
A750_GUEST_ZERO_PHYSICAL_NIC_AFTER=True
A750_NO_WFP_WRITER_COMPILED_OR_EXECUTED=True
A750_NO_WFP_FILTER_OPERATION=True
A750_READONLY_BUILD_AND_DRYRUN_COMPLETE=True
A750F_BUILD_EXIT_CODE=0
A750F_BUILD_READBACK_BEGIN
{
  "ReadOnlyExeSHA256": "0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A",
  "ProbeExeSHA256": "9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF",
  "WriterObjectAbsent": true,
  "GuestPhysicalAdapterCount": 0,
  "DefaultDryRunAndProbeHelpPassed": true
}
A750F_BUILD_READBACK_END
A750F_PINNED_READONLY_BUILD_VERIFIED=True
A750F_VM_ISOLATION_UNCHANGED=True
A750F_WFP_WRITER_NOT_BUILT_OR_RUN=True
A750F_WFP_NOT_RUN=True
A750F_PRODUCTION_NO_GO=True
```

**Actual conclusion:** GitHub API returned the three exact pinned git blobs, whose bytes matched pinned SHA-256; copied into Guest over PowerShell Direct and reverified. The Guest-only compiler exited `0`, compiled the **default / no WFP writer macro** version of `CNG-WfpLab.cpp` and loopback-only `CNG-LabProbe.cpp`, imported-symbol scan reported no WFP engine APIs, the default no-argument dry-run and Probe `--help` both passed, and a readback showed neither writer object nor physical NICs. HOST check reconfirmed the exact zero-NIC VM, baseline and original Off Lab. These are the only tests actually executed. Actual WFP filter behavior, networking enforcement, performance, reliability, rollback-on-application, and real Claude protection have NOT been tested, and production is still NO-GO.

Sources of compiled files: `claude-network-guard-v3.1.4/wfp_lab/CNG-WfpLab.cpp` Git blob `ce5b860d5c8a09ec6a0520bde1470d58c9bdf1ea`, raw SHA256 `144C57D9333EA2C119EAA193F8149FDD216132C4BC4DA0BFB66D052B54ABC8D6`; `CNG-LabProbe.cpp` Git blob `b485c889fa2495f855de82e615fd15d5b497304a`, SHA256 `96597FD3DC16DDB04777DD41C620041134A99527FF0FE4C6E4E5CA1A6B80E135`; builder git blob `bcf12cee4710dca9c1418cdbed07fa330c75fbf2`, SHA256 `5AAE5E45D6EEFB02B2FC24A89B0C99170ADA9C40891ABEBA85F795C9912760F8`.

**A.7.50 final state:** `COMPILER_SMOKE_PASS=True`; `PINNED_SOURCE_TRANSFER_PASS=True`; `READONLY_DEFAULT_BUILD_PASS=True`; `DEFAULT_DRYRUN_PASS=True`; `LOOPBACK_PROBE_HELP_ONLY_PASS=True`; `WFP_API_WRITER_NOT_BUILT_OR_RUN=True`; `PRODUCTION_NO_GO=True`.

**Next:** project can proceed with further strictly offline, read-only evidence audit/document consolidation without any host action. Any WFP filter-writing behavior or `--lab-apply` requires a separately explicit scope grant, not implied by this PASS. If a future Guest-only static inspection requires a new HOST PowerShell Direct command, prepare it only after completing all available repo-side work.

## Post-closure handoff (PREPARED ONLY, not a new PASS)

- [A.7.50G post-build static safety/approval audit](A750G-POSTBUILD-SAFETY-GATE-REVIEW-2026-10-29.md) confirms the default build has no WFP writer and explicitly flags the FIX11 old Probe hash mismatch; the manual WFP approval gate remains `NOT_GRANTED` (18 missing facts on static comparison).
- [A.7.50H proposed L1 loopback baseline](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md) documents exact five **Guest-local-only** TCP/UDP loopback expectations and an explicitly bounded cleanup design. Both Guest-only and HOST orchestration scripts were authored and SHA/blob pinned, but are **PREPARED / UNEXECUTED**. Execution would be a new local socket test stage beyond completed compile+dry-run and requires operator review/action; it is not permission to write WFP filters.
- The authoritative completed stage is still **A.7.50F PASS**; no additional HOST/GUEST test has been run by these documentation updates, no WFP action has been authorized, and production remains NO-GO.
