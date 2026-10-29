# A.7.50L — Independent synthetic non-target L1 loopback baseline

**2026-10-29 JST. USER AUTHORIZED THE SPECIFIC LOCAL-LOOPBACK L1 NON-TARGET TEST SCOPE. This plan and code are PREPARED / STATIC REVIEW ONLY — not yet executed on HOST or Guest. No WFP writer/`--lab-apply` authorization. PRODUCTION NO-GO.**

## 1. Scope authorized and exact non-authorizations

The user explicitly replied `允许` to the immediately preceding decision question: allow an **independent non-target synthetic test program** to run only `127.0.0.1` / `::1` L1 TCP/UDP loopback baseline tests in the **same new zero-NIC disposable Guest**. This is **not** a grant to compile or run the WFP writer branch, change WFP filters/BFE rules, connect any virtual NIC or vSwitch, alter firewall/proxy/host configuration, touch original `CNG-WFP-Lab`, or use real Claude/Clash/WSL. WFP A.7.32 `authorization.state=NOT_GRANTED`, production `NO-GO`.

## 2. Proven prerequisites from earlier actual HOST/Guest output

- New VM `CNG-A7-Disposable-Offline-20261028`, Hyper-V ID `4fd64c9b-5e10-401a-a834-d3996200e315`, zero Hyper-V NIC/Guest physical NIC, protected baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`, original `CNG-WFP-Lab` Off and checkpoint unchanged.
- A.7.49H native MSVC/Windows 11 SDK installed and compiled smoke PASS. A.7.50F actual original synthetic target Probe compiled with SHA256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` at Guest `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. It remains untouched.
- [A.7.50H actual target L1 loopback five cases PASS](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md), listener cleanup checked. [A.7.50I/I2 read-only ALE inventory plus final HOST/Guest postcheck PASS](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md).

## 3. Immutable prepared files (GitHub blob and raw UTF-8 bytes SHA256)

| Exact path under `wfp_lab/` | Git blob SHA-1 | SHA-256 |
|---|---|---|
| [`A750L-NonTargetLoopbackProbe.cpp`](wfp_lab/A750L-NonTargetLoopbackProbe.cpp) | `092426ca076a479e38ad2078cf36af1c927230bf` | `2E3E0842C01458AA22C24E230CE238CA5ABA75497F1286419EC897D0ABF31D76` |
| [`A750L-GUEST-NONTARGET-L1-LOOPBACK-ONLY.ps1`](wfp_lab/A750L-GUEST-NONTARGET-L1-LOOPBACK-ONLY.ps1) | `2ca211536869f8152aefe84269c5fa49c4b66a5b` | `3205C8A749D4187E8998903A1A0BFE2CD1D6150AB1CFEC72AD4756DF0CB7552B` |
| [`A750L-HOST-PINNED-NONTARGET-L1.ps1`](wfp_lab/A750L-HOST-PINNED-NONTARGET-L1.ps1) | `ee68617d881ead3561bd867b4facbef98cad6582` | `29A17ECC6CC2EB5E6BF1A5166EA7836AA09FFCF0224FD0B8646F97818668DCB9` |

These repository files were only **authored and statically compared**. Their hashes identify inputs for a later local execution; there is no Windows-generated non-target EXE hash or L1 result yet.

## 4. Safety review and test identity

- Source `A750L-NonTargetLoopbackProbe.cpp` is derived from the already compiled and tested `CNG-LabProbe.cpp` (original blob `b485c889fa2495f855de82e615fd15d5b497304a`). Static normalized-code comparison found its Winsock/UDP/TCP connection logic **byte-for-byte unchanged** after reversing only the planned program-name/output-tag differences. No WFP API call or DNS lookup; target addresses are **exact literal** `127.0.0.1` or `::1`, all other addresses rejected before Winsock startup.
- The independent compiled Guest executable is planned under `%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe`, distinct from the earlier `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. A different source and observable `CNG_NON_TARGET_PROGRAM=V1` / `CNG_NON_TARGET_RESULT=SUCCESS` tags prevent confusing target/non-target results. After build, require a different executable SHA-256 from the known original, no WFP imports, original target hash unchanged, and capture the new EXE hash as actual evidence. **This is independent path/binary evidence, not an actual WFP AppID blob comparison**.
- Microsoft documentation relates `FWPM_CONDITION_ALE_APP_ID` to a fully qualified app path via `FwpmGetAppIdFromFileName0` (https://learn.microsoft.com/en-us/windows/win32/fwp/populating-filter-conditions). A path-specific synthetic control is useful in a *future independently approved* app-specific filter test, but this L1 baseline **does not install or attribute filters**.
- Guest script embeds the same C# local-loopback-only echo server code previously passed in A.7.50H except the type name; static normalized class comparison PASS. The script initializes Guest-only MSVC with `VsDevCmd.bat`, clears both `CL` and `_CL_`, compiles the distinct C++ target locally, checks `dumpbin /imports` has no WFP symbols, then runs exactly 5 synthetic cases. No compiler, Guest or WFP action is performed on the HOST.
- Fixed five allowed cases: TCP4 `127.0.0.1:7898`, TCP4 `127.0.0.1:7899`, UDP4 `127.0.0.1:7898`, TCP6 `[::1]:7898`, UDP6 `[::1]:7898`. No external destination or real user traffic. Readiness blocks if any local listener already owns test ports. Each child Probe has a 7-second wait/kill and the five-case loop checks an overall 50-second deadline.
- All temporary test sockets/threads are closed in a `finally` block, and process/port release is tested **also on failed cases**. Native compiler stdout is captured, not returned as a stray PowerShell Direct success object; this prevents the earlier A.7.50I mixed-array StrictMode failure. Never use `Start-Process -Wait` in the Guest.
- Host script enforces exact VM ID/disk/checkpoint/original VM, no NIC/switch, DVD empty, and GitHub-authenticated pinned two-file fetch with both Git blob and SHA-256; stages two files via PowerShell Direct and validates Guest bytes before any build. After successful Guest case/readback, repeats HOST isolation guard. All steps stop on error, no automatic retry and no Guest stage deletion.

## 5. Expected actual-output marker set (not yet observed)

```text
A750L_HOST_PREFLIGHT_PASSED=True
A750L_HOST_TWO_SOURCES_VERIFIED=True
A750L_GUEST_PREFLIGHT_PASSED=True
A750L_GUEST_TWO_SOURCE_HASHES_VERIFIED=True
A750L_COMPILER_EXIT_CODE=0
A750L_DISTINCT_SOURCE_AND_EXE_PATHS_VERIFIED=True
A750L_NO_WFP_IMPORTS_IN_NON_TARGET_BINARY=True
A750L_CASE=TCP4-7898;EXIT=0;SUCCESS=True
A750L_CASE=TCP4-7899;EXIT=0;SUCCESS=True
A750L_CASE=UDP4-7898;EXIT=0;SUCCESS=True
A750L_CASE=TCP6-7898;EXIT=0;SUCCESS=True
A750L_CASE=UDP6-7898;EXIT=0;SUCCESS=True
A750L_TEST_SERVER_STOPPED=True
A750L_TEST_PORTS_STILL_BOUND=0
A750L_GUEST_SCRIPT_EXIT_CODE=0
A750L_NONTARGET_L1_BASELINE_5_OF_5_VERIFIED=True
A750L_NEW_AND_ORIGINAL_VM_ISOLATION_UNCHANGED=True
A750L_NO_WFP_WRITER_FILTER_OR_HOST_NETWORK_CHANGES=True
A750L_PRODUCTION_NO_GO=True
```

Only these markers from a **real user HOST PowerShell transcript** plus a successful postcheck will authorize changing the L1 status from NOT_RUN to PASS. If source hashes mismatch, compilation fails, remote session waits or test ports remain bound, stop and inspect existing artifacts; never blindly repeat the full launcher because the staging locations are single-use.

## 6. Limits and next boundary

Passing A.7.50L would establish only a separately compiled non-target synthetic executable can complete these **baseline** loopback connections on the zero-NIC Guest and that the test listeners cleanly stop. There are no dynamic experimental WFP filters in this plan: it cannot establish that a future selective filter will spare non-target apps during RuleActive, cannot provide recovered-case evidence, and cannot fill post-execution WFP approval fields. Any rule-writing experiment requires a separate, narrower decision and independent rollback/evidence plan.

**Current state:** `A750L_USER_L1_SCOPE_GRANTED=True`; `A750L_REPOSITORY_PREPARATION_COMPLETE=True`; `A750L_WINDOWS_EXECUTION_NOT_RUN=True`; `A750L_NEW_EXE_SHA256_NOT_YET_AVAILABLE=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
