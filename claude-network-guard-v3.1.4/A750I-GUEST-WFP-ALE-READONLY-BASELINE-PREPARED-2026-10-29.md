# A.7.50I — Guest-only WFP ALE_AUTH_CONNECT V4/V6 read-only baseline inventory

**2026-10-29 JST VERIFIED: A.7.50I Guest-only ALE read-only enumeration PASS, followed by separate A.7.50I2 existing-artifact and HOST/Guest isolation postcheck PASS. The original launcher did fail its final object-shape check; A.7.50I2 closed the missing isolation/artifact readback without rerunning enumeration. WFP WRITER NOT APPROVED; PRODUCTION NO-GO.** Earlier PREPARED and POSTCHECK-PENDING sections preserved as historical events.

## Grounded prior evidence

- A.7.49H: MSVC 14.44.35207 + Windows SDK 10.0.26100.0 actually installed in exact zero-NIC disposable Guest.
- A.7.50E/F: plain compiler smoke and hash-pinned default WFP-disabled CNG build/dry-run actually PASS. Tested read-only EXE SHA256 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`; local Probe SHA256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`.
- [A.7.50H](A750H-LOOPBACK-ONLY-L1-BASELINE-SCOPE-PREPARED-2026-10-29.md): the user actually ran all five fixed local-only loopback cases, 5/5 PASS, Guest NICs=0, synthetic listener cleanup confirmed (`A750H_TEST_SERVER_STOPPED=True`, `A750H_TEST_PORTS_STILL_BOUND=0`) and original VM/checkpoint unchanged. This is **L1 traffic baseline only**, NOT WFP filter effectiveness.

## Purpose and strict scope

Prepare a single **read-only** snapshot of the currently readable WFP filter counts at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6` inside the same new disconnected Guest. This is a background *policy inventory* before any filter-writer request, not a filter application/rollback test. **No** filter additions/deletions, transactions, engine option changes, netevents/capture, network probes, adapters, switches, firewall changes or real Claude/Clash/WSL.

The C++ source calls only `FwpmEngineOpen0`, `FwpmFilterCreateEnumHandle0`, `FwpmFilterEnum0`, `FwpmFreeMemory0`, `FwpmFilterDestroyEnumHandle0`, and `FwpmEngineClose0`. The corresponding Guest build script will check that the compiled binary has **exactly** those six `Fwpm*` imports before execution; unexpected WFP imports abort. Two selected ALE layers, bounded pagination (128 pages x 128 entries) and one read-only enumeration snapshot per layer. Per-layer output reports only total readable filters, BLOCK, PERMIT, and OTHER action counts. It does not export Filter IDs, GUIDs, AppIDs, executable paths, addresses, payloads, or personal metadata.

Microsoft API documentation: [`FWPM_FILTER_ENUM_TEMPLATE0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter_enum_template0), [`FwpmFilterEnum0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterenum0), [`FwpmFilterCreateEnumHandle0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltercreateenumhandle0), and [WFP access control](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control). The functions require enumeration/read permission, **not** filter-add permission. Enumeration returns an accessible subset at the time of handle creation, not a permanent global state assertion.

## Pinned, prepared artifacts

| GitHub path | Git blob SHA-1 | File SHA-256 |
|---|---|---|
| [`wfp_lab/A750I-WFP-ALE-READONLY-INVENTORY.cpp`](wfp_lab/A750I-WFP-ALE-READONLY-INVENTORY.cpp) | `58a9a171dfae8ce46d918bf895d00947f4f1e3c4` | `1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B` |
| [`wfp_lab/A750I-HOST-PINNED-WFP-READONLY-INVENTORY.ps1`](wfp_lab/A750I-HOST-PINNED-WFP-READONLY-INVENTORY.ps1) | `65145fecde87700babb6b9ea3d9ffb4972848c82` | `2D2115680E2495B7398982D2F70CB22E01C1A6193D2FD56408E9BF3D50FB4720` |

HOST runner requires exact Guest UUID `4fd64c9b-5e10-401a-a834-d3996200e315`, disk differencing AVHDX path, zero NIC, one clean baseline checkpoint ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` and name, original `CNG-WFP-Lab` Off with original checkpoint ID `ab477f2d-9128-49e1-925b-4986a78e5d5b`. Host uses authenticated `gh` only to retrieve the **one exact pinned** C++ source; verifies Git blob and SHA-256; transfers bytes using PowerShell Direct to new Guest only. Guest verifies Win11 Build 26300, VM identity, zero physical NICs, administrator token, MSVC/SDK presence, copied source SHA-256, and Guest-only scratch directory nonexistence. It clears `CL` and `_CL_`, initializes Guest `VsDevCmd.bat`, compiles without any WFP-write macros, checks dumpbin WFP import allowlist, executes the count-only binary with a 15-second process deadline, and rechecks Guest zero physical NICs plus HOST VM isolation. No rerun on errors.

## What the output would mean, and not mean

Expected per-layer format (illustrative placeholders, **NOT observed counts**):

```text
A750I_ALE_AUTH_CONNECT_V4_READABLE=<N>;BLOCK=<B>;PERMIT=<P>;OTHER=<O>
A750I_ALE_AUTH_CONNECT_V6_READABLE=<N>;BLOCK=<B>;PERMIT=<P>;OTHER=<O>
A750I_READONLY_WFP_ENUM_COMPLETE=True
```

Counts are a limited read-only **policy snapshot**. A success would NOT establish which filter won WFP arbitration, a classify/drop event, actual blocking, or any proxy egress behavior. Because the API only returns filters accessible to the caller and Windows policies may change independently, this is not a comprehensive or immutable BFE state hash. **Do not fill in the missing A.7.32 baseline/recovery WFP hashes or active-filter evidence from these counts.**

## Intervention and approval boundary

**Nothing A.7.50I has run yet.** Next stage, if executed by the operator from HOST administrator PowerShell, will only create the new Host/Guest scratch files, compile a read-only WFP API enumerator in Guest, and run a read-only count query. No direct Guest network access is needed. If the compiler, WFP API read permissions, process timeout, import allowlist, or VM state fail, stop and inspect; do not blindly rerun or alter firewall/BFE settings.

Current `a732_wfp_guest_approval_manifest.json` remains `authorization.state=NOT_GRANTED`. Any WFP writer / `--lab-apply` requires separate exact-scope user authorization and independent rollback/evidence review. **A.7.50I readiness is NOT authorization for WFP mutation.**

**State:** `A750H_L1_LOOPBACK_PASS=True`; `A750I_STATIC_SOURCE_PREPARED=True`; `A750I_NATIVE_BUILD_NOT_RUN=True`; `A750I_ENUM_NOT_RUN=True`; `WFP_WRITER_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.

## A.7.50I actual Guest enumeration PASS, final HOST postcheck blocked by result-shape error

**Actual user HOST administrator Windows PowerShell transcript, 2026-10-29 JST. This section supersedes the earlier `NOT RUN` preparation banner and sections; final HOST postcheck was NOT completed by the original script.**

```text
A750I_VERIFIED_HOST_LAUNCHER=True
A750I_HOST_PREFLIGHT_PASSED=True
A750I_HOST_PINNED_READONLY_SOURCE_VERIFIED=True
A750I_GUEST_PREFLIGHT_PASSED=True
A750I_GUEST_SOURCE_SHA256_VERIFIED=True
A750I_GUEST_READONLY_COMPILATION_STARTED=True
A750I_COMPILE_EXIT_CODE=0
A750I_ONLY_SIX_WFP_READONLY_IMPORTS_VERIFIED=True
A750I_ENUM_EXIT_CODE=0
A750I_ALE_AUTH_CONNECT_V4_READABLE=50;BLOCK=8;PERMIT=40;OTHER=2
A750I_ALE_AUTH_CONNECT_V6_READABLE=74;BLOCK=8;PERMIT=64;OTHER=2
A750I_GUEST_READONLY_RESULT_BEGIN
[
  {"value":"A750I-WFP-ALE-READONLY-INVENTORY.cpp","PSComputerName":"CNG-A7-Disposable-Offline-20261028"},
  {"CompilerExitCode":0,"EnumExitCode":0,"ReadOnlyExeSHA256":"2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE","LayerCountSummaries":["A750I_ALE_AUTH_CONNECT_V4_READABLE=50;BLOCK=8;PERMIT=40;OTHER=2","A750I_ALE_AUTH_CONNECT_V6_READABLE=74;BLOCK=8;PERMIT=64;OTHER=2"],"GuestPhysicalNICs":0,"WfpWriteApiImportsAbsent":true,"NoWfpWriterOrNetworkProbeExecuted":true}
]
A750I_GUEST_READONLY_RESULT_END
在此对象上找不到属性“CompilerExitCode”。 PropertyNotFoundStrict at host launcher line 208.
A750I_ABORT_READONLY_STAGE_FAILED_NO_AUTO_RETRY
```

**Meaning:** Both Guest native compilation and the read-only `FwpmFilterEnum0` enumeration returned 0. The import allowlist checked the six enumerator/engine lifetime WFP APIs and found no WFP writer imports. The per-layer readable filter counts are V4=50 (BLOCK 8, PERMIT 40, OTHER 2), V6=74 (BLOCK 8, PERMIT 64, OTHER 2), total=124 (BLOCK 16, PERMIT 104, OTHER 4) **at the time of enumeration and with the then-current caller's read permissions**. The Guest zero physical NIC was checked and reported during enumeration. This is a policy inventory and does not prove filter attribution, rule matching, denied connections, direct-leak prevention, or unchanged global WFP state.

**Actual host PowerShell failure:** Guest script returned two success-stream objects: a compiler stdout string (`A750I-WFP-ALE-READONLY-INVENTORY.cpp`) and the expected PSCustomObject with actual count summaries. HOST `$result` therefore became an array. In `Set-StrictMode -Version Latest`, `$result.CompilerExitCode` on the mixed array raised `PropertyNotFoundStrict`. This prevented `Assert-A750IHostGuard` and the final `A750I_READONLY_GUEST_WFP_ALE_INVENTORY_VERIFIED` marker; **do not count full end-to-end gate as passed**.

**Remediation committed to repository (not rerun):** `wfp_lab/A750I-HOST-PINNED-WFP-READONLY-INVENTORY.ps1` now captures native compiler stdout *locally* and defensively selects exactly one structured Guest result object before property access. It does not change the scope or add any WFP writes. The original HOST/Guest A750I staging folders already exist, so **do not rerun either the original or patched full install/compile/enumerate script**. Instead perform a separate **read-only A750I2 postcheck** on existing source hash, executable hash, six WFP imports, exact VM NICs, disk and both checkpoint/VM guards. This must not reexecute the native enumerator.

**State:** `A750I_GUEST_ENUM_SUCCESS=True`; `A750I_READABLE_COUNTS_CAPTURED=True`; `A750I_HOST_FINAL_POSTCHECK_PENDING=True`; `A7_01_WFP_WRITER_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.

## A.7.50I2 read-only completion plan — separately prepared, NOT RUN

The A.7.50I HOST launcher returned before the final isolation guard due to mixed Guest stdout and structured-result objects. To preserve the successful Guest evidence and avoid any rerun, [`wfp_lab/A750I2-HOST-READONLY-POSTCHECK-EXISTING-ARTIFACTS.ps1`](wfp_lab/A750I2-HOST-READONLY-POSTCHECK-EXISTING-ARTIFACTS.ps1) was separately prepared and statically checked. Pinned GitHub blob `96038bebe325846334893861d1b449c2ce64779c` and file SHA256 `710900A3D76DE04E470DBC9381ED29A9D14112F1ADAA6C798CC7813E300847B6`.

This A.7.50I2 script **does not invoke the enumerator again, compile, execute the generated EXE or make WFP changes**. In HOST PowerShell it verifies exact VM UUID, 0 VM NICs, active differencing disk path, sole baseline checkpoint ID/name, DVD empty, original `CNG-WFP-Lab` Off and original checkpoint ID. In a fresh PowerShell Direct Guest session it read-only checks exact computer/model/build, 0 physical adapters, existing `A750I-WFP-ALE-READONLY-INVENTORY.cpp` SHA256 `1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B`, existing EXE SHA256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`, `imports.txt` only six allowed WFP enumerator/engine lifetime functions, no writer compile flags in `build-readonly.cmd`, and no enumerator process alive. Then it re-verifies HOST original isolation. This can close the **postcheck gap**, but cannot retroactively provide an independent filter state pre/post snapshot.

**Crucial:** Do NOT rerun the original A.7.50I script. Its Host stage `D:\VSBT22\A750I-WFP-ReadOnly` and Guest `%LOCALAPPDATA%\CNG-A750I-WFP-ReadOnly` already exist. The original launcher Git blob `65145fecde87700babb6b9ea3d9ffb4972848c82` is the one that actually ran. The fixed A.7.50I launcher is now Git blob `85df06495ab179ec09fbce9149b8b66c06675ada`, but that fix is **repo-only and not run**. Running the full patched launcher would collide with preexisting artifacts. The A.7.50I2 script is a separate idempotent read-only inspection of those existing artifacts.

**Current stage status:** `A750I2_STATIC_PREPARED_ONLY=True`; `A750I2_POSTCHECK_NOT_YET_EXECUTED=True`; `A750I_NATIVE_ENUM_SUCCESS_TRUE`; `A750I_FULL_HOST_GATE_PENDING=True`; `PRODUCTION_NO_GO=True`.

## A.7.50I2 ACTUAL PASS — end-to-end isolation and artifact postcheck

**Actual HOST Windows PowerShell / PowerShell Direct transcript received 2026-10-29 (JST).** This section supersedes earlier `POSTCHECK_PENDING` / `NOT_RUN` notes and documents the recovery of the original launcher result-shape failure.

```text
A750I2_VERIFIED_LAUNCHER=True
A750I2_HOST_INITIAL_GUARD_PASSED=True
A750I2_GUEST_EXISTING_ARTIFACTS_READBACK_BEGIN
{
  "GuestBuild": "26300",
  "GuestComputerName": "DESKTOP-PKUS0NG",
  "SourceSHA256": "1167E295A2731DDA7FF7419148571B94E6E2F249511829161F26EE8785ABB57B",
  "ReadOnlyExeSHA256": "2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE",
  "ReadOnlyExecutableBytes": 284160,
  "ExactlySixAllowedWfpImports": true,
  "WriterBuildFlagsAbsent": true,
  "EnumeratingProcessCount": 0,
  "GuestPhysicalNICs": 0,
  "AlreadyExecutedReadOnlyInventoryWasNotRerun": true
}
A750I2_GUEST_EXISTING_ARTIFACTS_READBACK_END
A750I2_FINAL_HOST_AND_GUEST_ISOLATION_VERIFIED=True
A750I2_EXISTING_READONLY_BUILD_ARTIFACTS_VERIFIED=True
A750I2_ENUMERATOR_NOT_REEXECUTED=True
A750I2_WFP_FILTERS_NOT_MODIFIED_BY_THIS_POSTCHECK=True
A750I2_WFP_WRITER_NOT_RUN=True
A750I2_PRODUCTION_NO_GO=True
```

**Closure interpretation:** The known Guest `A750I-WFP-READONLY.exe` (284,160 bytes; SHA256 `2E66ED1522CDEB3D51932E6F9A06CFAD322CC5E2111C6B50962028FBA34E43DE`) and source were independently SHA-256-verified, its existing `dumpbin` imports contained exactly six read-only WFP enumeration / engine-lifetime symbols, and its build arguments contained no writer activation macros. The enumeration process was absent, and the Guest physical NIC count remained zero. The new HOST guard checked VM UUID/name, active differencing `.avhdx`, zero attached virtual NICs, DVD empty, one pinned clean baseline checkpoint, and original `CNG-WFP-Lab` Off with original checkpoint unchanged. The Guest was not restored and the enumerator was NOT run a second time.

**Final A.7.50I read-only snapshot counts from actual earlier A.7.50I execution:** `ALE_AUTH_CONNECT_V4_READABLE=50;BLOCK=8;PERMIT=40;OTHER=2` and `ALE_AUTH_CONNECT_V6_READABLE=74;BLOCK=8;PERMIT=64;OTHER=2`, total 124 readable entries across these two layers. The values describe *accessible per-layer action counts at a point in time*. They do not provide a before/after global WFP state hash, prove no third-party state changes, attribute WFP drop events, identify an app-specific filter, establish future effectiveness, or authorize WFP writer execution.

**Final state:** `A750I_NATIVE_WFP_READONLY_ENUM_PASS=True`; `A750I2_HOST_GUEST_POSTCHECK_PASS=True`; `A750I_SINGLE_ENUM_NOT_RERUN=True`; `A750H_L1_BASELINE_PASS=True`; `A7_01_WFP_WRITER_AUTHORIZATION=NOT_GRANTED`; `PRODUCTION_NO_GO=True`.
