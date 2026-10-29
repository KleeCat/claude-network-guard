# A.7.50I — Guest-only WFP ALE_AUTH_CONNECT V4/V6 read-only baseline inventory

**2026-10-29 JST. PREPARED / STATIC REVIEW ONLY. NOT COMPILED OR EXECUTED. WFP WRITER NOT APPROVED. PRODUCTION NO-GO.**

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
