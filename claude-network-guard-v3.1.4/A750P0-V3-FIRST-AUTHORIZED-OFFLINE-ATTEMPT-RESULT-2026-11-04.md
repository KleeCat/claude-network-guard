# First authorized V3 offline operation — 2026-11-04 JST

**Result: `UNVERIFIED_GUEST_OPERATION_STOPPED_VM_OFF`.** The user explicitly approved one fixed offline operation and conditional emergency-off of the designated disposable VM. The operation reached HOST/Guest preflight, but the Guest job did not complete normally and no Guest operation result was returned. The entry invoked the approved emergency-off branch. The final HOST guard confirmed the exact VM **Off with 0 network adapters**. There was no automatic restart, snapshot restore or runtime retry after emergency-off.

**Validated probe records: 0/30. Actual probe calls: unknown. Candidate started: unknown. Guest build result: unknown.** No filtering, dynamic-close, six-key recovery, attribution or production acceptance is claimed. Production remains `NO_GO`.

## Authorization and exact source binding

The user approved the [single-run review request](A750P0-V3-SINGLE-OFFLINE-RUNTIME-REVIEW-REQUEST-2026-11-04.md), then separately allowed resuming the exact Saved VM and, after a RAM allocation failure, continuing once memory had been released. These were explicit continuation messages. Neither grants an automatic new experiment after the operation failure.

- Run nonce: `8a761cfbbb384615b133fe3a82a6ccf9`.
- Exact VM: `CNG-A7-Disposable-Offline-20261028`, UUID `4fd64c9b-5e10-401a-a834-d3996200e315`.
- Validated code at approval: `7d7a552144723aee126b15693b22e827635f3fb8`, with CI #91 validated code at `fa0b30d2f961d362f7cedd90074ba3d0655f26a6` and documentation-only changes afterward.
- Candidate SHA-256: `B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA`, 76,874 bytes.
- Shared build manifest SHA-256: `8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79`.
- Canonical scope: `23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56`.
- Original blocked proposal index SHA-256: `7C1B2BA93B3B8A1F684782CD625986148947D28F16EFE48318F488E7ECD39456`.
- Approved activated index SHA-256: `3A83E46B596FEE6351D5D7935170A3D75D2E7501EB9479E3C2CEDE6BE0623C58`.

A separate read-only review confirmed exactly 21 payload files plus the index, no extra files, and only the three reviewed changes: HOST/GUEST runtime gates and HOST emergency-off gate. The activation helper copy changed one authorization literal; the repository helper and proposal copies stayed closed. Original proposals remain historical records, not claims that the user never approved this operation.

## Observed timeline

All times below are 2026-11-04 JST. Guest timestamps were recorded in UTC and China Standard Time; the timeline uses the corresponding JST instants.

| Time | Observed event |
| --- | --- |
| 12:15:35–12:15:37 | Initial entry stopped at HOST preflight because the VM was Saved. It did not reach Guest credentials, build or candidate execution. All other HOST isolation facts matched. |
| 12:17:35–12:17:38 | After the user's explicit resume instruction, Hyper-V could not allocate 4096 MB RAM and returned `0x800705AA`; VM remained Saved. |
| 12:19:16 | After the user released memory and explicitly continued, available physical RAM was 5,824,944 KiB. |
| 12:19:26 | Exact VM resumed from Saved to Running. |
| 12:19:28 | HOST guard passed: correct UUID, zero VM network adapters, expected AVHDX, empty DVD, original checkpoints and original VM Off. |
| 12:19:40 | Guest guard passed: `DESKTOP-PKUS0NG`, build 26300, zero physical NICs, China Standard Time and both existing Probe hashes matched. |
| 12:19:48 | HOST recorded `A750P0_V3_GUEST_OPERATION_JOB_FAILED`, unverified containment and unverified precise-parent rescue. Emergency-off was invoked; final HOST guard confirmed the designated VM Off, zero adapters, expected disk/checkpoints and original VM Off. |
| 12:23:13–12:23:18 | Read-only extraction from the powered-off Guest disk found no surviving files in this nonce's Run/Package paths. It copied no text. Owned access path and read-only VHD mount were removed successfully; VM stayed Off. |

The original disk and baseline checkpoint were not restored or deleted. Unrelated processes were not terminated. HOST/VM network configuration, audit and event-collection options were not changed.

## What the result proves and leaves unknown

The HOST result contains:

```text
PrimaryError = A750P0_V3_GUEST_OPERATION_JOB_FAILED
TimedOut = false
RescueRequired = true
Rescue = null
EmergencyVmOff = true
GuestResult = null
GuestAfter = null
TextEvidenceExported = false
HostAfter.State = Off
HostAfter.VmAdapters = 0
RuntimeAttributionProved = false
ProductionAuthorized = false
AutomaticRetry = false
```

Its independent cleanup errors are:

```text
GUEST_PROCESS_OR_BUILD_SUBTREE_CONTAINMENT_UNVERIFIED
EXACT_PARENT_RESCUE: A750P0_V3_INDEPENDENT_RESCUE_UNVERIFIED
```

The approved HOST code uses the same `...JOB_FAILED` label for every Guest job state other than `Completed`. It did not preserve the actual State, `JobStateInfo.Reason` or child-job errors before removing the job. Therefore this evidence does **not** establish that the underlying State was literally `Failed`, nor establish the root cause. `TimedOut=false` only means the HOST timeout branch was not taken.

No candidate exit code, build result, PID/creation identity, raw Probe rows, numeric filter IDs, committed readback, close completion or fresh six-key absence was returned. The offline stdout verifier could not run against an actual transcript because none was available.

The absent offline directories do not prove non-execution. Emergency-off can lose unflushed data, but there is insufficient evidence to attribute these missing files to that cause. The activation receipt's `runtime_executed=false` describes source-package staging, and the resume receipt's zero-attempt field describes the moment before continuation; neither is a final claim that Writer did not run.

Emergency-off is containment. It is not independent proof of candidate Job emptiness, successful dynamic WFP close or six absent keys while the Guest was running.

## Retained local evidence

Raw local records are retained and were reviewed before writing this sanitized summary. They are not uploaded with this document.

| Record | Bytes | SHA-256 |
| --- | --- | --- |
| HOST `host-result.json` | 2,529 | `636876333EA3C699BE3651A9D37A29583A496DD51E8956FFA9736ACE5BC166A3` |
| HOST `approval-receipt.json` | 1,169 | `1FBC2D7971385D17D10B9FD1D52E92CE8DDFFD049F7E7AD748E88B113431FD9A` |
| `offline-evidence-result.json` | 992 | `854A3DFCB8D85F00106681A054343F938451E2DDB043FE060A7E12E1BC48ABFA` |

Operation, activation, resume, resource-failure and read-only extraction records are under `C:\CDKTemp\CNG-V3-Operation-8a761cfbbb384615b133fe3a82a6ccf9`.

HOST-owned approval/result records are under `D:\VSBT22\CNG-A750P0-V3-Runtime-8a761cfbbb384615b133fe3a82a6ccf9`.

The read-only extraction observed the exact Off VM and exact AVHDX, required an unattached VHD, mounted it with `ReadOnly` and `NoDriveLetter`, verified the disk's read-only flag and only looked at the nonce-owned paths. Its final `FinalVhdAttached=false` and empty error array confirm owned mount cleanup. It did not restart or run the Guest.

## Follow-up within source preparation

The missing remote-job detail is a confirmed diagnostic defect in the approved entry. The follow-up source change preserves bounded job state, reason and child-error text before Stop/Remove, with persistence failures separate from the first operation error. It leaves runtime/rescue gates and execution behavior unchanged and is validated using constructed jobs; it does not recover this attempt's lost error details.

Any new proposal package after that script change has a new index identity. The approved package above is retained unchanged as the historical attempted input. A future Guest experiment requires a fresh explicit decision; this failed operation does not authorize a retry. No new Guest execution is performed for the diagnostic fix.

## Diagnostic repair validation

[CI #92](https://github.com/KleeCat/claude-network-guard/actions/runs/41767366578) passed **all five jobs** on `bf4c66982f0e083591e71647dca82b312618fad9`:

- Ubuntu: 353 + 121 = **474 Python checks** and repository/source guards passed.
- Windows PowerShell 5.1 and PowerShell 7: **13 new fabricated-job/AST diagnostic checks each**, existing HOST closed-gate checks, 40 Guest constructed cases and 6 filesystem package cases each passed. No runtime entry body or VM was accessed by those checks.
- Existing Windows Python groups of 62 and 86 passed without skips; default-read-only compilation and observer import/manifest checks passed.
- **728 fabricated C++ cases** and **13 separate WFP-free real Windows process scenarios** passed. These native process scenarios are distinct from the new 13 pure HOST diagnostic cases; Python drivers overlap C++ cases.
- Previously approved complete Writer object compilation and separate link/PE/import inspection passed. Owned temporary copy/object/executable trees were deleted; CI did not execute a Writer.

The new **blocked** proposal index SHA-256 is `2812E3ACD15842D750CF28CE5763FDA59ABED64265DCCA7061170B3EA1D10D06`, reproduced identically by Windows CI and local generation. It contains the diagnostic fix and is not the historical approved package. Its scope and 17 C++ inputs remain unchanged; all repository runtime/activation/emergency gates remain closed. A future operation using it is not authorized by this result.

The final local read-only state check after code validation again confirmed the exact VM Off, zero adapters, original disk/checkpoint identities and original VM Off, with the VHD not attached. No new Guest session or execution was started for this confirmation.
