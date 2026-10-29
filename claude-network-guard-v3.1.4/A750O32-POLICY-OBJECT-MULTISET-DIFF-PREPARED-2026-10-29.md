# A.7.50O321 actual PASS — six policy-object collection multisets match

O32 did fail closed because its root-only parent-path matching counted filters/callouts as zero. The corrected O321 script was then executed successfully against the same two pinned snapshots. It matched expected counts and found zero changed item-hash occurrences for all six collections: filters 498/498, providers 13/13, providercontexts 335/335, layers 99/99, callouts 90/90, sublayers 22/22. The final HOST/Guest isolation guard passed; the netevents option fingerprint matched O2; Guest physical NICs=0; no WFP writes/options writes/network probes; original failure evidence remains.

The actual result and script identity are archived in [A.7.50O321 actual recovery record](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md). The old O32 script remains an immutable failed artifact and must not be rerun.

## O321 corrected script

- [A.7.50O321 script](wfp_lab/A750O321-HOST-READONLY-POLICY-OBJECT-DIFF.ps1)
- Git blob SHA-1: `c3f51341070ae2c1d4894c44a0f0c0e3490138b6`
- SHA-256: `CD6180B1C4B8921D35CC98A4F6C5CEC315FDAAD0D3D81C8A6CE89238F2D08065`
- Size: 13,750 bytes.
- It reads only the two existing snapshots, requires filters=498, providers=13, providercontexts=335, layers=99, callouts=90, sublayers=22, compares per-item canonical hash multisets, keeps raw values Guest-local, and runs the final HOST guard in `finally`.
- No new WFP capture, policy/option writes, network probes, or VM configuration changes. The O321 script was subsequently run and passed; its immutable source still contains its pre-run header comment. See [actual O321 result](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md).

---
# A.7.50O32 — Canonical per-object comparison of existing WFP policy collections

**Historical preparation description: O32 was subsequently executed and failed its expected-count check because nested filters/callouts were missed. The actual failure and corrected O321 step are documented at the top of this file. Do not re-execute the original O32 launcher.** A.7.50O31 localized raw snapshot differences to three XML paths. O32 was intended to compare canonical content across the two already-captured snapshots without creating new WFP captures.

## 1. Actual A.7.50O31 result

- Snapshot 1: 1,782,883 bytes; SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: 1,782,883 bytes; SHA-256 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Same structure SHA-256: `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`; 37,201 elements; same collection counts: 498 filters, 13 providers, 335 providercontexts, 99 layers, 90 callouts, 22 sublayers.
- Path-aware diff found exactly three changed paths: `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, `wfpstate/timestamp`. Each showed two changed value occurrences. `processid` and `sessionkey` each had 10 values per snapshot; `timestamp` had 1. No attribute-value paths changed.
- `netevents` option fingerprint matched the A.7.50O2 value `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`. Guest physical NICs=0; original failure directory preserved; no WFP writes/options writes/network probes; final HOST guard passed.

These changes are confined to the sessions collection and top-level timestamp in the path-aware output. This strongly supports the dynamic-metadata explanation. O32 is an additional bounded integrity check over the policy-object collections before closing the read-only stability review.

## 2. Pinned O32 script

- [`wfp_lab/A750O32-HOST-READONLY-POLICY-OBJECT-DIFF.ps1`](wfp_lab/A750O32-HOST-READONLY-POLICY-OBJECT-DIFF.ps1)
- Git blob SHA-1: `d511b9efc1a4ef10ab3ec47793df98f3ab9c5072`
- UTF-8 file SHA-256: `B58E43B8E5CEFBCA9BC5761C2946F90AB465CEC29C595564EBA23992DD56D244`
- File size: 13,636 bytes.

## 3. O32 algorithm and safety boundary

- HOST checks the exact disposable VM UUID, active differencing disk, zero VM NICs, empty DVD, exact baseline checkpoint, original `CNG-WFP-Lab` Off, original checkpoint ID and no connected switch before and after.
- Guest checks expected Windows 11 Build 26300 Hyper-V identity, zero physical NICs, existence of the original A.7.50O failure directory, and exact hashes/byte length of both O2 snapshots.
- The Guest canonicalizes each `<item>` under `wfpstate/filters`, `providers`, `providercontexts`, `layers`, `callouts`, and `sublayers`. Each item's fingerprint includes element names/depth, attribute names plus hashes of attribute values, and hashes of text values. Item hashes are compared as multisets, so XML collection order alone does not create a false difference.
- Only per-section item counts and the number of changed item-hash occurrences leave the Guest. Raw values, per-item hashes, filter IDs/GUIDs, paths, and XML are never returned.
- The script asserts the known section counts from O3 (filters 498, providers 13, providercontexts 335, layers 99, callouts 90, sublayers 22) and the known `netevents` option fingerprint. A parser or count mismatch fails closed.
- O32 reads existing snapshots only; it does not invoke `netsh wfp show state`, `netsh wfp set options`, `netsh wfp capture`, WFP write APIs, network probes, or VM configuration mutations. The final HOST guard runs in `finally`.

## 4. Expected markers (not yet observed)

```text
A750O32_VERIFIED_HOST_LAUNCHER=True
A750O32_HOST_PREFLIGHT_PASSED=True
A750O32_POLICY_OBJECT_DIFF_BEGIN
A750O32_POLICY_OBJECT_DIFF_END
A750O32_EXPECTED_COLLECTION_COUNTS_MATCH=True
A750O32_POLICY_OBJECT_MULTISETS_EQUAL=True|False
A750O32_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750O32_NO_NETWORK_PROBES=True
A750O32_RAW_XML_AND_VALUES_REMAIN_GUEST_ONLY=True
A750O32_HOST_GUEST_ISOLATION_UNCHANGED=True
A750O32_FINAL_HOST_GUARD_PASSED=True
A750O32_ANALYSIS_COMPLETED=True
A750O32_PRODUCTION_NO_GO=True
```

Interpretation: if every section reports `ChangedItemHashOccurrences=0`, the canonical item-content multisets for these six policy collections match across the two captured snapshots, which is stronger evidence than structure equality alone. This still does not prove real traffic behavior, correct WFP arbitration, or production leak prevention. Any nonzero item difference must be investigated before advancing.

**Historical O32 failure status, superseded by O321 actual PASS:** `A750O32_ACTUAL_RUN_ABORTED_EXPECTED_COUNTS=False`; `A750O32_FINAL_HOST_GUARD_PASSED=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
